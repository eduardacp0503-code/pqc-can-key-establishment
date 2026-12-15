/*
 * handshake_classical_hybrid.c — Authenticated classical handshake over vcan0.
 *
 * Mirror of handshake_hybrid.c but with a CLASSICAL KEM (ECDH) instead of ML-KEM,
 * and ECDSA as the signature. Both use the same curve family for a fair
 * same-security-level comparison against the PQC hybrid.
 *
 * Wire protocol per trial (same as handshake_hybrid.c):
 *   ECU2 -> ECU1 : ECDH ephemeral pubkey (CAN ID 0x100, fragmented)
 *   ECU2 -> ECU1 : ECDSA signature over the ECDH pubkey (CAN ID 0x102)
 *   ECU1 -> ECU2 : ECDH pubkey from ECU1  (CAN ID 0x101)
 *
 * Timings reported:
 *   Handshake total (t0..final decaps)  -- includes sign, transport, verify,
 *   Sign / Verify / Encaps (ECDH derive) / Decaps (ECDH derive)
 *
 * Build:
 *   gcc -O2 -o handshake_classical_hybrid handshake_classical_hybrid.c -lcrypto
 *
 * Usage:
 *   ./handshake_classical_hybrid <curve> <trials>
 *     curve = P-256 | P-384 | P-521
 *
 * Author: Eduarda C. Pissolatto, PUCRS / uOttawa Mitacs
 */
#include <sys/mman.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/wait.h>
#include <time.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <linux/can.h>
#include <linux/can/raw.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/param_build.h>
#include <openssl/core_names.h>
#include <openssl/err.h>

#define CAN_ID_PK     0x100
#define CAN_ID_CT     0x101
#define CAN_ID_SIG    0x102
#define FRAME_LEN     64
#define MAX_TRIALS    1000
#define SS_LEN        32
#define ECDSA_DER_MAX 144

typedef struct {
    const char *name;
    int    nid;
    size_t pk_len;       /* uncompressed EC point */
    size_t sk_len;
    size_t sig_max_len;
    size_t sig_wire_len; /* 2 + sig_max_len */
} curve_t;

static const curve_t CURVES[] = {
    {"P-256", NID_X9_62_prime256v1,  65, 32,  72, 2 +  72},
    {"P-384", NID_secp384r1,         97, 48, 104, 2 + 104},
    {"P-521", NID_secp521r1,        133, 66, 139, 2 + 139},
};
#define N_CURVES (sizeof(CURVES) / sizeof(CURVES[0]))

static const EVP_MD *md_for_curve(const curve_t *c) {
    if (c->nid == NID_secp384r1) return EVP_sha384();
    if (c->nid == NID_secp521r1) return EVP_sha512();
    return EVP_sha256();
}

static const curve_t *g_curve;

static long us_diff(struct timespec a, struct timespec b) {
    return (b.tv_sec - a.tv_sec) * 1000000L + (b.tv_nsec - a.tv_nsec) / 1000L;
}

static int cmp_long(const void *a, const void *b) {
    long la = *(const long*)a, lb = *(const long*)b;
    return (la > lb) - (la < lb);
}

static int open_can(const char *iface, uint32_t filter_id) {
    int s = socket(PF_CAN, SOCK_RAW, CAN_RAW);
    int en_fd = 1;
    setsockopt(s, SOL_CAN_RAW, CAN_RAW_FD_FRAMES, &en_fd, sizeof(en_fd));
    if (filter_id) {
        struct can_filter f = {.can_id = filter_id, .can_mask = CAN_SFF_MASK};
        setsockopt(s, SOL_CAN_RAW, CAN_RAW_FILTER, &f, sizeof(f));
    }
    struct ifreq ifr;
    strcpy(ifr.ifr_name, iface);
    ioctl(s, SIOCGIFINDEX, &ifr);
    struct sockaddr_can addr = {0};
    addr.can_family = AF_CAN;
    addr.can_ifindex = ifr.ifr_ifindex;
    bind(s, (struct sockaddr*)&addr, sizeof(addr));
    return s;
}

static int send_msg(int sock, uint32_t id, const uint8_t *buf, size_t len) {
    struct canfd_frame fr;
    memset(&fr, 0, sizeof(fr));
    fr.can_id = id;
    fr.flags = CANFD_BRS;
    fr.len = FRAME_LEN;
    int frames = 0;
    for (size_t off = 0; off < len; off += FRAME_LEN, frames++) {
        size_t chunk = (len - off > FRAME_LEN) ? FRAME_LEN : (len - off);
        memset(fr.data, 0, FRAME_LEN);
        memcpy(fr.data, buf + off, chunk);
        if (write(sock, &fr, sizeof(fr)) != (int)sizeof(fr)) return -1;
    }
    return frames;
}

static int recv_msg(int sock, uint32_t expected_id, uint8_t *buf, size_t expected) {
    struct canfd_frame fr;
    int frames_expected = (expected + FRAME_LEN - 1) / FRAME_LEN;
    int frames = 0;
    size_t off = 0;
    while (frames < frames_expected) {
        if (read(sock, &fr, sizeof(fr)) <= 0) return -1;
        size_t chunk = (expected - off > FRAME_LEN) ? FRAME_LEN : (expected - off);
        memcpy(buf + off, fr.data, chunk);
        off += chunk;
        frames++;
    }
    return frames;
}

/* ========== ECDH helpers ========== */

static EVP_PKEY *ecdh_keypair(void) {
    return EVP_PKEY_Q_keygen(NULL, NULL, "EC", g_curve->name);
}

/* Export the EC public key as uncompressed (0x04||X||Y). We drop to the
 * legacy EC_KEY API just for the extraction so we can request the exact
 * format the peer expects — OpenSSL 3.x's OSSL_PKEY_PARAM_PUB_KEY may
 * return the compressed form by default, which mismatches g_curve->pk_len. */
static int ecdh_export_pub(EVP_PKEY *key, uint8_t *out, size_t *out_len) {
    EC_KEY *ec = EVP_PKEY_get1_EC_KEY(key);
    if (!ec) return -1;
    const EC_POINT *pub = EC_KEY_get0_public_key(ec);
    const EC_GROUP *g   = EC_KEY_get0_group(ec);
    size_t n = EC_POINT_point2oct(g, pub, POINT_CONVERSION_UNCOMPRESSED,
                                  out, g_curve->pk_len, NULL);
    EC_KEY_free(ec);
    if (n != g_curve->pk_len) return -1;
    *out_len = n;
    return 0;
}

static EVP_PKEY *ecdh_import_pub(const uint8_t *in, size_t in_len) {
    EC_KEY *eckey = EC_KEY_new_by_curve_name(g_curve->nid);
    if (!eckey) return NULL;
    const EC_GROUP *group = EC_KEY_get0_group(eckey);
    EC_POINT *pub_point = EC_POINT_new(group);
    if (EC_POINT_oct2point(group, pub_point, in, in_len, NULL) != 1) {
        EC_POINT_free(pub_point); EC_KEY_free(eckey); return NULL;
    }
    EC_KEY_set_public_key(eckey, pub_point);
    EC_POINT_free(pub_point);
    EVP_PKEY *pkey = EVP_PKEY_new();
    if (EVP_PKEY_assign_EC_KEY(pkey, eckey) != 1) {
        EVP_PKEY_free(pkey); EC_KEY_free(eckey); return NULL;
    }
    return pkey;
}

static int ecdh_derive(EVP_PKEY *my, EVP_PKEY *peer, uint8_t *ss, size_t *ss_len) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(my, NULL);
    EVP_PKEY_derive_init(ctx);
    EVP_PKEY_derive_set_peer(ctx, peer);
    int r = EVP_PKEY_derive(ctx, ss, ss_len);
    EVP_PKEY_CTX_free(ctx);
    return (r > 0) ? 0 : -1;
}

/* ========== ECDSA long-term identity helpers ========== */

static int ecdsa_keypair_raw(uint8_t *pk_out, uint8_t *sk_out) {
    EC_KEY *eckey = EC_KEY_new_by_curve_name(g_curve->nid);
    if (!eckey) return -1;
    if (EC_KEY_generate_key(eckey) != 1) { EC_KEY_free(eckey); return -1; }
    const EC_POINT *pub = EC_KEY_get0_public_key(eckey);
    const EC_GROUP *group = EC_KEY_get0_group(eckey);
    if (EC_POINT_point2oct(group, pub, POINT_CONVERSION_UNCOMPRESSED,
                           pk_out, g_curve->pk_len, NULL) != g_curve->pk_len) {
        EC_KEY_free(eckey);
        return -1;
    }
    BN_bn2binpad(EC_KEY_get0_private_key(eckey), sk_out, g_curve->sk_len);
    EC_KEY_free(eckey);
    return 0;
}

static EVP_PKEY *ecdsa_pkey_from_priv(const uint8_t *sk, size_t sk_len,
                                      const uint8_t *pk, size_t pk_len) {
    EC_KEY *eckey = EC_KEY_new_by_curve_name(g_curve->nid);
    if (!eckey) return NULL;
    BIGNUM *priv_bn = BN_bin2bn(sk, sk_len, NULL);
    if (EC_KEY_set_private_key(eckey, priv_bn) != 1) {
        BN_free(priv_bn); EC_KEY_free(eckey); return NULL;
    }
    BN_free(priv_bn);
    const EC_GROUP *group = EC_KEY_get0_group(eckey);
    EC_POINT *pub_point = EC_POINT_new(group);
    if (EC_POINT_oct2point(group, pub_point, pk, pk_len, NULL) != 1) {
        EC_POINT_free(pub_point); EC_KEY_free(eckey); return NULL;
    }
    EC_KEY_set_public_key(eckey, pub_point);
    EC_POINT_free(pub_point);
    EVP_PKEY *pkey = EVP_PKEY_new();
    if (EVP_PKEY_assign_EC_KEY(pkey, eckey) != 1) {
        EVP_PKEY_free(pkey); EC_KEY_free(eckey); return NULL;
    }
    return pkey;
}

static EVP_PKEY *ecdsa_pkey_from_pub(const uint8_t *pk, size_t pk_len) {
    EC_KEY *eckey = EC_KEY_new_by_curve_name(g_curve->nid);
    if (!eckey) return NULL;
    const EC_GROUP *group = EC_KEY_get0_group(eckey);
    EC_POINT *pub_point = EC_POINT_new(group);
    if (EC_POINT_oct2point(group, pub_point, pk, pk_len, NULL) != 1) {
        EC_POINT_free(pub_point); EC_KEY_free(eckey); return NULL;
    }
    EC_KEY_set_public_key(eckey, pub_point);
    EC_POINT_free(pub_point);
    EVP_PKEY *pkey = EVP_PKEY_new();
    if (EVP_PKEY_assign_EC_KEY(pkey, eckey) != 1) {
        EVP_PKEY_free(pkey); EC_KEY_free(eckey); return NULL;
    }
    return pkey;
}

static int ecdsa_sign_wire(const uint8_t *sk, const uint8_t *pk_ecdsa,
                           const uint8_t *msg, size_t msg_len,
                           uint8_t *out, size_t *out_len) {
    EVP_PKEY *pkey = ecdsa_pkey_from_priv(sk, g_curve->sk_len, pk_ecdsa, g_curve->pk_len);
    if (!pkey) return -1;
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    EVP_DigestSignInit(md, NULL, md_for_curve(g_curve), NULL, pkey);
    EVP_DigestSignUpdate(md, msg, msg_len);
    size_t der_len = ECDSA_DER_MAX;
    uint8_t der[ECDSA_DER_MAX];
    EVP_DigestSignFinal(md, der, &der_len);
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(pkey);
    memset(out, 0, g_curve->sig_wire_len);
    out[0] = (der_len >> 8) & 0xff;
    out[1] = der_len & 0xff;
    memcpy(out + 2, der, der_len);
    *out_len = g_curve->sig_wire_len;
    return 0;
}

static int ecdsa_verify_wire(const uint8_t *pk, const uint8_t *msg, size_t msg_len,
                             const uint8_t *sig_buf) {
    size_t inner_len = ((size_t)sig_buf[0] << 8) | sig_buf[1];
    if (inner_len > g_curve->sig_max_len) return -1;
    EVP_PKEY *pkey = ecdsa_pkey_from_pub(pk, g_curve->pk_len);
    if (!pkey) return -1;
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    EVP_DigestVerifyInit(md, NULL, md_for_curve(g_curve), NULL, pkey);
    EVP_DigestVerifyUpdate(md, msg, msg_len);
    int rc = EVP_DigestVerifyFinal(md, sig_buf + 2, inner_len);
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(pkey);
    return (rc == 1) ? 0 : -1;
}

/* ========== ECU2 (responder) ========== */
void ecu2(int pipe_r, int pipe_w, int n_trials,
          long *hs_total, long *sign_arr, long *dec_arr, int *ss_ok)
{
    uint8_t *sig_pk = malloc(g_curve->pk_len);
    uint8_t *sig_sk = malloc(g_curve->sk_len);
    uint8_t *signature = malloc(g_curve->sig_wire_len);
    uint8_t *pub_out = malloc(g_curve->pk_len + 8);   /* small headroom */
    uint8_t *peer_pub = malloc(g_curve->pk_len + 8);
    uint8_t ss[SS_LEN];

    /* Warm-up: force OpenSSL EC subsystem initialization. */
    { EVP_PKEY *w = ecdh_keypair(); EVP_PKEY_free(w); }
    { uint8_t d_pk[133]; uint8_t d_sk[66]; ecdsa_keypair_raw(d_pk, d_sk); }

    /* Long-term ECDSA identity (factory-provisioned in a real ECU) */
    ecdsa_keypair_raw(sig_pk, sig_sk);

    /* Share sig_pk with ECU1 out-of-band via pipe */
    size_t sig_pk_len = g_curve->pk_len;
    write(pipe_w, &sig_pk_len, sizeof(sig_pk_len));
    write(pipe_w, sig_pk, sig_pk_len);

    int rx_ct = open_can("vcan0", CAN_ID_CT);
    int tx = open_can("vcan0", 0);

    for (int i = 0; i < n_trials; i++) {
        /* Ephemeral ECDH key + sign its pubkey */
        EVP_PKEY *ephemeral = ecdh_keypair();
        size_t pub_len = 0;
        ecdh_export_pub(ephemeral, pub_out, &pub_len);

        struct timespec ts_sign0, ts_sign1;
        size_t sig_len = 0;
        clock_gettime(CLOCK_MONOTONIC, &ts_sign0);
        ecdsa_sign_wire(sig_sk, sig_pk, pub_out, pub_len, signature, &sig_len);
        clock_gettime(CLOCK_MONOTONIC, &ts_sign1);
        sign_arr[i] = us_diff(ts_sign0, ts_sign1);

        char r = 1;
        write(pipe_w, &r, 1);
        read(pipe_r, &r, 1);

        struct timespec t0, t1, t2;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        send_msg(tx, CAN_ID_PK, pub_out, pub_len);
        send_msg(tx, CAN_ID_SIG, signature, g_curve->sig_wire_len);

        /* ECU1's own ECDH pubkey comes back as the "ciphertext" */
        size_t peer_expected = pub_len;   /* symmetric curve, same size */
        recv_msg(rx_ct, CAN_ID_CT, peer_pub, peer_expected);
        clock_gettime(CLOCK_MONOTONIC, &t1);

        EVP_PKEY *peer = ecdh_import_pub(peer_pub, peer_expected);
        size_t ss_len = SS_LEN;
        ecdh_derive(ephemeral, peer, ss, &ss_len);
        EVP_PKEY_free(peer);
        clock_gettime(CLOCK_MONOTONIC, &t2);

        hs_total[i] = us_diff(t0, t2);
        dec_arr[i]  = us_diff(t1, t2);

        long h = 0; for (int k = 0; k < 8 && k < (int)ss_len; k++) h = h*31 + ss[k];
        ss_ok[i] = (int)(h & 0x7fffffff);
        EVP_PKEY_free(ephemeral);
    }

    free(sig_pk); free(sig_sk); free(signature);
    free(pub_out); free(peer_pub);
}

/* ========== ECU1 (initiator) ========== */
void ecu1(int pipe_r, int pipe_w, int n_trials,
          long *enc_arr, long *verify_arr, int *ss_ok, int *sig_ok)
{
    uint8_t *sig_pk = malloc(g_curve->pk_len);
    uint8_t *signature = malloc(g_curve->sig_wire_len);
    uint8_t *peer_pub = malloc(g_curve->pk_len + 8);
    uint8_t *my_pub   = malloc(g_curve->pk_len + 8);
    uint8_t ss[SS_LEN];

    /* Warm-up */
    { EVP_PKEY *w = ecdh_keypair(); EVP_PKEY_free(w); }

    size_t received_pk_len;
    read(pipe_r, &received_pk_len, sizeof(received_pk_len));
    read(pipe_r, sig_pk, received_pk_len);

    int rx_pk  = open_can("vcan0", CAN_ID_PK);
    int rx_sig = open_can("vcan0", CAN_ID_SIG);
    int tx     = open_can("vcan0", 0);

    for (int i = 0; i < n_trials; i++) {
        char r = 1;
        read(pipe_r, &r, 1);
        write(pipe_w, &r, 1);

        recv_msg(rx_pk,  CAN_ID_PK,  peer_pub,   g_curve->pk_len);
        recv_msg(rx_sig, CAN_ID_SIG, signature,  g_curve->sig_wire_len);

        struct timespec ts_v0, ts_v1, t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &ts_v0);
        int rc = ecdsa_verify_wire(sig_pk, peer_pub, g_curve->pk_len, signature);
        clock_gettime(CLOCK_MONOTONIC, &ts_v1);
        verify_arr[i] = us_diff(ts_v0, ts_v1);
        sig_ok[i] = (rc == 0) ? 1 : 0;

        clock_gettime(CLOCK_MONOTONIC, &t0);
        EVP_PKEY *ephemeral = ecdh_keypair();
        EVP_PKEY *peer = ecdh_import_pub(peer_pub, g_curve->pk_len);
        size_t my_pub_len = 0;
        ecdh_export_pub(ephemeral, my_pub, &my_pub_len);
        size_t ss_len = SS_LEN;
        ecdh_derive(ephemeral, peer, ss, &ss_len);
        EVP_PKEY_free(peer);
        EVP_PKEY_free(ephemeral);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        enc_arr[i] = us_diff(t0, t1);

        send_msg(tx, CAN_ID_CT, my_pub, my_pub_len);

        long h = 0; for (int k = 0; k < 8 && k < (int)ss_len; k++) h = h*31 + ss[k];
        ss_ok[i] = (int)(h & 0x7fffffff);
    }

    free(sig_pk); free(signature); free(peer_pub); free(my_pub);
}

void print_stats(const char *name, long *arr, int n) {
    long sorted[MAX_TRIALS];
    memcpy(sorted, arr, n * sizeof(long));
    qsort(sorted, n, sizeof(long), cmp_long);
    long sum = 0;
    for (int i = 0; i < n; i++) sum += sorted[i];
    long mean = sum / n;
    long var = 0;
    for (int i = 0; i < n; i++) { long d = arr[i] - mean; var += d*d; }
    long sd = 0;
    if (n > 1) {
        long v = var / (n-1);
        long lo = 0, hi = 10000000;
        while (lo < hi) { long mid = (lo+hi+1)/2; if (mid*mid <= v) lo = mid; else hi = mid-1; }
        sd = lo;
    }
    printf("%-18s n=%3d  min=%6ld  p50=%6ld  avg=%6ld  p95=%6ld  max=%6ld  sd=%5ld  (us)\n",
           name, n, sorted[0], sorted[n/2], mean,
           sorted[(int)(n*0.95)], sorted[n-1], sd);
}

int main(int argc, char **argv) {
    const char *curve_name = (argc > 1) ? argv[1] : "P-256";
    int n_trials = (argc > 2) ? atoi(argv[2]) : 1;
    if (n_trials > MAX_TRIALS) n_trials = MAX_TRIALS;
    if (n_trials < 1) n_trials = 1;

    g_curve = NULL;
    for (size_t i = 0; i < N_CURVES; i++) {
        if (strcmp(curve_name, CURVES[i].name) == 0) { g_curve = &CURVES[i]; break; }
    }
    if (!g_curve) {
        fprintf(stderr, "Unknown curve: %s\nSupported: ", curve_name);
        for (size_t i = 0; i < N_CURVES; i++)
            fprintf(stderr, "%s ", CURVES[i].name);
        fprintf(stderr, "\n");
        return 1;
    }

    int pk_frames  = (g_curve->pk_len       + FRAME_LEN - 1) / FRAME_LEN;
    int sig_frames = (g_curve->sig_wire_len + FRAME_LEN - 1) / FRAME_LEN;

    printf("\n=== Classical hybrid: ECDH-%s + ECDSA-%s | CAN FD on vcan0 | trials=%d ===\n",
           curve_name, curve_name, n_trials);
    printf("ECDH PK %zu B (%d frames) | ECDH CT %zu B (%d frames) | SIG wire %zu B (%d frames)\n",
           g_curve->pk_len, pk_frames, g_curve->pk_len, pk_frames,
           g_curve->sig_wire_len, sig_frames);
    printf("Total handshake frames: %d  (PK + SIG + CT)\n",
           pk_frames + sig_frames + pk_frames);

    int p1[2], p2[2]; pipe(p1); pipe(p2);
    long *ecu2_hs    = mmap(NULL, sizeof(long)*MAX_TRIALS, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    long *ecu2_sign  = mmap(NULL, sizeof(long)*MAX_TRIALS, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    long *ecu2_dec   = mmap(NULL, sizeof(long)*MAX_TRIALS, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    int  *ecu2_ss    = mmap(NULL, sizeof(int)*MAX_TRIALS,  PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    long *ecu1_enc    = malloc(sizeof(long)*n_trials);
    long *ecu1_verify = malloc(sizeof(long)*n_trials);
    int  *ecu1_ss     = malloc(sizeof(int)*n_trials);
    int  *ecu1_sig_ok = malloc(sizeof(int)*n_trials);

    pid_t ecu2_pid = fork();
    if (ecu2_pid == 0) {
        close(p1[0]); close(p2[1]);
        ecu2(p2[0], p1[1], n_trials, ecu2_hs, ecu2_sign, ecu2_dec, ecu2_ss);
        exit(0);
    }
    close(p1[1]); close(p2[0]);
    ecu1(p1[0], p2[1], n_trials, ecu1_enc, ecu1_verify, ecu1_ss, ecu1_sig_ok);
    waitpid(ecu2_pid, NULL, 0);

    int ss_match = 0, sig_pass = 0;
    for (int i = 0; i < n_trials; i++) {
        if (ecu1_ss[i] == ecu2_ss[i]) ss_match++;
        if (ecu1_sig_ok[i]) sig_pass++;
    }
    printf("SS match: %d/%d trials  |  Signature verify: %d/%d trials\n\n",
           ss_match, n_trials, sig_pass, n_trials);

    print_stats("Handshake total",  ecu2_hs,     n_trials);
    print_stats("Sign (ECU2)",      ecu2_sign,   n_trials);
    print_stats("Verify (ECU1)",    ecu1_verify, n_trials);
    print_stats("Encaps (ECU1)",    ecu1_enc,    n_trials);
    print_stats("Decaps (ECU2)",    ecu2_dec,    n_trials);

    free(ecu1_enc); free(ecu1_verify); free(ecu1_ss); free(ecu1_sig_ok);
    return 0;
}