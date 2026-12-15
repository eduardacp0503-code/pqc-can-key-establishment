/*
 * handshake_hybrid_xl.c — Authenticated PQC handshake over vcan0 (CAN XL)
 *
 * Same protocol as handshake_hybrid.c (KEM + signed handshake), but using
 * CAN XL frames (2048 B payload) instead of CAN FD (64 B). Most KEM/SIG
 * artifacts now fit in 1–4 frames.
 *
 * Wire protocol (per trial):
 *   ECU2 -> ECU1 : KEM_pk     (XL prio 0x100, fragmented if > 2048 B)
 *   ECU2 -> ECU1 : signature  (XL prio 0x102, length-prefixed)
 *   ECU1 -> ECU2 : KEM_ct     (XL prio 0x101, fragmented if > 2048 B)
 *
 * Build:
 *   gcc -O2 -o handshake_hybrid_xl handshake_hybrid_xl.c -loqs -lcrypto
 *
 * Usage:
 *   ./handshake_hybrid_xl <kem_alg> <sig_alg> <trials>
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
#include <oqs/oqs.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/pem.h>
#include <openssl/param_build.h>
#include <openssl/core_names.h>
#include <openssl/err.h>

#ifndef CAN_RAW_XL_FRAMES
#define CAN_RAW_XL_FRAMES 7
#endif
#ifndef CANXL_XLF
#define CANXL_XLF 0x80
#endif
#ifndef CANXL_HDR_SIZE
#define CANXL_HDR_SIZE 12
#endif
#ifndef CANXL_MAX_DLEN
#define CANXL_MAX_DLEN 2048
#endif

#define PRIO_PK       0x100
#define PRIO_CT       0x101
#define PRIO_SIG      0x102
#define SDT_CYBERSEC  0x07
#define FRAME_PAYLOAD 2048
#define MAX_TRIALS    1000

/* ECDSA-P256 fixed sizes for wire transmission */
#define ECDSA_PK_BYTES   65
#define ECDSA_SIG_WIRE   74
#define ECDSA_SIG_MAX    72

/* ====================================================================
 * Unified signature abstraction: PQC (liboqs) or ECDSA-P256 (OpenSSL)
 * ==================================================================== */
typedef enum { SIG_PQC, SIG_ECDSA } sig_kind_t;

typedef struct {
    sig_kind_t kind;
    OQS_SIG *oqs;
    size_t pk_len, sk_len, sig_max_len, sig_wire_len;
} sig_ctx_t;

static int sig_init(sig_ctx_t *c, const char *alg) {
    if (strcmp(alg, "ECDSA-P256") == 0) {
        c->kind = SIG_ECDSA;
        c->oqs = NULL;
        c->pk_len = ECDSA_PK_BYTES;
        c->sk_len = 32;
        c->sig_max_len = ECDSA_SIG_MAX;
        c->sig_wire_len = 2 + ECDSA_SIG_MAX;
        return 0;
    }
    c->kind = SIG_PQC;
    c->oqs = OQS_SIG_new(alg);
    if (!c->oqs) return -1;
    c->pk_len = c->oqs->length_public_key;
    c->sk_len = c->oqs->length_secret_key;
    c->sig_max_len = c->oqs->length_signature;
    c->sig_wire_len = 2 + c->sig_max_len;
    return 0;
}

static void sig_free_ctx(sig_ctx_t *c) {
    if (c->kind == SIG_PQC && c->oqs) OQS_SIG_free(c->oqs);
}

static int ecdsa_keypair(uint8_t *pk_out, uint8_t *sk_out) {
    EC_KEY *eckey = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (!eckey) return -1;
    if (EC_KEY_generate_key(eckey) != 1) { EC_KEY_free(eckey); return -1; }
    const EC_POINT *pub = EC_KEY_get0_public_key(eckey);
    const EC_GROUP *group = EC_KEY_get0_group(eckey);
    if (EC_POINT_point2oct(group, pub, POINT_CONVERSION_UNCOMPRESSED,
                           pk_out, ECDSA_PK_BYTES, NULL) != ECDSA_PK_BYTES) {
        EC_KEY_free(eckey); return -1;
    }
    BN_bn2binpad(EC_KEY_get0_private_key(eckey), sk_out, 32);
    EC_KEY_free(eckey);
    return 0;
}

static EVP_PKEY *ecdsa_pkey_from_priv(const uint8_t *sk, size_t sk_len,
                                      const uint8_t *pk, size_t pk_len) {
    EC_KEY *eckey = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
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
    EC_KEY *eckey = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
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

static int sig_keypair(sig_ctx_t *c, uint8_t *pk, uint8_t *sk) {
    if (c->kind == SIG_PQC) return (OQS_SIG_keypair(c->oqs, pk, sk) == OQS_SUCCESS) ? 0 : -1;
    return ecdsa_keypair(pk, sk);
}

static int sig_sign(sig_ctx_t *c, uint8_t *out, size_t *out_len,
                    const uint8_t *msg, size_t msg_len,
                    const uint8_t *sk, const uint8_t *pk_for_ecdsa) {
    if (c->kind == SIG_PQC) {
        size_t inner_len = c->sig_max_len;
        if (OQS_SIG_sign(c->oqs, out + 2, &inner_len, msg, msg_len, sk) != OQS_SUCCESS) return -1;
        out[0] = (inner_len >> 8) & 0xff;
        out[1] = inner_len & 0xff;
        if (2 + inner_len < c->sig_wire_len)
            memset(out + 2 + inner_len, 0, c->sig_wire_len - 2 - inner_len);
        *out_len = c->sig_wire_len;
        return 0;
    }
    EVP_PKEY *pkey = ecdsa_pkey_from_priv(sk, c->sk_len, pk_for_ecdsa, c->pk_len);
    if (!pkey) return -1;
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    EVP_DigestSignInit(md, NULL, EVP_sha256(), NULL, pkey);
    EVP_DigestSignUpdate(md, msg, msg_len);
    size_t der_len = ECDSA_SIG_MAX;
    uint8_t der[ECDSA_SIG_MAX];
    EVP_DigestSignFinal(md, der, &der_len);
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(pkey);
    memset(out, 0, c->sig_wire_len);
    out[0] = (der_len >> 8) & 0xff;
    out[1] = der_len & 0xff;
    memcpy(out + 2, der, der_len);
    *out_len = c->sig_wire_len;
    return 0;
}

static int sig_verify(sig_ctx_t *c, const uint8_t *msg, size_t msg_len,
                      const uint8_t *sig_buf, size_t sig_buf_len, const uint8_t *pk) {
    (void)sig_buf_len;
    size_t inner_len = ((size_t)sig_buf[0] << 8) | sig_buf[1];
    if (inner_len > c->sig_max_len) return -1;
    if (c->kind == SIG_PQC) {
        return (OQS_SIG_verify(c->oqs, msg, msg_len, sig_buf + 2, inner_len, pk) == OQS_SUCCESS) ? 0 : -1;
    }
    EVP_PKEY *pkey = ecdsa_pkey_from_pub(pk, c->pk_len);
    if (!pkey) return -1;
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    EVP_DigestVerifyInit(md, NULL, EVP_sha256(), NULL, pkey);
    EVP_DigestVerifyUpdate(md, msg, msg_len);
    int rc = EVP_DigestVerifyFinal(md, sig_buf + 2, inner_len);
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(pkey);
    return (rc == 1) ? 0 : -1;
}

/* ====================================================================
 * Globals + CAN XL helpers
 * ==================================================================== */
static size_t g_pk_len, g_sk_len, g_ct_len, g_ss_len;
static char g_kem_alg[64], g_sig_alg[64];
static sig_ctx_t g_sig_ctx_template;

static long us_diff(struct timespec a, struct timespec b) {
    return (b.tv_sec - a.tv_sec) * 1000000L + (b.tv_nsec - a.tv_nsec) / 1000L;
}

static int cmp_long(const void *a, const void *b) {
    long la = *(const long*)a, lb = *(const long*)b;
    return (la > lb) - (la < lb);
}

struct canxl_local {
    uint32_t prio;
    uint8_t  flags;
    uint8_t  sdt;
    uint16_t len;
    uint32_t af;
    uint8_t  data[CANXL_MAX_DLEN];
};

static int open_canxl(const char *iface) {
    int s = socket(PF_CAN, SOCK_RAW, CAN_RAW);
    int en_xl = 1;
    if (setsockopt(s, SOL_CAN_RAW, CAN_RAW_XL_FRAMES, &en_xl, sizeof(en_xl)) < 0) {
        perror("CAN_RAW_XL_FRAMES");
        fprintf(stderr, "Kernel may not support CAN XL (need >=5.18)\n");
        exit(1);
    }
    int en_fd = 1;
    setsockopt(s, SOL_CAN_RAW, CAN_RAW_FD_FRAMES, &en_fd, sizeof(en_fd));
    struct ifreq ifr;
    strcpy(ifr.ifr_name, iface);
    ioctl(s, SIOCGIFINDEX, &ifr);
    struct sockaddr_can addr = {0};
    addr.can_family = AF_CAN;
    addr.can_ifindex = ifr.ifr_ifindex;
    bind(s, (struct sockaddr*)&addr, sizeof(addr));
    return s;
}

static int send_msg_xl(int sock, uint32_t prio, const uint8_t *buf, size_t len) {
    struct canxl_local fr;
    int frames = 0;
    for (size_t off = 0; off < len; off += FRAME_PAYLOAD, frames++) {
        size_t chunk = (len - off > FRAME_PAYLOAD) ? FRAME_PAYLOAD : (len - off);
        memset(&fr, 0, sizeof(fr));
        fr.prio  = prio;
        fr.flags = CANXL_XLF;
        fr.sdt   = SDT_CYBERSEC;
        fr.len   = chunk;
        fr.af    = 0;
        memcpy(fr.data, buf + off, chunk);
        ssize_t wlen = CANXL_HDR_SIZE + chunk;
        if (write(sock, &fr, wlen) != wlen) {
            perror("write XL");
            return -1;
        }
    }
    return frames;
}

static int recv_msg_xl(int sock, uint32_t expected_prio, uint8_t *buf, size_t expected) {
    struct canxl_local fr;
    int frames = 0;
    size_t off = 0;
    while (off < expected) {
        ssize_t r = read(sock, &fr, sizeof(fr));
        if (r <= 0) return -1;
        if (!(fr.flags & CANXL_XLF)) continue;
        if (fr.prio != expected_prio) continue;
        size_t chunk = fr.len;
        if (off + chunk > expected) chunk = expected - off;
        memcpy(buf + off, fr.data, chunk);
        off += chunk;
        frames++;
    }
    return frames;
}

/* ====================================================================
 * ECU2 — responder. Long-term SIG keypair + per-trial KEM keypair.
 * ==================================================================== */
void ecu2(int pipe_r, int pipe_w, int n_trials,
          long *hs_total, long *sign_arr, long *dec_arr, int *ss_ok)
{
    OQS_KEM *kem = OQS_KEM_new(g_kem_alg);
    sig_ctx_t sig;
    sig_init(&sig, g_sig_alg);

    uint8_t *pk = malloc(g_pk_len), *sk = malloc(g_sk_len);
    uint8_t *ct = malloc(g_ct_len), *ss = malloc(g_ss_len);
    uint8_t *sig_pk = malloc(sig.pk_len), *sig_sk = malloc(sig.sk_len);
    uint8_t *signature = malloc(sig.sig_wire_len);

    /* Warm-up */
    { uint8_t *d_pk = malloc(g_pk_len), *d_sk = malloc(g_sk_len);
      OQS_KEM_keypair(kem, d_pk, d_sk); free(d_pk); free(d_sk); }
    { uint8_t *d_pk = malloc(sig.pk_len), *d_sk = malloc(sig.sk_len);
      sig_keypair(&sig, d_pk, d_sk); free(d_pk); free(d_sk); }

    /* Long-term SIG keypair (factory-provisioned) */
    sig_keypair(&sig, sig_pk, sig_sk);
    write(pipe_w, &sig.pk_len, sizeof(sig.pk_len));
    write(pipe_w, sig_pk, sig.pk_len);

    int rx_ct = open_canxl("vcan0");
    int tx = open_canxl("vcan0");

    for (int i = 0; i < n_trials; i++) {
        OQS_KEM_keypair(kem, pk, sk);

        struct timespec ts_sign0, ts_sign1;
        size_t sig_len = sig.sig_wire_len;
        clock_gettime(CLOCK_MONOTONIC, &ts_sign0);
        sig_sign(&sig, signature, &sig_len, pk, g_pk_len, sig_sk, sig_pk);
        clock_gettime(CLOCK_MONOTONIC, &ts_sign1);
        sign_arr[i] = us_diff(ts_sign0, ts_sign1);

        char r = 1;
        write(pipe_w, &r, 1);
        read(pipe_r, &r, 1);

        struct timespec t0, t1, t2;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        send_msg_xl(tx, PRIO_PK, pk, g_pk_len);
        send_msg_xl(tx, PRIO_SIG, signature, sig.sig_wire_len);
        recv_msg_xl(rx_ct, PRIO_CT, ct, g_ct_len);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        OQS_KEM_decaps(kem, ss, ct, sk);
        clock_gettime(CLOCK_MONOTONIC, &t2);
        hs_total[i] = us_diff(t0, t2);
        dec_arr[i]  = us_diff(t1, t2);

        long s = 0; for (int k = 0; k < 8; k++) s = s*31 + ss[k];
        ss_ok[i] = (int)(s & 0x7fffffff);
    }

    free(pk); free(sk); free(ct); free(ss);
    free(sig_pk); free(sig_sk); free(signature);
    OQS_KEM_free(kem);
    sig_free_ctx(&sig);
}

/* ====================================================================
 * ECU1 — initiator. Receives SIG_pk once, then verify+encaps per trial.
 * ==================================================================== */
void ecu1(int pipe_r, int pipe_w, int n_trials,
          long *enc_arr, long *verify_arr, int *ss_ok, int *sig_ok)
{
    OQS_KEM *kem = OQS_KEM_new(g_kem_alg);
    sig_ctx_t sig;
    sig_init(&sig, g_sig_alg);

    uint8_t *pk = malloc(g_pk_len), *ct = malloc(g_ct_len), *ss = malloc(g_ss_len);
    uint8_t *sig_pk = malloc(sig.pk_len);
    uint8_t *signature = malloc(sig.sig_wire_len);

    /* Warm-up */
    { uint8_t *d_pk = malloc(g_pk_len), *d_sk = malloc(g_sk_len);
      OQS_KEM_keypair(kem, d_pk, d_sk); free(d_pk); free(d_sk); }
    { uint8_t *d_pk = malloc(sig.pk_len), *d_sk = malloc(sig.sk_len);
      sig_keypair(&sig, d_pk, d_sk); free(d_pk); free(d_sk); }

    size_t received_pk_len;
    read(pipe_r, &received_pk_len, sizeof(received_pk_len));
    read(pipe_r, sig_pk, received_pk_len);

    int rx_pk = open_canxl("vcan0");
    int rx_sig = open_canxl("vcan0");
    int tx = open_canxl("vcan0");

    for (int i = 0; i < n_trials; i++) {
        char r = 1;
        read(pipe_r, &r, 1);
        write(pipe_w, &r, 1);

        recv_msg_xl(rx_pk, PRIO_PK, pk, g_pk_len);
        recv_msg_xl(rx_sig, PRIO_SIG, signature, sig.sig_wire_len);

        struct timespec ts_v0, ts_v1, t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &ts_v0);
        int rc = sig_verify(&sig, pk, g_pk_len, signature, sig.sig_wire_len, sig_pk);
        clock_gettime(CLOCK_MONOTONIC, &ts_v1);
        verify_arr[i] = us_diff(ts_v0, ts_v1);
        sig_ok[i] = (rc == 0) ? 1 : 0;

        clock_gettime(CLOCK_MONOTONIC, &t0);
        OQS_KEM_encaps(kem, ct, ss, pk);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        send_msg_xl(tx, PRIO_CT, ct, g_ct_len);
        enc_arr[i] = us_diff(t0, t1);

        long s = 0; for (int k = 0; k < 8; k++) s = s*31 + ss[k];
        ss_ok[i] = (int)(s & 0x7fffffff);
    }

    free(pk); free(ct); free(ss);
    free(sig_pk); free(signature);
    OQS_KEM_free(kem);
    sig_free_ctx(&sig);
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
    const char *kem_alg = (argc > 1) ? argv[1] : OQS_KEM_alg_ml_kem_768;
    const char *sig_alg = (argc > 2) ? argv[2] : OQS_SIG_alg_falcon_512;
    int n_trials = (argc > 3) ? atoi(argv[3]) : 1;
    if (n_trials > MAX_TRIALS) n_trials = MAX_TRIALS;
    if (n_trials < 1) n_trials = 1;

    strncpy(g_kem_alg, kem_alg, sizeof(g_kem_alg)-1);
    strncpy(g_sig_alg, sig_alg, sizeof(g_sig_alg)-1);

    OQS_KEM *kem_probe = OQS_KEM_new(g_kem_alg);
    if (!kem_probe) { fprintf(stderr, "Unknown KEM: %s\n", g_kem_alg); return 1; }
    g_pk_len = kem_probe->length_public_key;
    g_sk_len = kem_probe->length_secret_key;
    g_ct_len = kem_probe->length_ciphertext;
    g_ss_len = kem_probe->length_shared_secret;
    OQS_KEM_free(kem_probe);

    if (sig_init(&g_sig_ctx_template, g_sig_alg) < 0) {
        fprintf(stderr, "Unknown SIG: %s\n", g_sig_alg);
        return 1;
    }
    size_t sig_wire = g_sig_ctx_template.sig_wire_len;
    int sig_frames = (sig_wire + FRAME_PAYLOAD - 1) / FRAME_PAYLOAD;
    sig_free_ctx(&g_sig_ctx_template);

    int kem_pk_frames = (g_pk_len + FRAME_PAYLOAD - 1) / FRAME_PAYLOAD;
    int kem_ct_frames = (g_ct_len + FRAME_PAYLOAD - 1) / FRAME_PAYLOAD;

    printf("\n=== Hybrid: KEM=%s + SIG=%s | CAN XL on vcan0 | trials=%d ===\n",
           g_kem_alg, g_sig_alg, n_trials);
    printf("KEM PK %zu B (%d frames) | KEM CT %zu B (%d frames) | SIG wire %zu B (%d frames) | payload/frame=%d B\n",
           g_pk_len, kem_pk_frames, g_ct_len, kem_ct_frames,
           sig_wire, sig_frames, FRAME_PAYLOAD);
    printf("Total handshake frames: %d  (PK + SIG + CT)\n",
           kem_pk_frames + sig_frames + kem_ct_frames);

    int p1[2], p2[2];
    pipe(p1); pipe(p2);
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

    print_stats("Handshake total",   ecu2_hs,     n_trials);
    print_stats("Sign (ECU2)",       ecu2_sign,   n_trials);
    print_stats("Verify (ECU1)",     ecu1_verify, n_trials);
    print_stats("Encaps (ECU1)",     ecu1_enc,    n_trials);
    print_stats("Decaps (ECU2)",     ecu2_dec,    n_trials);

    free(ecu1_enc); free(ecu1_verify); free(ecu1_ss); free(ecu1_sig_ok);
    return 0;
}
