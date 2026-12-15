/*
 * handshake_matrix_probe.c — same protocol as handshake_matrix.c, but with
 * per-stage timeout instrumentation so we can answer "does the handshake
 * hang, and if so, at which stage?" under adversarial CAN traffic.
 *
 * Every blocking recv is guarded by poll() with a 100 ms deadline
 * (RECV_TIMEOUT_MS). If the deadline expires, we log the stage where the
 * hang happened and abort the trial. Both ECU processes track their own
 * stage in shared memory so the main process can dump per-trial diagnostics
 * to a CSV.
 *
 * Stages tracked (per ECU):
 *   ECU2:  PK_SEND, SIG_SEND, CT_RECV, DECAPS, DONE
 *   ECU1:  PK_RECV, SIG_RECV, VERIFY,  ENCAPS, CT_SEND, DONE
 *
 * Wire protocol identical to handshake_matrix.c. Only recv timeouts and
 * stage instrumentation are added.
 *
 * Build:
 *   gcc -O2 -o handshake_matrix_probe handshake_matrix_probe.c -loqs -lcrypto
 *
 * Usage:
 *   ./handshake_matrix_probe <kem_alg> <sig_alg> <trials> [--dump <csv_path>] [--timeout_ms N]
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
#include <poll.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <linux/can.h>
#include <linux/can/raw.h>
#include <oqs/oqs.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/pem.h>
#include <openssl/kdf.h>
#include <openssl/param_build.h>
#include <openssl/core_names.h>
#include <openssl/err.h>

#define CAN_ID_PK     0x100
#define CAN_ID_CT     0x101
#define CAN_ID_SIG    0x102
#define FRAME_LEN     64
#define MAX_TRIALS    1000
#define DEFAULT_RECV_TIMEOUT_MS  100

/* Per-ECU stage codes. ECU1 and ECU2 have disjoint stage spaces so a single
 * CSV column can carry either without ambiguity. Encoded as strings on dump. */
enum ecu2_stage {
    E2_INIT = 0,
    E2_PK_SEND,
    E2_SIG_SEND,
    E2_CT_RECV,
    E2_DECAPS,
    E2_DONE,
};

enum ecu1_stage {
    E1_INIT = 0,
    E1_PK_RECV,
    E1_SIG_RECV,
    E1_VERIFY,
    E1_ENCAPS,
    E1_CT_SEND,
    E1_DONE,
};

static const char *ecu2_stage_name(int s) {
    switch (s) {
    case E2_INIT: return "INIT";
    case E2_PK_SEND: return "PK_SEND";
    case E2_SIG_SEND: return "SIG_SEND";
    case E2_CT_RECV: return "CT_RECV";
    case E2_DECAPS: return "DECAPS";
    case E2_DONE: return "DONE";
    }
    return "?";
}
static const char *ecu1_stage_name(int s) {
    switch (s) {
    case E1_INIT: return "INIT";
    case E1_PK_RECV: return "PK_RECV";
    case E1_SIG_RECV: return "SIG_RECV";
    case E1_VERIFY: return "VERIFY";
    case E1_ENCAPS: return "ENCAPS";
    case E1_CT_SEND: return "CT_SEND";
    case E1_DONE: return "DONE";
    }
    return "?";
}

/* ====================================================================
 * ECDSA curve descriptors + KEM/SIG dispatch — copied verbatim from
 * handshake_matrix.c. See that file for detailed comments.
 * ==================================================================== */
typedef struct {
    const char *name;
    int   nid;
    size_t pk_len;
    size_t sk_len;
    size_t sig_max_len;
    size_t ss_len;
} ec_curve_t;

static const ec_curve_t EC_CURVES[] = {
    {"ECDSA-P256", NID_X9_62_prime256v1,   65, 32,  72, 32},
    {"ECDSA-P384", NID_secp384r1,          97, 48, 104, 48},
    {"ECDSA-P521", NID_secp521r1,         133, 66, 139, 66},
    {"ECDH-P256",  NID_X9_62_prime256v1,   65, 32,   0, 32},
};
#define N_EC_CURVES (sizeof(EC_CURVES) / sizeof(EC_CURVES[0]))

static const ec_curve_t *ec_lookup(const char *name) {
    for (size_t i = 0; i < N_EC_CURVES; i++)
        if (strcmp(name, EC_CURVES[i].name) == 0) return &EC_CURVES[i];
    return NULL;
}

static const EVP_MD *md_for_curve(const ec_curve_t *c) {
    if (c->nid == NID_secp384r1) return EVP_sha384();
    if (c->nid == NID_secp521r1) return EVP_sha512();
    return EVP_sha256();
}

#define ECDSA_DER_MAX  144

typedef enum { KEM_PQC, KEM_ECDH } kem_kind_t;
typedef struct {
    kem_kind_t kind;
    OQS_KEM *oqs;
    const ec_curve_t *curve;
    size_t pk_len, sk_len, ct_len, ss_len;
} kem_ctx_t;

static int kem_init(kem_ctx_t *k, const char *alg) {
    const ec_curve_t *c = ec_lookup(alg);
    if (c && strncmp(alg, "ECDH", 4) == 0) {
        k->kind = KEM_ECDH; k->oqs = NULL; k->curve = c;
        k->pk_len = c->pk_len; k->sk_len = c->sk_len;
        k->ct_len = c->pk_len; k->ss_len = c->ss_len;
        return 0;
    }
    k->kind = KEM_PQC; k->curve = NULL;
    k->oqs = OQS_KEM_new(alg);
    if (!k->oqs) return -1;
    k->pk_len = k->oqs->length_public_key;
    k->sk_len = k->oqs->length_secret_key;
    k->ct_len = k->oqs->length_ciphertext;
    k->ss_len = k->oqs->length_shared_secret;
    return 0;
}

static void kem_free_ctx(kem_ctx_t *k) {
    if (k->kind == KEM_PQC && k->oqs) OQS_KEM_free(k->oqs);
}

static int ecdh_keypair(const ec_curve_t *curve, uint8_t *pk_out, uint8_t *sk_out) {
    EC_KEY *eckey = EC_KEY_new_by_curve_name(curve->nid);
    if (!eckey || EC_KEY_generate_key(eckey) != 1) { if (eckey) EC_KEY_free(eckey); return -1; }
    const EC_POINT *pub = EC_KEY_get0_public_key(eckey);
    const EC_GROUP *g = EC_KEY_get0_group(eckey);
    size_t n = EC_POINT_point2oct(g, pub, POINT_CONVERSION_UNCOMPRESSED,
                                  pk_out, curve->pk_len, NULL);
    if (n != curve->pk_len) { EC_KEY_free(eckey); return -1; }
    BN_bn2binpad(EC_KEY_get0_private_key(eckey), sk_out, curve->sk_len);
    EC_KEY_free(eckey);
    return 0;
}

static int ecdh_derive(const ec_curve_t *curve,
                       const uint8_t *my_sk, const uint8_t *peer_pk,
                       uint8_t *ss_out) {
    EC_KEY *eckey = EC_KEY_new_by_curve_name(curve->nid);
    if (!eckey) return -1;
    BIGNUM *priv_bn = BN_bin2bn(my_sk, curve->sk_len, NULL);
    if (EC_KEY_set_private_key(eckey, priv_bn) != 1) {
        BN_free(priv_bn); EC_KEY_free(eckey); return -1;
    }
    BN_free(priv_bn);
    const EC_GROUP *group = EC_KEY_get0_group(eckey);
    EC_POINT *peer_point = EC_POINT_new(group);
    if (EC_POINT_oct2point(group, peer_point, peer_pk, curve->pk_len, NULL) != 1) {
        EC_POINT_free(peer_point); EC_KEY_free(eckey); return -1;
    }
    int n = ECDH_compute_key(ss_out, curve->ss_len, peer_point, eckey, NULL);
    EC_POINT_free(peer_point);
    EC_KEY_free(eckey);
    return (n == (int)curve->ss_len) ? 0 : -1;
}

static int kem_keypair(kem_ctx_t *k, uint8_t *pk, uint8_t *sk) {
    if (k->kind == KEM_PQC)
        return (OQS_KEM_keypair(k->oqs, pk, sk) == OQS_SUCCESS) ? 0 : -1;
    return ecdh_keypair(k->curve, pk, sk);
}

static int kem_encaps(kem_ctx_t *k, uint8_t *ct, uint8_t *ss, const uint8_t *peer_pk) {
    if (k->kind == KEM_PQC)
        return (OQS_KEM_encaps(k->oqs, ct, ss, peer_pk) == OQS_SUCCESS) ? 0 : -1;
    uint8_t eph_sk[128];
    if (ecdh_keypair(k->curve, ct, eph_sk) != 0) return -1;
    int rc = ecdh_derive(k->curve, eph_sk, peer_pk, ss);
    memset(eph_sk, 0, sizeof(eph_sk));
    return rc;
}

static int kem_decaps(kem_ctx_t *k, uint8_t *ss, const uint8_t *ct, const uint8_t *my_sk) {
    if (k->kind == KEM_PQC)
        return (OQS_KEM_decaps(k->oqs, ss, ct, my_sk) == OQS_SUCCESS) ? 0 : -1;
    return ecdh_derive(k->curve, my_sk, ct, ss);
}

typedef enum { SIG_PQC, SIG_ECDSA } sig_kind_t;
typedef struct {
    sig_kind_t kind;
    OQS_SIG *oqs;
    const ec_curve_t *curve;
    size_t pk_len, sk_len, sig_max_len, sig_wire_len;
} sig_ctx_t;

static int sig_init(sig_ctx_t *c, const char *alg) {
    const ec_curve_t *ec = ec_lookup(alg);
    if (ec && strncmp(alg, "ECDSA", 5) == 0) {
        c->kind = SIG_ECDSA; c->oqs = NULL; c->curve = ec;
        c->pk_len = ec->pk_len; c->sk_len = ec->sk_len;
        c->sig_max_len = ec->sig_max_len;
        c->sig_wire_len = 2 + c->sig_max_len;
        return 0;
    }
    c->kind = SIG_PQC; c->curve = NULL;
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

static int ecdsa_keypair(const ec_curve_t *curve, uint8_t *pk_out, uint8_t *sk_out) {
    EC_KEY *eckey = EC_KEY_new_by_curve_name(curve->nid);
    if (!eckey || EC_KEY_generate_key(eckey) != 1) { if (eckey) EC_KEY_free(eckey); return -1; }
    const EC_POINT *pub = EC_KEY_get0_public_key(eckey);
    const EC_GROUP *group = EC_KEY_get0_group(eckey);
    size_t n = EC_POINT_point2oct(group, pub, POINT_CONVERSION_UNCOMPRESSED,
                                  pk_out, curve->pk_len, NULL);
    if (n != curve->pk_len) { EC_KEY_free(eckey); return -1; }
    BN_bn2binpad(EC_KEY_get0_private_key(eckey), sk_out, curve->sk_len);
    EC_KEY_free(eckey);
    return 0;
}

static EVP_PKEY *ecdsa_pkey_from_priv(const ec_curve_t *curve,
                                      const uint8_t *sk, size_t sk_len,
                                      const uint8_t *pk, size_t pk_len) {
    EC_KEY *eckey = EC_KEY_new_by_curve_name(curve->nid);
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

static EVP_PKEY *ecdsa_pkey_from_pub(const ec_curve_t *curve,
                                     const uint8_t *pk, size_t pk_len) {
    EC_KEY *eckey = EC_KEY_new_by_curve_name(curve->nid);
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
    if (c->kind == SIG_PQC)
        return (OQS_SIG_keypair(c->oqs, pk, sk) == OQS_SUCCESS) ? 0 : -1;
    return ecdsa_keypair(c->curve, pk, sk);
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
    EVP_PKEY *pkey = ecdsa_pkey_from_priv(c->curve, sk, c->sk_len, pk_for_ecdsa, c->pk_len);
    if (!pkey) return -1;
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    EVP_DigestSignInit(md, NULL, md_for_curve(c->curve), NULL, pkey);
    EVP_DigestSignUpdate(md, msg, msg_len);
    size_t der_len = ECDSA_DER_MAX;
    uint8_t der[ECDSA_DER_MAX];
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
    if (c->kind == SIG_PQC)
        return (OQS_SIG_verify(c->oqs, msg, msg_len, sig_buf + 2, inner_len, pk) == OQS_SUCCESS) ? 0 : -1;
    EVP_PKEY *pkey = ecdsa_pkey_from_pub(c->curve, pk, c->pk_len);
    if (!pkey) return -1;
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    EVP_DigestVerifyInit(md, NULL, md_for_curve(c->curve), NULL, pkey);
    EVP_DigestVerifyUpdate(md, msg, msg_len);
    int rc = EVP_DigestVerifyFinal(md, sig_buf + 2, inner_len);
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(pkey);
    return (rc == 1) ? 0 : -1;
}

/* ====================================================================
 * Globals + CAN helpers
 * ==================================================================== */
static char g_kem_alg[64], g_sig_alg[64];
static int  g_timeout_ms = DEFAULT_RECV_TIMEOUT_MS;
static int  g_null_mode  = 0;    /* if set, skip all crypto ops (control experiment) */
static kem_ctx_t g_kem_probe;
static sig_ctx_t g_sig_probe;

static long us_diff(struct timespec a, struct timespec b) {
    return (b.tv_sec - a.tv_sec) * 1000000L + (b.tv_nsec - a.tv_nsec) / 1000L;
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

/* recv_msg with per-frame poll() deadline. Returns:
 *    >0  frames received (success)
 *    -1  timeout on some frame
 *    -2  read error */
static int recv_msg_timeout(int sock, uint32_t expected_id, uint8_t *buf,
                            size_t expected, int timeout_ms) {
    (void)expected_id;
    struct pollfd pfd = { .fd = sock, .events = POLLIN };
    struct canfd_frame fr;
    int frames_expected = (int)((expected + FRAME_LEN - 1) / FRAME_LEN);
    int frames = 0;
    size_t off = 0;
    while (frames < frames_expected) {
        int pr = poll(&pfd, 1, timeout_ms);
        if (pr <= 0) return -1;
        ssize_t rd = read(sock, &fr, sizeof(fr));
        if (rd <= 0) return -2;
        size_t chunk = (expected - off > FRAME_LEN) ? FRAME_LEN : (expected - off);
        memcpy(buf + off, fr.data, chunk);
        off += chunk;
        frames++;
    }
    return frames;
}

/* ====================================================================
 * ECU2 — responder. Tracks its own stage in `stage_arr[i]`.
 * ==================================================================== */
void ecu2(int pipe_r, int pipe_w, int n_trials,
          long *hs_total, int *ss_ok, int *stage_arr)
{
    kem_ctx_t kem; kem_init(&kem, g_kem_alg);
    sig_ctx_t sig; sig_init(&sig, g_sig_alg);

    uint8_t *pk = malloc(kem.pk_len), *sk = malloc(kem.sk_len);
    uint8_t *ct = malloc(kem.ct_len), *ss = malloc(kem.ss_len);
    uint8_t *sig_pk = malloc(sig.pk_len), *sig_sk = malloc(sig.sk_len);
    uint8_t *signature = malloc(sig.sig_wire_len);

    /* Warm-up (skipped in null mode) */
    if (!g_null_mode) {
        uint8_t *d_pk = malloc(kem.pk_len), *d_sk = malloc(kem.sk_len);
        kem_keypair(&kem, d_pk, d_sk); free(d_pk); free(d_sk);
        d_pk = malloc(sig.pk_len); d_sk = malloc(sig.sk_len);
        sig_keypair(&sig, d_pk, d_sk); free(d_pk); free(d_sk);
        sig_keypair(&sig, sig_pk, sig_sk);
    } else {
        memset(sig_pk, 0xAB, sig.pk_len);
        memset(sig_sk, 0xCD, sig.sk_len);
    }
    write(pipe_w, &sig.pk_len, sizeof(sig.pk_len));
    write(pipe_w, sig_pk, sig.pk_len);

    int rx_ct = open_can("vcan0", CAN_ID_CT);
    int tx = open_can("vcan0", 0);

    for (int i = 0; i < n_trials; i++) {
        stage_arr[i] = E2_INIT;
        if (g_null_mode) {
            /* Fill PK/SIG with deterministic dummy bytes; wire size preserved. */
            memset(pk, 0xAB, kem.pk_len);
            memset(signature, 0xCD, sig.sig_wire_len);
        } else {
            kem_keypair(&kem, pk, sk);
            size_t sig_len = sig.sig_wire_len;
            sig_sign(&sig, signature, &sig_len, pk, kem.pk_len, sig_sk, sig_pk);
        }

        char r = 1;
        write(pipe_w, &r, 1);
        read(pipe_r, &r, 1);

        struct timespec t0, t2;
        clock_gettime(CLOCK_MONOTONIC, &t0);

        stage_arr[i] = E2_PK_SEND;
        send_msg(tx, CAN_ID_PK, pk, kem.pk_len);
        stage_arr[i] = E2_SIG_SEND;
        send_msg(tx, CAN_ID_SIG, signature, sig.sig_wire_len);

        stage_arr[i] = E2_CT_RECV;
        int rc = recv_msg_timeout(rx_ct, CAN_ID_CT, ct, kem.ct_len, g_timeout_ms);
        if (rc < 0) {
            clock_gettime(CLOCK_MONOTONIC, &t2);
            hs_total[i] = us_diff(t0, t2);
            ss_ok[i] = 0;
            continue;
        }

        stage_arr[i] = E2_DECAPS;
        if (!g_null_mode) {
            kem_decaps(&kem, ss, ct, sk);
        } else {
            memset(ss, 0, kem.ss_len);
        }
        clock_gettime(CLOCK_MONOTONIC, &t2);
        hs_total[i] = us_diff(t0, t2);
        stage_arr[i] = E2_DONE;

        long s = 0; for (int k = 0; k < 8; k++) s = s*31 + ss[k];
        ss_ok[i] = (int)(s & 0x7fffffff);
    }

    free(pk); free(sk); free(ct); free(ss);
    free(sig_pk); free(sig_sk); free(signature);
    kem_free_ctx(&kem);
    sig_free_ctx(&sig);
}

/* ====================================================================
 * ECU1 — initiator. Also tracks stage in `stage_arr[i]`.
 * ==================================================================== */
void ecu1(int pipe_r, int pipe_w, int n_trials,
          long *hs_local, int *ss_ok, int *sig_ok, int *stage_arr)
{
    kem_ctx_t kem; kem_init(&kem, g_kem_alg);
    sig_ctx_t sig; sig_init(&sig, g_sig_alg);

    uint8_t *pk = malloc(kem.pk_len), *ct = malloc(kem.ct_len), *ss = malloc(kem.ss_len);
    uint8_t *sig_pk = malloc(sig.pk_len);
    uint8_t *signature = malloc(sig.sig_wire_len);

    if (!g_null_mode) {
        uint8_t *d_pk = malloc(kem.pk_len), *d_sk = malloc(kem.sk_len);
        kem_keypair(&kem, d_pk, d_sk); free(d_pk); free(d_sk);
        d_pk = malloc(sig.pk_len); d_sk = malloc(sig.sk_len);
        sig_keypair(&sig, d_pk, d_sk); free(d_pk); free(d_sk);
    }

    size_t received_pk_len;
    read(pipe_r, &received_pk_len, sizeof(received_pk_len));
    read(pipe_r, sig_pk, received_pk_len);

    int rx_pk = open_can("vcan0", CAN_ID_PK);
    int rx_sig = open_can("vcan0", CAN_ID_SIG);
    int tx = open_can("vcan0", 0);

    for (int i = 0; i < n_trials; i++) {
        stage_arr[i] = E1_INIT;

        char r = 1;
        read(pipe_r, &r, 1);
        write(pipe_w, &r, 1);

        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);

        stage_arr[i] = E1_PK_RECV;
        int rc = recv_msg_timeout(rx_pk, CAN_ID_PK, pk, kem.pk_len, g_timeout_ms);
        if (rc < 0) { clock_gettime(CLOCK_MONOTONIC, &t1); hs_local[i] = us_diff(t0, t1); ss_ok[i] = sig_ok[i] = 0; continue; }

        stage_arr[i] = E1_SIG_RECV;
        rc = recv_msg_timeout(rx_sig, CAN_ID_SIG, signature, sig.sig_wire_len, g_timeout_ms);
        if (rc < 0) { clock_gettime(CLOCK_MONOTONIC, &t1); hs_local[i] = us_diff(t0, t1); ss_ok[i] = sig_ok[i] = 0; continue; }

        stage_arr[i] = E1_VERIFY;
        if (g_null_mode) {
            sig_ok[i] = 1;   /* skipped */
        } else {
            int vr = sig_verify(&sig, pk, kem.pk_len, signature, sig.sig_wire_len, sig_pk);
            sig_ok[i] = (vr == 0) ? 1 : 0;
        }

        stage_arr[i] = E1_ENCAPS;
        if (g_null_mode) {
            memset(ct, 0xEF, kem.ct_len);
            memset(ss, 0, kem.ss_len);
        } else {
            kem_encaps(&kem, ct, ss, pk);
        }

        stage_arr[i] = E1_CT_SEND;
        send_msg(tx, CAN_ID_CT, ct, kem.ct_len);

        clock_gettime(CLOCK_MONOTONIC, &t1);
        hs_local[i] = us_diff(t0, t1);
        stage_arr[i] = E1_DONE;

        long s = 0; for (int k = 0; k < 8; k++) s = s*31 + ss[k];
        ss_ok[i] = (int)(s & 0x7fffffff);
    }

    free(pk); free(ct); free(ss);
    free(sig_pk); free(signature);
    kem_free_ctx(&kem);
    sig_free_ctx(&sig);
}

/* ====================================================================
 * Per-trial dump
 * ==================================================================== */
static void dump_trials_csv(const char *path, const char *kem_alg,
                            const char *sig_alg, int n_trials,
                            const long *hs, const int *ss_e1, const int *ss_e2,
                            const int *sig_ok, const int *stage_e1, const int *stage_e2)
{
    FILE *f = fopen(path, "a");
    if (!f) { fprintf(stderr, "warning: could not open dump file '%s'\n", path); return; }
    fseek(f, 0, SEEK_END);
    if (ftell(f) == 0) {
        fprintf(f, "kem,sig,trial,hs_us,ecu1_stage,ecu2_stage,ss_match,sig_verify,completed\n");
    }
    for (int i = 0; i < n_trials; i++) {
        int completed = (stage_e1[i] == E1_DONE) && (stage_e2[i] == E2_DONE);
        int ss_match = (ss_e1[i] == ss_e2[i]) ? 1 : 0;
        fprintf(f, "%s,%s,%d,%ld,%s,%s,%d,%d,%d\n",
                kem_alg, sig_alg, i, hs[i],
                ecu1_stage_name(stage_e1[i]),
                ecu2_stage_name(stage_e2[i]),
                ss_match, sig_ok[i], completed);
    }
    fclose(f);
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <kem_alg> <sig_alg> [trials] [--dump <csv>] [--timeout_ms N] [--null]\n", argv[0]);
        fprintf(stderr, "  --null : skip all cryptographic operations (control experiment)\n");
        fprintf(stderr, "           preserves wire sizes and recv patterns; measures pure protocol behavior\n");
        return 1;
    }
    const char *kem_alg = argv[1];
    const char *sig_alg = argv[2];
    int n_trials = (argc > 3) ? atoi(argv[3]) : 1;
    if (n_trials > MAX_TRIALS) n_trials = MAX_TRIALS;
    if (n_trials < 1) n_trials = 1;

    const char *dump_path = NULL;
    for (int i = 4; i < argc; i++) {
        if (strcmp(argv[i], "--dump") == 0 && i + 1 < argc) {
            dump_path = argv[i + 1]; i++;
        } else if (strcmp(argv[i], "--timeout_ms") == 0 && i + 1 < argc) {
            g_timeout_ms = atoi(argv[i + 1]); i++;
        } else if (strcmp(argv[i], "--null") == 0) {
            g_null_mode = 1;
        }
    }

    strncpy(g_kem_alg, kem_alg, sizeof(g_kem_alg)-1);
    strncpy(g_sig_alg, sig_alg, sizeof(g_sig_alg)-1);

    if (kem_init(&g_kem_probe, g_kem_alg) < 0) {
        fprintf(stderr, "Unknown KEM: %s\n", g_kem_alg); return 1;
    }
    if (sig_init(&g_sig_probe, g_sig_alg) < 0) {
        fprintf(stderr, "Unknown SIG: %s\n", g_sig_alg); return 1;
    }
    kem_free_ctx(&g_kem_probe);
    sig_free_ctx(&g_sig_probe);

    printf("\n=== Matrix PROBE: KEM=%s + SIG=%s | trials=%d | timeout=%d ms%s ===\n",
           g_kem_alg, g_sig_alg, n_trials, g_timeout_ms,
           g_null_mode ? " | NULL CONTROL (no crypto)" : "");

    int p1[2], p2[2];
    pipe(p1); pipe(p2);
    long *ecu2_hs    = mmap(NULL, sizeof(long)*MAX_TRIALS, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    int  *ecu2_ss    = mmap(NULL, sizeof(int)*MAX_TRIALS,  PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    int  *ecu2_stage = mmap(NULL, sizeof(int)*MAX_TRIALS,  PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    long *ecu1_hs    = malloc(sizeof(long)*n_trials);
    int  *ecu1_ss    = malloc(sizeof(int)*n_trials);
    int  *ecu1_sigok = malloc(sizeof(int)*n_trials);
    int  *ecu1_stage = malloc(sizeof(int)*n_trials);

    pid_t ecu2_pid = fork();
    if (ecu2_pid == 0) {
        close(p1[0]); close(p2[1]);
        ecu2(p2[0], p1[1], n_trials, ecu2_hs, ecu2_ss, ecu2_stage);
        exit(0);
    }
    close(p1[1]); close(p2[0]);
    ecu1(p1[0], p2[1], n_trials, ecu1_hs, ecu1_ss, ecu1_sigok, ecu1_stage);
    waitpid(ecu2_pid, NULL, 0);

    int completed = 0, hung = 0;
    int hung_by_stage_e1[E1_DONE+1] = {0};
    int hung_by_stage_e2[E2_DONE+1] = {0};
    for (int i = 0; i < n_trials; i++) {
        int done = (ecu1_stage[i] == E1_DONE) && (ecu2_stage[i] == E2_DONE);
        if (done) completed++;
        else {
            hung++;
            if (ecu1_stage[i] < E1_DONE) hung_by_stage_e1[ecu1_stage[i]]++;
            if (ecu2_stage[i] < E2_DONE) hung_by_stage_e2[ecu2_stage[i]]++;
        }
    }

    printf("Completed: %d/%d   Hung: %d/%d\n", completed, n_trials, hung, n_trials);
    if (hung) {
        printf("ECU1 hangs by stage: PK_RECV=%d SIG_RECV=%d VERIFY=%d ENCAPS=%d CT_SEND=%d\n",
               hung_by_stage_e1[E1_PK_RECV], hung_by_stage_e1[E1_SIG_RECV],
               hung_by_stage_e1[E1_VERIFY], hung_by_stage_e1[E1_ENCAPS],
               hung_by_stage_e1[E1_CT_SEND]);
        printf("ECU2 hangs by stage: PK_SEND=%d SIG_SEND=%d CT_RECV=%d DECAPS=%d\n",
               hung_by_stage_e2[E2_PK_SEND], hung_by_stage_e2[E2_SIG_SEND],
               hung_by_stage_e2[E2_CT_RECV], hung_by_stage_e2[E2_DECAPS]);
    }

    if (dump_path) {
        dump_trials_csv(dump_path, g_kem_alg, g_sig_alg, n_trials,
                        ecu2_hs, ecu1_ss, ecu2_ss, ecu1_sigok,
                        ecu1_stage, ecu2_stage);
        printf("Dumped %d trials to %s\n", n_trials, dump_path);
    }

    free(ecu1_hs); free(ecu1_ss); free(ecu1_sigok); free(ecu1_stage);
    return 0;
}