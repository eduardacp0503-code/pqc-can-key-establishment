/*
 * handshake_matrix.c — Cross-family authenticated handshake over vcan0.
 *
 * Extends handshake_hybrid.c: the KEM can also be ECDH-P256 (in addition to
 * every PQC KEM in liboqs), so we can run the full cross-matrix of viable
 * KEMs against every available signature algorithm.
 *
 * Supported KEMs:
 *   PQC:       ML-KEM-512, ML-KEM-768, ML-KEM-1024  (via liboqs)
 *   Classical: ECDH-P256                            (via OpenSSL)
 *
 * Supported SIGs:
 *   PQC:       Falcon-512/1024, ML-DSA-{44,65,87}   (via liboqs)
 *   Classical: ECDSA-{P256,P384,P521}               (via OpenSSL)
 *
 * Wire protocol (per trial, unchanged from handshake_hybrid.c):
 *   ECU2 -> ECU1 : KEM_pk     (CAN ID 0x100, fragmented)
 *   ECU2 -> ECU1 : signature  (CAN ID 0x102, fragmented; length-prefixed)
 *   ECU1 -> ECU2 : KEM_ct     (CAN ID 0x101, fragmented)
 *
 * Build:
 *   gcc -O2 -o handshake_matrix handshake_matrix.c -loqs -lcrypto
 *
 * Usage:
 *   ./handshake_matrix <kem_alg> <sig_alg> <trials>
 *
 * Examples:
 *   ./handshake_matrix ML-KEM-768 Falcon-512 20        # full PQC
 *   ./handshake_matrix ML-KEM-768 ECDSA-P256 20        # PQC KEM + classical auth
 *   ./handshake_matrix ECDH-P256  ML-DSA-44 20         # classical KEM + PQC auth
 *   ./handshake_matrix ECDH-P256  ECDSA-P256 20        # full classical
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
#include <openssl/kdf.h>
#include <openssl/param_build.h>
#include <openssl/core_names.h>
#include <openssl/err.h>

#define CAN_ID_PK     0x100
#define CAN_ID_CT     0x101
#define CAN_ID_SIG    0x102
#define FRAME_LEN     64
#define MAX_TRIALS    1000

/* ====================================================================
 * ECDSA curve descriptors (shared between SIG and KEM)
 * ==================================================================== */
typedef struct {
    const char *name;
    int   nid;
    size_t pk_len;
    size_t sk_len;
    size_t sig_max_len;
    size_t ss_len;    /* only meaningful for ECDH usage */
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

/* ====================================================================
 * KEM abstraction — PQC (liboqs) or ECDH (OpenSSL EC_KEY)
 * ==================================================================== */
typedef enum { KEM_PQC, KEM_ECDH } kem_kind_t;

typedef struct {
    kem_kind_t kind;
    OQS_KEM *oqs;                 /* KEM_PQC */
    const ec_curve_t *curve;      /* KEM_ECDH */
    size_t pk_len, sk_len, ct_len, ss_len;
} kem_ctx_t;

static int kem_init(kem_ctx_t *k, const char *alg) {
    const ec_curve_t *c = ec_lookup(alg);
    if (c && strncmp(alg, "ECDH", 4) == 0) {
        k->kind = KEM_ECDH;
        k->oqs = NULL;
        k->curve = c;
        k->pk_len = c->pk_len;
        k->sk_len = c->sk_len;
        k->ct_len = c->pk_len;   /* ephemeral EC pub key */
        k->ss_len = c->ss_len;
        return 0;
    }
    k->kind = KEM_PQC;
    k->curve = NULL;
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

/* Derive shared secret between local private key and peer public key.
 * Uses raw ECDH (x-coordinate), padded to curve->ss_len bytes. */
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
    if (k->kind == KEM_PQC) {
        return (OQS_KEM_keypair(k->oqs, pk, sk) == OQS_SUCCESS) ? 0 : -1;
    }
    return ecdh_keypair(k->curve, pk, sk);
}

/* Encaps: for PQC, one-shot. For ECDH, gen ephemeral + derive with peer_pk. */
static int kem_encaps(kem_ctx_t *k, uint8_t *ct, uint8_t *ss, const uint8_t *peer_pk) {
    if (k->kind == KEM_PQC) {
        return (OQS_KEM_encaps(k->oqs, ct, ss, peer_pk) == OQS_SUCCESS) ? 0 : -1;
    }
    /* ECDH: ephemeral keypair; ct = ephemeral pub, ss = ECDH(my_priv, peer_pub) */
    uint8_t eph_sk[128];
    if (ecdh_keypair(k->curve, ct, eph_sk) != 0) return -1;
    int rc = ecdh_derive(k->curve, eph_sk, peer_pk, ss);
    /* wipe stack copy of eph_sk (best-effort) */
    memset(eph_sk, 0, sizeof(eph_sk));
    return rc;
}

/* Decaps: for PQC, one-shot. For ECDH, derive with my_sk and peer_ct (= their pub). */
static int kem_decaps(kem_ctx_t *k, uint8_t *ss, const uint8_t *ct, const uint8_t *my_sk) {
    if (k->kind == KEM_PQC) {
        return (OQS_KEM_decaps(k->oqs, ss, ct, my_sk) == OQS_SUCCESS) ? 0 : -1;
    }
    return ecdh_derive(k->curve, my_sk, ct, ss);
}

/* ====================================================================
 * Signature abstraction — PQC (liboqs) or ECDSA (OpenSSL EC_KEY)
 * ==================================================================== */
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
        c->kind = SIG_ECDSA;
        c->oqs = NULL;
        c->curve = ec;
        c->pk_len = ec->pk_len;
        c->sk_len = ec->sk_len;
        c->sig_max_len = ec->sig_max_len;
        c->sig_wire_len = 2 + c->sig_max_len;
        return 0;
    }
    c->kind = SIG_PQC;
    c->curve = NULL;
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
    if (c->kind == SIG_PQC) {
        return (OQS_SIG_keypair(c->oqs, pk, sk) == OQS_SUCCESS) ? 0 : -1;
    }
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
    if (c->kind == SIG_PQC) {
        return (OQS_SIG_verify(c->oqs, msg, msg_len, sig_buf + 2, inner_len, pk) == OQS_SUCCESS) ? 0 : -1;
    }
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
static kem_ctx_t g_kem_probe;
static sig_ctx_t g_sig_probe;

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

/* ====================================================================
 * ECU2 — responder. Long-term SIG keypair + per-trial KEM keypair.
 * ==================================================================== */
void ecu2(int pipe_r, int pipe_w, int n_trials,
          long *hs_total, long *sign_arr, long *dec_arr, int *ss_ok)
{
    kem_ctx_t kem; kem_init(&kem, g_kem_alg);
    sig_ctx_t sig; sig_init(&sig, g_sig_alg);

    uint8_t *pk = malloc(kem.pk_len), *sk = malloc(kem.sk_len);
    uint8_t *ct = malloc(kem.ct_len), *ss = malloc(kem.ss_len);
    uint8_t *sig_pk = malloc(sig.pk_len), *sig_sk = malloc(sig.sk_len);
    uint8_t *signature = malloc(sig.sig_wire_len);

    /* Warm-up */
    { uint8_t *d_pk = malloc(kem.pk_len), *d_sk = malloc(kem.sk_len);
      kem_keypair(&kem, d_pk, d_sk); free(d_pk); free(d_sk); }
    { uint8_t *d_pk = malloc(sig.pk_len), *d_sk = malloc(sig.sk_len);
      sig_keypair(&sig, d_pk, d_sk); free(d_pk); free(d_sk); }

    /* Long-term SIG keypair (factory-provisioned) */
    sig_keypair(&sig, sig_pk, sig_sk);
    write(pipe_w, &sig.pk_len, sizeof(sig.pk_len));
    write(pipe_w, sig_pk, sig.pk_len);

    int rx_ct = open_can("vcan0", CAN_ID_CT);
    int tx = open_can("vcan0", 0);

    for (int i = 0; i < n_trials; i++) {
        kem_keypair(&kem, pk, sk);

        struct timespec ts_sign0, ts_sign1;
        size_t sig_len = sig.sig_wire_len;
        clock_gettime(CLOCK_MONOTONIC, &ts_sign0);
        sig_sign(&sig, signature, &sig_len, pk, kem.pk_len, sig_sk, sig_pk);
        clock_gettime(CLOCK_MONOTONIC, &ts_sign1);
        sign_arr[i] = us_diff(ts_sign0, ts_sign1);

        char r = 1;
        write(pipe_w, &r, 1);
        read(pipe_r, &r, 1);

        struct timespec t0, t1, t2;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        send_msg(tx, CAN_ID_PK, pk, kem.pk_len);
        send_msg(tx, CAN_ID_SIG, signature, sig.sig_wire_len);
        recv_msg(rx_ct, CAN_ID_CT, ct, kem.ct_len);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        kem_decaps(&kem, ss, ct, sk);
        clock_gettime(CLOCK_MONOTONIC, &t2);
        hs_total[i] = us_diff(t0, t2);
        dec_arr[i]  = us_diff(t1, t2);

        long s = 0; for (int k = 0; k < 8; k++) s = s*31 + ss[k];
        ss_ok[i] = (int)(s & 0x7fffffff);
    }

    free(pk); free(sk); free(ct); free(ss);
    free(sig_pk); free(sig_sk); free(signature);
    kem_free_ctx(&kem);
    sig_free_ctx(&sig);
}

/* ====================================================================
 * ECU1 — initiator. Receives SIG_pk once, then verify+encaps per trial.
 * ==================================================================== */
void ecu1(int pipe_r, int pipe_w, int n_trials,
          long *enc_arr, long *verify_arr, int *ss_ok, int *sig_ok)
{
    kem_ctx_t kem; kem_init(&kem, g_kem_alg);
    sig_ctx_t sig; sig_init(&sig, g_sig_alg);

    uint8_t *pk = malloc(kem.pk_len), *ct = malloc(kem.ct_len), *ss = malloc(kem.ss_len);
    uint8_t *sig_pk = malloc(sig.pk_len);
    uint8_t *signature = malloc(sig.sig_wire_len);

    /* Warm-up */
    { uint8_t *d_pk = malloc(kem.pk_len), *d_sk = malloc(kem.sk_len);
      kem_keypair(&kem, d_pk, d_sk); free(d_pk); free(d_sk); }
    { uint8_t *d_pk = malloc(sig.pk_len), *d_sk = malloc(sig.sk_len);
      sig_keypair(&sig, d_pk, d_sk); free(d_pk); free(d_sk); }

    size_t received_pk_len;
    read(pipe_r, &received_pk_len, sizeof(received_pk_len));
    read(pipe_r, sig_pk, received_pk_len);

    int rx_pk = open_can("vcan0", CAN_ID_PK);
    int rx_sig = open_can("vcan0", CAN_ID_SIG);
    int tx = open_can("vcan0", 0);

    for (int i = 0; i < n_trials; i++) {
        char r = 1;
        read(pipe_r, &r, 1);
        write(pipe_w, &r, 1);

        recv_msg(rx_pk, CAN_ID_PK, pk, kem.pk_len);
        recv_msg(rx_sig, CAN_ID_SIG, signature, sig.sig_wire_len);

        struct timespec ts_v0, ts_v1, t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &ts_v0);
        int rc = sig_verify(&sig, pk, kem.pk_len, signature, sig.sig_wire_len, sig_pk);
        clock_gettime(CLOCK_MONOTONIC, &ts_v1);
        verify_arr[i] = us_diff(ts_v0, ts_v1);
        sig_ok[i] = (rc == 0) ? 1 : 0;

        clock_gettime(CLOCK_MONOTONIC, &t0);
        kem_encaps(&kem, ct, ss, pk);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        send_msg(tx, CAN_ID_CT, ct, kem.ct_len);
        enc_arr[i] = us_diff(t0, t1);

        long s = 0; for (int k = 0; k < 8; k++) s = s*31 + ss[k];
        ss_ok[i] = (int)(s & 0x7fffffff);
    }

    free(pk); free(ct); free(ss);
    free(sig_pk); free(signature);
    kem_free_ctx(&kem);
    sig_free_ctx(&sig);
}

/* Append one CSV row per trial to `path`. If the file is empty (or new),
 * write a header line first. */
static void dump_trials_csv(const char *path,
                            const char *kem_alg, const char *sig_alg,
                            int n_trials,
                            const long *hs, const long *sign,
                            const long *verify, const long *encaps,
                            const long *decaps)
{
    FILE *f = fopen(path, "a");
    if (!f) {
        fprintf(stderr, "warning: could not open dump file '%s'\n", path);
        return;
    }
    fseek(f, 0, SEEK_END);
    if (ftell(f) == 0) {
        fprintf(f, "kem,sig,trial,hs_us,sign_us,verify_us,encaps_us,decaps_us\n");
    }
    for (int i = 0; i < n_trials; i++) {
        fprintf(f, "%s,%s,%d,%ld,%ld,%ld,%ld,%ld\n",
                kem_alg, sig_alg, i,
                hs[i], sign[i], verify[i], encaps[i], decaps[i]);
    }
    fclose(f);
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
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <kem_alg> <sig_alg> [trials] [--dump <csv_path>]\n", argv[0]);
        fprintf(stderr, "KEMs:  ML-KEM-512, ML-KEM-768, ML-KEM-1024, ECDH-P256\n");
        fprintf(stderr, "SIGs:  ECDSA-P{256,384,521}, Falcon-{512,1024}, ML-DSA-{44,65,87}\n");
        fprintf(stderr, "--dump: append per-trial CSV rows to <csv_path>. Header is\n");
        fprintf(stderr, "        auto-added if the file is empty.\n");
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
            dump_path = argv[i + 1];
            i++;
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

    size_t pk_len = g_kem_probe.pk_len;
    size_t ct_len = g_kem_probe.ct_len;
    size_t sig_wire = g_sig_probe.sig_wire_len;
    int kem_pk_frames = (pk_len + FRAME_LEN - 1) / FRAME_LEN;
    int kem_ct_frames = (ct_len + FRAME_LEN - 1) / FRAME_LEN;
    int sig_frames = (sig_wire + FRAME_LEN - 1) / FRAME_LEN;

    kem_free_ctx(&g_kem_probe);
    sig_free_ctx(&g_sig_probe);

    printf("\n=== Matrix hybrid: KEM=%s + SIG=%s | CAN FD on vcan0 | trials=%d ===\n",
           g_kem_alg, g_sig_alg, n_trials);
    printf("KEM PK %zu B (%d frames) | KEM CT %zu B (%d frames) | SIG wire %zu B (%d frames)\n",
           pk_len, kem_pk_frames, ct_len, kem_ct_frames, sig_wire, sig_frames);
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

    if (dump_path) {
        dump_trials_csv(dump_path, g_kem_alg, g_sig_alg, n_trials,
                        ecu2_hs, ecu2_sign, ecu1_verify, ecu1_enc, ecu2_dec);
        printf("Dumped %d trials to %s\n", n_trials, dump_path);
    }

    free(ecu1_enc); free(ecu1_verify); free(ecu1_ss); free(ecu1_sig_ok);
    return 0;
}
