/*
 * handshake_matrix_v4.c — v3 + ECU1 on a microcontroller (E2). 30/11/2026.
 *
 * Changes from handshake_matrix_v3.c (v3 is kept unchanged: it produced the E1 data):
 *   1. MAX_TRIALS 1000 -> 20000 (v3 silently capped larger runs at 1000).
 *   2. --remote-ecu1: this process runs ONLY ECU2 (on --iface-ecu2). ECU1 is the MCU
 *      firmware in code/e2_mcu/ecu1_fw on the same physical bus. Wire protocol and
 *      timed window of ECU2 are unchanged (PK 0x100, SIG 0x102, CT 0x101, ABORT 0x103).
 *      Added messages, both outside the timed window:
 *        0x104 SIG_PK   ECU2 -> ECU1, once per run: [len_hi len_lo] + long-term SIG pk +
 *                       [kem_pk_len_hi lo], fragmented in 64-byte frames (replaces the pipe of v3;
 *                       the MCU picks ML-DSA/ML-KEM from the two lengths).
 *        0x105 REPORT   ECU1 -> ECU2, one 64-byte frame:
 *                       [0] type 1=READY (after SIG_PK) 2=TRIAL
 *                       [1] status 0=ok 1=comm 2=aborted (verification failed)
 *                       [2..5] trial (LE u32)  [6..9] verify cycles  [10..13] encaps cycles
 *                       [14..17] ss hash (same 31-hash of ss[0..7] as v3, & 0x7fffffff)
 *                       [18..21] MCU clock in Hz  [22..25] cycles from 1st PK frame to last SIG frame
 *                       [26] flags (bit0 = RNG fallback, not the hardware TRNG)
 *      In remote mode there is no pipe synchronisation: ECU2 starts trial i+1 after
 *      it has the REPORT of trial i. verify_us/encaps_us come from the MCU cycle counts.
 *      CSV iface column = "mcu/<iface-ecu2>".
 *
 * ---- v3 description follows ----
 * handshake_matrix_v3.c — Cross-family authenticated handshake over a SocketCAN
 * interface (vcan0 or a physical can0), CAN FD or CAN XL, with explicit control of
 * warm-up, CPU placement and the timed window.
 *
 * Changes from handshake_matrix_v2.c (v2 is kept unchanged for the old data):
 *   1. ABORT on authentication failure (default). If ECU1's signature verification
 *      fails, ECU1 does NOT encapsulate; it sends a one-frame ABORT message
 *      (CAN ID / XL prio 0x103) and ECU2 stops the trial when it receives it.
 *      --no-abort restores the v2 behaviour (count the failure and continue).
 *   2. Per-trial status: ok | abort_verify | verify_fail (only with --no-abort) |
 *      ss_mismatch | comm_fail. Statistics are printed over the "ok" trials only,
 *      so a timing never mixes successful and failed exchanges.
 *   3. --tamper N: ECU2 flips one byte of the signature on every N-th trial
 *      (trials 0, N, 2N, ...), to exercise and time the abort path.
 *   4. --iface NAME: SocketCAN interface for both ECUs (default vcan0).
 *      --iface-ecu1 NAME / --iface-ecu2 NAME: one interface per ECU. On a physical
 *      bus use two adapters on the SAME bus (e.g. can0 for ECU1, can1 for ECU2), so
 *      every frame really crosses the wire; with a single interface the two
 *      processes would exchange frames through the kernel loopback.
 *   CSV gains two trailing columns: iface (ECU1/ECU2),status.
 *
 * Original description (v2):
 *
 * Derived from handshake_matrix.c. Every crypto routine (EC_KEY ECDH path,
 * ECDSA/PQC signature wire format, fragmentation, CAN IDs) is IDENTICAL to
 * handshake_matrix.c. With NO new options the behaviour and the timed windows
 * are identical to handshake_matrix.c (CAN FD, warm-up = one dummy KEM keypair
 * + one dummy SIG keypair per ECU, keygen+sign OUTSIDE the window), so old data
 * stays comparable. The CAN XL helpers (canxl_local, open_canxl, send_msg_xl,
 * recv_msg_xl) are copied verbatim from handshake_hybrid_xl.c.
 *
 * Supported KEMs:  ML-KEM-512/768/1024 (liboqs), ECDH-P256 (OpenSSL EC_KEY)
 * Supported SIGs:  Falcon-512/1024, ML-DSA-{44,65,87} (liboqs),
 *                  ECDSA-{P256,P384,P521} (OpenSSL), NONE (KEM-only)
 *
 * Wire protocol (per trial):
 *   ECU2 -> ECU1 : KEM_pk     (CAN ID / XL prio 0x100, fragmented)
 *   ECU2 -> ECU1 : signature  (0x102, fragmented; length-prefixed; omitted if NONE)
 *   ECU1 -> ECU2 : KEM_ct     (0x101, fragmented)   -- if the signature verifies
 *   ECU1 -> ECU2 : ABORT      (0x103, one frame)    -- if it does not (v3)
 *
 * Build:
 *   gcc -O2 -o handshake_matrix_v3 handshake_matrix_v3.c -loqs -lcrypto
 *
 * Usage:
 *   ./handshake_matrix_v2 <kem_alg> <sig_alg> [trials] [options]
 *
 * Options (may appear in any order after the positional args):
 *   --xl                 CAN XL transport (2048-B payload frames, prio
 *                        0x100/0x101/0x102, SDT 0x07, no filter). Default: CAN FD
 *                        (64-B frames, BRS, filters).
 *   sig_alg NONE         KEM-only handshake: no long-term SIG keypair, no signature
 *                        sent, no verify. sign_us=verify_us=0, sig_ok=1. Wire: PK, CT.
 *   --cold               ECU2 per-trial KEM keygen and signing move INSIDE the
 *                        timed window.
 *   --warmup none|keygen|all
 *                        keygen (default): one dummy KEM keypair + one dummy SIG
 *                        keypair in each ECU (= handshake_matrix.c).
 *                        all: in each ECU, before the trial loop, on dummy material:
 *                        KEM keypair+encaps+decaps and (if SIG != NONE) SIG
 *                        keypair+sign+verify of a 32-byte dummy message.
 *                        none: no warm-up at all.
 *   --cpu-ecu1 N         pin ECU1 (parent) to core N with sched_setaffinity
 *   --cpu-ecu2 N         pin ECU2 (child)  to core N. Default -1 = do not touch
 *                        affinity (inherits an external taskset).
 *   --dump <csv>         append per-trial rows; header written if file is empty:
 *       tag,kem,sig,transport,cold,warmup,cpu_ecu1,cpu_ecu2,trial,hs_us,
 *       keygen_us,sign_us,verify_us,encaps_us,decaps_us,ss_ok,sig_ok
 *   --tag <string>       free-text pass label (first CSV column; default "none")
 *
 * Timed windows (CLOCK_MONOTONIC, per trial):
 *   hs_us (ECU2): default: t0 = just before send PK (after keygen, sign and the
 *                 pipe sync); t2 = after decaps.  window = send PK, send SIG,
 *                 recv CT, decaps.
 *                 --cold: the pipe sync happens first, then t0 is taken BEFORE
 *                 kem_keypair; window = keygen, sign, send PK, send SIG, recv CT,
 *                 decaps.
 *   keygen_us (ECU2): duration of the per-trial kem_keypair (both modes).
 *   sign_us   (ECU2): duration of sig_sign (both modes).
 *   verify_us (ECU1): duration of sig_verify.
 *   encaps_us (ECU1): duration of kem_encaps (excludes sending CT).
 *   decaps_us (ECU2): duration of kem_decaps (after CT is received).
 *   Note: the pipe sync (ready/ack tokens between the processes) is never inside
 *   the window.
 *
 * Harness semantics kept from handshake_matrix.c: a signature-verify (or any
 * crypto) failure does NOT abort the run; it is counted and sig_ok/ss_ok are
 * recorded per trial. Failure counts are printed at the end.
 *
 * Examples:
 *   ./handshake_matrix_v2 ML-KEM-768 Falcon-512 500                    # = old harness
 *   taskset -c 0 ./handshake_matrix_v2 ML-KEM-768 ECDSA-P256 500 --dump t.csv
 *   ./handshake_matrix_v2 ML-KEM-768 ML-DSA-65 500 --xl --warmup all --cpu-ecu1 0 --cpu-ecu2 1
 *   ./handshake_matrix_v2 ECDH-P256 NONE 500 --warmup all --cpu-ecu1 0 --cpu-ecu2 1
 *   ./handshake_matrix_v2 ML-KEM-512 Falcon-512 1 --cold --warmup none --tag startup_fd
 *
 * Author: Eduarda C. Pissolatto, PUCRS / uOttawa Mitacs
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <sched.h>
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
#include <sys/time.h>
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
#include <openssl/rand.h>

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

#define CAN_ID_PK     0x100
#define CAN_ID_CT     0x101
#define CAN_ID_SIG    0x102
#define CAN_ID_ABORT  0x103   /* v3: ECU1 -> ECU2, authentication failed */
#define PRIO_PK       0x100
#define PRIO_CT       0x101
#define PRIO_SIG      0x102
#define PRIO_ABORT    0x103
#define SDT_CYBERSEC  0x07
#define FRAME_LEN     64      /* CAN FD payload */
#define FRAME_PAYLOAD 2048    /* CAN XL payload */
#define MAX_TRIALS    20000     /* v4 (v3: 1000) */
#define CAN_ID_SIGPK  0x104     /* v4: ECU2 -> MCU ECU1, long-term SIG pk, once per run */
#define CAN_ID_REPORT 0x105     /* v4: MCU ECU1 -> ECU2, READY / per-trial report */
static int g_remote = 0;        /* v4: --remote-ecu1 */
/* v4: in remote mode ECU2 fills ECU1's per-trial arrays from the REPORT frames */
static long *g_r_enc, *g_r_verify, *g_r_rxspan;
static int  *g_r_ss, *g_r_sig_ok, *g_r_st, g_r_rngfb;
static unsigned g_r_hz;

/* ====================================================================
 * Run options (set in main before fork; read-only afterwards)
 * ==================================================================== */
typedef enum { WARM_NONE = 0, WARM_KEYGEN = 1, WARM_ALL = 2 } warm_t;

static int    g_xl     = 0;
static int    g_cold   = 0;
static warm_t g_warmup = WARM_KEYGEN;
static int g_preinit_rng = 0;   /* --preinit-rng: draw random bytes once before the loop */
static int  g_abort  = 1;        /* v3: abort on verification failure (--no-abort = v2) */
static int  g_tamper = 0;        /* v3: --tamper N, corrupt the signature every N-th trial */
static char g_iface[IFNAMSIZ] = "vcan0";   /* v3: interface used by THIS process */
static char g_iface1[IFNAMSIZ] = "vcan0";  /* v3: --iface / --iface-ecu1 */
static char g_iface2[IFNAMSIZ] = "vcan0";  /* v3: --iface / --iface-ecu2 */
#define RX_ABORTED (-2)          /* v3: rx returned an ABORT message */
static int    g_cpu1   = -1, g_cpu2 = -1;
static char   g_tag[128] = "none";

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
 * Signature abstraction — PQC (liboqs), ECDSA (OpenSSL EC_KEY) or NONE
 * ==================================================================== */
typedef enum { SIG_PQC, SIG_ECDSA, SIG_NONE } sig_kind_t;

typedef struct {
    sig_kind_t kind;
    OQS_SIG *oqs;
    const ec_curve_t *curve;
    size_t pk_len, sk_len, sig_max_len, sig_wire_len;
} sig_ctx_t;

static int sig_init(sig_ctx_t *c, const char *alg) {
    if (strcmp(alg, "NONE") == 0) {
        c->kind = SIG_NONE;
        c->oqs = NULL;
        c->curve = NULL;
        c->pk_len = c->sk_len = c->sig_max_len = c->sig_wire_len = 0;
        return 0;
    }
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
    if (c->kind == SIG_NONE) return 0;
    if (c->kind == SIG_PQC) {
        return (OQS_SIG_keypair(c->oqs, pk, sk) == OQS_SUCCESS) ? 0 : -1;
    }
    return ecdsa_keypair(c->curve, pk, sk);
}

static int sig_sign(sig_ctx_t *c, uint8_t *out, size_t *out_len,
                    const uint8_t *msg, size_t msg_len,
                    const uint8_t *sk, const uint8_t *pk_for_ecdsa) {
    if (c->kind == SIG_NONE) { *out_len = 0; return 0; }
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
    if (c->kind == SIG_NONE) return 0;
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
 * Globals + helpers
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

/* malloc that never returns NULL for size 0 and zero-fills */
static uint8_t *zalloc(size_t n) {
    uint8_t *p = calloc(n ? n : 1, 1);
    if (!p) { perror("calloc"); exit(1); }
    return p;
}

static void *shm_alloc(size_t bytes) {
    void *p = mmap(NULL, bytes, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { perror("mmap"); exit(1); }
    return p;
}

/* pipe helpers (loop until all bytes moved; return 0 on success) */
static int pipe_put(int fd, const void *buf, size_t n) {
    const uint8_t *p = buf;
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w <= 0) return -1;
        p += w; n -= (size_t)w;
    }
    return 0;
}
static int pipe_get(int fd, void *buf, size_t n) {
    uint8_t *p = buf;
    while (n > 0) {
        ssize_t r = read(fd, p, n);
        if (r <= 0) return -1;
        p += r; n -= (size_t)r;
    }
    return 0;
}

static void pin_self(int cpu, const char *who) {
    if (cpu >= 0) {
        cpu_set_t set;
        CPU_ZERO(&set);
        CPU_SET(cpu, &set);
        if (sched_setaffinity(0, sizeof(set), &set) != 0) {
            fprintf(stderr, "warning: %s: sched_setaffinity(cpu %d) failed: ", who, cpu);
            perror("");
        }
    }
    fprintf(stderr, "[affinity] %s running on CPU %d (requested %d)\n",
            who, sched_getcpu(), cpu);
}

/* ====================================================================
 * CAN FD helpers (as handshake_matrix.c)
 * ==================================================================== */
/* Receive timeout so that a lost or rejected frame makes read() fail (counted
 * as a comm failure) instead of blocking the sweep forever. It does not
 * change any timed window. */
#define RCV_TIMEOUT_S 2
static void set_rcv_timeout(int s) {
    struct timeval tv = { .tv_sec = RCV_TIMEOUT_S, .tv_usec = 0 };
    if (setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0)
        perror("SO_RCVTIMEO");
}

static int open_can(const char *iface, uint32_t filter_id) {
    int s = socket(PF_CAN, SOCK_RAW, CAN_RAW);
    int en_fd = 1;
    setsockopt(s, SOL_CAN_RAW, CAN_RAW_FD_FRAMES, &en_fd, sizeof(en_fd));
    if (filter_id == CAN_ID_CT) {
        /* v3: the CT socket (ECU2) also receives ECU1's ABORT message. Only this
         * socket: the other sockets must not see ABORT frames (loopback). */
        struct can_filter f[2] = {
            {.can_id = CAN_ID_CT,    .can_mask = CAN_SFF_MASK},
            {.can_id = CAN_ID_ABORT, .can_mask = CAN_SFF_MASK}};
        setsockopt(s, SOL_CAN_RAW, CAN_RAW_FILTER, f, sizeof(f));
    } else if (filter_id) {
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
    set_rcv_timeout(s);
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
    (void)expected_id;
    struct canfd_frame fr;
    int frames_expected = (expected + FRAME_LEN - 1) / FRAME_LEN;
    int frames = 0;
    size_t off = 0;
    while (frames < frames_expected) {
        if (read(sock, &fr, sizeof(fr)) <= 0) return -1;
        if ((fr.can_id & CAN_SFF_MASK) == CAN_ID_ABORT) return RX_ABORTED;   /* v3 */
        size_t chunk = (expected - off > FRAME_LEN) ? FRAME_LEN : (expected - off);
        memcpy(buf + off, fr.data, chunk);
        off += chunk;
        frames++;
    }
    return frames;
}

/* ====================================================================
 * CAN XL helpers (verbatim from handshake_hybrid_xl.c)
 * ==================================================================== */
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
    set_rcv_timeout(s);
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
        if (expected_prio == PRIO_CT && fr.prio == PRIO_ABORT) return RX_ABORTED;   /* v3 */
        if (fr.prio != expected_prio) continue;
        size_t chunk = fr.len;
        if (off + chunk > expected) chunk = expected - off;
        memcpy(buf + off, fr.data, chunk);
        off += chunk;
        frames++;
    }
    return frames;
}

/* ---- transport dispatch (global flag g_xl) ---- */
static int open_sock(uint32_t filter_id) {
    return g_xl ? open_canxl(g_iface) : open_can(g_iface, filter_id);
}
static int tx_msg(int sock, uint32_t id, const uint8_t *buf, size_t len) {
    if (len == 0) return 0;
    return g_xl ? send_msg_xl(sock, id, buf, len) : send_msg(sock, id, buf, len);
}
static int rx_msg(int sock, uint32_t id, uint8_t *buf, size_t len) {
    if (len == 0) return 0;
    return g_xl ? recv_msg_xl(sock, id, buf, len) : recv_msg(sock, id, buf, len);
}

/* ---- v4: remote ECU1 (MCU) helpers; CAN FD only, outside every timed window ---- */
static uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
/* read REPORT frames until one of `type`; 0 ok, -1 timeout (socket has RCV_TIMEOUT_S) */
static int rx_report(int s, uint8_t type, uint8_t *out) {
    struct canfd_frame fr;
    for (int k = 0; k < 64; k++) {
        if (read(s, &fr, sizeof(fr)) <= 0) return -1;
        if ((fr.can_id & CAN_SFF_MASK) == CAN_ID_REPORT && fr.len >= 27 && fr.data[0] == type) {
            memcpy(out, fr.data, 64);
            return 0;
        }
    }
    return -1;
}
static int remote_provision(int tx, int rx_rep, const uint8_t *sig_pk, size_t pk_len, size_t kem_pk_len) {
    /* [sig_pk_len 2][sig_pk][kem_pk_len 2]: o firmware escolhe ML-DSA e ML-KEM por esses tamanhos */
    uint8_t *buf = zalloc(4 + pk_len), rep[64];
    buf[0] = (pk_len >> 8) & 0xff; buf[1] = pk_len & 0xff;
    memcpy(buf + 2, sig_pk, pk_len);
    buf[2 + pk_len] = (kem_pk_len >> 8) & 0xff; buf[3 + pk_len] = kem_pk_len & 0xff;
    int rc = -1;
    for (int attempt = 0; attempt < 5 && rc != 0; attempt++) {
        if (send_msg(tx, CAN_ID_SIGPK, buf, 4 + pk_len) < 0) continue;
        if (rx_report(rx_rep, 1, rep) == 0) {
            rc = 0;
            g_r_hz = le32(rep + 18);
            printf("MCU ECU1 ready (clock %u Hz, flags 0x%02x)\n", g_r_hz, rep[26]);
            fflush(stdout);
        }
    }
    free(buf);
    return rc;
}
static void remote_collect(int rx_rep, int i) {
    uint8_t rep[64];
    if (rx_report(rx_rep, 2, rep) != 0) { g_r_st[i] = 1; g_r_sig_ok[i] = 0; return; }
    uint32_t trial = le32(rep + 2), hz = le32(rep + 18);
    if (hz) g_r_hz = hz;
    double cyc_per_us = (g_r_hz ? g_r_hz : 1) / 1e6;
    if (trial != (uint32_t)i) {
        fprintf(stderr, "ECU2: REPORT of trial %u while expecting %d\n", trial, i);
        g_r_st[i] = 1; g_r_sig_ok[i] = 0; return;
    }
    g_r_st[i]     = rep[1];
    g_r_sig_ok[i] = (rep[1] != 2);
    g_r_verify[i] = (long)(le32(rep + 6) / cyc_per_us + 0.5);
    g_r_enc[i]    = (long)(le32(rep + 10) / cyc_per_us + 0.5);
    g_r_ss[i]     = (rep[1] == 0) ? (int)le32(rep + 14) : -1;
    g_r_rxspan[i] = (long)(le32(rep + 22) / cyc_per_us + 0.5);
    if (rep[26] & 1) g_r_rngfb++;
}

/* ====================================================================
 * Failure counters (shared, each slot written by a single process)
 * ==================================================================== */
enum { F_KEYGEN, F_SIGN, F_DECAPS, F_COMM2,      /* ECU2 */
       F_ENCAPS, F_VERIFY, F_COMM1,              /* ECU1 */
       F_N };

/* ====================================================================
 * Warm-up on dummy material
 * ==================================================================== */
static void warmup_ecu(kem_ctx_t *kem, sig_ctx_t *sig) {
    if (g_preinit_rng) {
        /* Initialize only the random generators (liboqs and OpenSSL), no
         * KEM/SIG operation, to test whether the first-call cost is RNG setup. */
        uint8_t rb[32];
        OQS_randombytes(rb, sizeof(rb));
        RAND_bytes(rb, sizeof(rb));
    }
    if (g_warmup == WARM_NONE) return;
    uint8_t *d_pk = zalloc(kem->pk_len), *d_sk = zalloc(kem->sk_len);
    kem_keypair(kem, d_pk, d_sk);
    if (g_warmup == WARM_ALL) {
        uint8_t *d_ct = zalloc(kem->ct_len), *d_ss = zalloc(kem->ss_len);
        uint8_t *d_ss2 = zalloc(kem->ss_len);
        kem_encaps(kem, d_ct, d_ss, d_pk);
        kem_decaps(kem, d_ss2, d_ct, d_sk);
        free(d_ct); free(d_ss); free(d_ss2);
    }
    free(d_pk); free(d_sk);

    if (sig->kind == SIG_NONE) return;
    uint8_t *s_pk = zalloc(sig->pk_len), *s_sk = zalloc(sig->sk_len);
    sig_keypair(sig, s_pk, s_sk);
    if (g_warmup == WARM_ALL) {
        uint8_t msg[32];
        memset(msg, 0xA5, sizeof(msg));
        uint8_t *s_sig = zalloc(sig->sig_wire_len);
        size_t sl = sig->sig_wire_len;
        sig_sign(sig, s_sig, &sl, msg, sizeof(msg), s_sk, s_pk);
        sig_verify(sig, msg, sizeof(msg), s_sig, sig->sig_wire_len, s_pk);
        free(s_sig);
    }
    free(s_pk); free(s_sk);
}

/* ====================================================================
 * ECU2 — responder. Long-term SIG keypair + per-trial KEM keypair.
 * ==================================================================== */
static void ecu2(int pipe_r, int pipe_w, int n_trials,
                 long *hs_total, long *keygen_arr, long *sign_arr,
                 long *dec_arr, int *ss_ok, long *fails, int *st2)
{
    kem_ctx_t kem; kem_init(&kem, g_kem_alg);
    sig_ctx_t sig; sig_init(&sig, g_sig_alg);

    uint8_t *pk = zalloc(kem.pk_len), *sk = zalloc(kem.sk_len);
    uint8_t *ct = zalloc(kem.ct_len), *ss = zalloc(kem.ss_len);
    uint8_t *sig_pk = zalloc(sig.pk_len), *sig_sk = zalloc(sig.sk_len);
    uint8_t *signature = zalloc(sig.sig_wire_len);

    warmup_ecu(&kem, &sig);

    /* Long-term SIG keypair (factory-provisioned); length 0 when SIG=NONE */
    if (sig_keypair(&sig, sig_pk, sig_sk) != 0) fails[F_KEYGEN]++;
    int rx_ct, tx, rx_rep = -1;
    if (g_remote) {
        /* v4: provision the MCU over the bus instead of the pipe */
        rx_ct  = open_sock(CAN_ID_CT);
        tx     = open_sock(0);
        rx_rep = open_sock(CAN_ID_REPORT);
        if (remote_provision(tx, rx_rep, sig_pk, sig.pk_len, kem.pk_len) != 0) {
            fprintf(stderr, "ECU2: MCU ECU1 did not answer READY to SIG_PK (0x104)\n");
            fails[F_COMM2]++;
        }
    } else {
        pipe_put(pipe_w, &sig.pk_len, sizeof(sig.pk_len));
        pipe_put(pipe_w, sig_pk, sig.pk_len);
        rx_ct = open_sock(CAN_ID_CT);
        tx = open_sock(0);
    }

    for (int i = 0; i < n_trials; i++) {
        struct timespec t0, t1, t2, tk0, tk1, ts_sign0, ts_sign1;
        size_t sig_len = sig.sig_wire_len;
        char r = 1;

        if (g_cold) {
            /* sync first (never inside the window), then t0 before keygen */
            if (!g_remote) {   /* v4: remote ECU1 is synchronised by its REPORT */
                pipe_put(pipe_w, &r, 1);
                pipe_get(pipe_r, &r, 1);
            }
            clock_gettime(CLOCK_MONOTONIC, &t0);
        }

        clock_gettime(CLOCK_MONOTONIC, &tk0);
        if (kem_keypair(&kem, pk, sk) != 0) fails[F_KEYGEN]++;
        clock_gettime(CLOCK_MONOTONIC, &tk1);
        keygen_arr[i] = us_diff(tk0, tk1);

        clock_gettime(CLOCK_MONOTONIC, &ts_sign0);
        if (sig_sign(&sig, signature, &sig_len, pk, kem.pk_len, sig_sk, sig_pk) != 0) fails[F_SIGN]++;
        clock_gettime(CLOCK_MONOTONIC, &ts_sign1);
        sign_arr[i] = us_diff(ts_sign0, ts_sign1);
        /* v3 --tamper N: flip one byte of the signature on trials 0, N, 2N, ... */
        if (g_tamper > 0 && (i % g_tamper) == 0 && sig.sig_wire_len > 2)
            signature[2 + (sig.sig_wire_len - 2) / 2] ^= 0x01;

        if (!g_cold) {
            if (!g_remote) {   /* v4 */
                pipe_put(pipe_w, &r, 1);
                pipe_get(pipe_r, &r, 1);
            }
            clock_gettime(CLOCK_MONOTONIC, &t0);
        }

        if (tx_msg(tx, CAN_ID_PK, pk, kem.pk_len) < 0) fails[F_COMM2]++;
        if (tx_msg(tx, CAN_ID_SIG, signature, sig.sig_wire_len) < 0) fails[F_COMM2]++;
        int rrc = rx_msg(rx_ct, CAN_ID_CT, ct, kem.ct_len);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        st2[i] = 0;
        if (rrc == RX_ABORTED) {
            /* v3: authentication failed at ECU1; no decapsulation, no key */
            st2[i] = 2;
            hs_total[i] = us_diff(t0, t1);   /* time until the ABORT arrived */
            dec_arr[i]  = 0;
            ss_ok[i]    = -1;
            if (g_remote) remote_collect(rx_rep, i);   /* v4 */
            continue;
        }
        if (rrc < 0) { fails[F_COMM2]++; st2[i] = 1; }
        if (kem_decaps(&kem, ss, ct, sk) != 0) fails[F_DECAPS]++;
        clock_gettime(CLOCK_MONOTONIC, &t2);
        hs_total[i] = us_diff(t0, t2);
        dec_arr[i]  = us_diff(t1, t2);

        long s = 0; for (int k = 0; k < 8; k++) s = s*31 + ss[k];
        ss_ok[i] = (int)(s & 0x7fffffff);
        if (g_remote) remote_collect(rx_rep, i);   /* v4: outside the timed window */
    }

    free(pk); free(sk); free(ct); free(ss);
    free(sig_pk); free(sig_sk); free(signature);
    kem_free_ctx(&kem);
    sig_free_ctx(&sig);
}

/* ====================================================================
 * ECU1 — initiator. Receives SIG_pk once, then verify+encaps per trial.
 * ==================================================================== */
static void ecu1(int pipe_r, int pipe_w, int n_trials,
                 long *enc_arr, long *verify_arr, int *ss_ok, int *sig_ok,
                 long *fails, int *st1)
{
    kem_ctx_t kem; kem_init(&kem, g_kem_alg);
    sig_ctx_t sig; sig_init(&sig, g_sig_alg);

    uint8_t *pk = zalloc(kem.pk_len), *ct = zalloc(kem.ct_len), *ss = zalloc(kem.ss_len);
    uint8_t *sig_pk = zalloc(sig.pk_len);
    uint8_t *signature = zalloc(sig.sig_wire_len);

    warmup_ecu(&kem, &sig);

    size_t received_pk_len = 0;
    pipe_get(pipe_r, &received_pk_len, sizeof(received_pk_len));
    if (received_pk_len > sig.pk_len) {
        fprintf(stderr, "ECU1: unexpected SIG pk length %zu\n", received_pk_len);
        received_pk_len = sig.pk_len;
    }
    pipe_get(pipe_r, sig_pk, received_pk_len);

    int rx_pk = open_sock(CAN_ID_PK);
    int rx_sig = open_sock(CAN_ID_SIG);
    int tx = open_sock(0);

    for (int i = 0; i < n_trials; i++) {
        char r = 1;
        pipe_get(pipe_r, &r, 1);
        pipe_put(pipe_w, &r, 1);

        st1[i] = 0;
        if (rx_msg(rx_pk, CAN_ID_PK, pk, kem.pk_len) < 0) { fails[F_COMM1]++; st1[i] = 1; }
        if (rx_msg(rx_sig, CAN_ID_SIG, signature, sig.sig_wire_len) < 0) { fails[F_COMM1]++; st1[i] = 1; }

        struct timespec ts_v0, ts_v1, t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &ts_v0);
        int rc = sig_verify(&sig, pk, kem.pk_len, signature, sig.sig_wire_len, sig_pk);
        clock_gettime(CLOCK_MONOTONIC, &ts_v1);
        verify_arr[i] = (sig.kind == SIG_NONE) ? 0 : us_diff(ts_v0, ts_v1);
        sig_ok[i] = (rc == 0) ? 1 : 0;
        if (rc != 0) fails[F_VERIFY]++;

        if (rc != 0 && g_abort) {
            /* v3: do not establish a key with an unauthenticated peer */
            uint8_t abort_code[1] = {0x01};   /* 0x01 = signature verification failed */
            if (tx_msg(tx, g_xl ? PRIO_ABORT : CAN_ID_ABORT, abort_code, sizeof(abort_code)) < 0)
                fails[F_COMM1]++;
            enc_arr[i] = 0;
            ss_ok[i]   = -1;
            st1[i]     = 2;
            continue;
        }

        clock_gettime(CLOCK_MONOTONIC, &t0);
        if (kem_encaps(&kem, ct, ss, pk) != 0) fails[F_ENCAPS]++;
        clock_gettime(CLOCK_MONOTONIC, &t1);
        if (tx_msg(tx, CAN_ID_CT, ct, kem.ct_len) < 0) fails[F_COMM1]++;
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
static void dump_trials_csv(const char *path, int n_trials,
                            const long *hs, const long *keygen, const long *sign,
                            const long *verify, const long *encaps,
                            const long *decaps,
                            const int *ss_ok, const int *sig_ok,
                            const char *const *status)
{
    FILE *f = fopen(path, "a");
    if (!f) {
        fprintf(stderr, "warning: could not open dump file '%s'\n", path);
        return;
    }
    fseek(f, 0, SEEK_END);
    if (ftell(f) == 0) {
        fprintf(f, "tag,kem,sig,transport,cold,warmup,cpu_ecu1,cpu_ecu2,trial,"
                   "hs_us,keygen_us,sign_us,verify_us,encaps_us,decaps_us,ss_ok,sig_ok,iface,status\n");
    }
    static const char *warm_name[] = {"none", "keygen", "all"};
    for (int i = 0; i < n_trials; i++) {
        fprintf(f, "%s,%s,%s,%s,%d,%s,%d,%d,%d,%ld,%ld,%ld,%ld,%ld,%ld,%d,%d,%s/%s,%s\n",
                g_tag, g_kem_alg, g_sig_alg, g_xl ? "XL" : "FD", g_cold,
                warm_name[g_warmup], g_cpu1, g_cpu2, i,
                hs[i], keygen[i], sign[i], verify[i], encaps[i], decaps[i],
                ss_ok[i], sig_ok[i], g_iface1, g_iface2, status[i]);
    }
    fclose(f);
}

/* nearest-rank percentile index: ceil(p*n/100)-1, integers only */
static int pct_idx(int n, int p) {
    int idx = (p * n + 99) / 100 - 1;
    if (idx < 0) idx = 0;
    if (idx > n - 1) idx = n - 1;
    return idx;
}

static void print_stats(const char *name, long *arr, int n) {
    long sorted[MAX_TRIALS];
    if (n <= 0) { printf("%-18s n=   0  (no successful trial)\n", name); return; }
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
    printf("%-18s n=%4d  min=%6ld  p50=%6ld  avg=%6ld  p95=%6ld  p99=%6ld  max=%6ld  sd=%5ld  (us)\n",
           name, n, sorted[0], sorted[n/2], mean,
           sorted[pct_idx(n, 95)], sorted[pct_idx(n, 99)], sorted[n-1], sd);
}

static void usage(const char *prog) {
    fprintf(stderr, "Usage: %s <kem_alg> <sig_alg> [trials] [options]\n", prog);
    fprintf(stderr, "KEMs:  ML-KEM-512, ML-KEM-768, ML-KEM-1024, ECDH-P256\n");
    fprintf(stderr, "SIGs:  ECDSA-P{256,384,521}, Falcon-{512,1024}, ML-DSA-{44,65,87}, NONE (KEM-only)\n");
    fprintf(stderr, "Options:\n");
    fprintf(stderr, "  --xl                      CAN XL transport (default CAN FD)\n");
    fprintf(stderr, "  --cold                    ECU2 keygen+sign inside the timed window\n");
    fprintf(stderr, "  --warmup none|keygen|all  default keygen (= handshake_matrix.c)\n");
    fprintf(stderr, "  --cpu-ecu1 N / --cpu-ecu2 N  pin ECU1 / ECU2 (default -1 = untouched)\n");
    fprintf(stderr, "  --dump <csv>              append per-trial rows (header auto-added)\n");
    fprintf(stderr, "  --tag <string>            pass label (first CSV column; default none)\n");
    fprintf(stderr, "  --preinit-rng             draw random bytes (liboqs + OpenSSL) before the loop\n");
    fprintf(stderr, "  --iface NAME              SocketCAN interface for both ECUs (default vcan0)\n");
    fprintf(stderr, "  --iface-ecu1 NAME / --iface-ecu2 NAME  one interface per ECU (physical bus: two adapters)\n");
    fprintf(stderr, "  --no-abort                v2 behaviour: continue after a failed verification\n");
    fprintf(stderr, "  --tamper N                corrupt the signature on every N-th trial (tests the abort path)\n");
}

int main(int argc, char **argv) {
    if (argc < 3) { usage(argv[0]); return 1; }
    const char *kem_alg = argv[1];
    const char *sig_alg = argv[2];
    int n_trials = 1;
    const char *dump_path = NULL;

    int i = 3;
    if (i < argc && strncmp(argv[i], "--", 2) != 0) { n_trials = atoi(argv[i]); i++; }
    for (; i < argc; i++) {
        const char *a = argv[i];
        int has_val = (i + 1 < argc);
        if (strcmp(a, "--xl") == 0) g_xl = 1;
        else if (strcmp(a, "--cold") == 0) g_cold = 1;
        else if (strcmp(a, "--preinit-rng") == 0) g_preinit_rng = 1;
        else if (strcmp(a, "--no-abort") == 0) g_abort = 0;
        else if (strcmp(a, "--remote-ecu1") == 0) g_remote = 1;   /* v4 */
        else if (strcmp(a, "--tamper") == 0 && has_val) g_tamper = atoi(argv[++i]);
        else if (strcmp(a, "--iface") == 0 && has_val) {
            ++i;
            strncpy(g_iface1, argv[i], sizeof(g_iface1) - 1);
            strncpy(g_iface2, argv[i], sizeof(g_iface2) - 1);
        }
        else if (strcmp(a, "--iface-ecu1") == 0 && has_val) strncpy(g_iface1, argv[++i], sizeof(g_iface1) - 1);
        else if (strcmp(a, "--iface-ecu2") == 0 && has_val) strncpy(g_iface2, argv[++i], sizeof(g_iface2) - 1);
        else if (strcmp(a, "--warmup") == 0 && has_val) {
            const char *w = argv[++i];
            if (strcmp(w, "none") == 0) g_warmup = WARM_NONE;
            else if (strcmp(w, "keygen") == 0) g_warmup = WARM_KEYGEN;
            else if (strcmp(w, "all") == 0) g_warmup = WARM_ALL;
            else { fprintf(stderr, "bad --warmup value: %s\n", w); usage(argv[0]); return 1; }
        }
        else if (strcmp(a, "--cpu-ecu1") == 0 && has_val) g_cpu1 = atoi(argv[++i]);
        else if (strcmp(a, "--cpu-ecu2") == 0 && has_val) g_cpu2 = atoi(argv[++i]);
        else if (strcmp(a, "--dump") == 0 && has_val) dump_path = argv[++i];
        else if (strcmp(a, "--tag") == 0 && has_val) {
            strncpy(g_tag, argv[++i], sizeof(g_tag) - 1);
            g_tag[sizeof(g_tag) - 1] = '\0';
            for (char *c = g_tag; *c; c++)       /* keep the CSV well-formed */
                if (*c == ',' || *c == '\n' || *c == '\r') *c = '_';
        }
        else { fprintf(stderr, "unknown or incomplete option: %s\n", a); usage(argv[0]); return 1; }
    }
    if (n_trials > MAX_TRIALS) n_trials = MAX_TRIALS;
    if (n_trials < 1) n_trials = 1;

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
    size_t payload = g_xl ? FRAME_PAYLOAD : FRAME_LEN;
    int kem_pk_frames = (pk_len + payload - 1) / payload;
    int kem_ct_frames = (ct_len + payload - 1) / payload;
    int sig_frames = (sig_wire + payload - 1) / payload;   /* 0 when SIG=NONE */

    kem_free_ctx(&g_kem_probe);
    sig_free_ctx(&g_sig_probe);

    static const char *warm_name[] = {"none", "keygen", "all"};
    printf("\n=== Matrix v3: KEM=%s + SIG=%s | transport=%s on %s/%s | cold=%d | warmup=%s | cpu_ecu1=%d cpu_ecu2=%d | trials=%d | abort=%d tamper=%d | tag=%s ===\n",
           g_kem_alg, g_sig_alg, g_xl ? "XL" : "FD", g_iface1, g_iface2, g_cold, warm_name[g_warmup],
           g_cpu1, g_cpu2, n_trials, g_abort, g_tamper, g_tag);
    printf("KEM PK %zu B (%d frames) | KEM CT %zu B (%d frames) | SIG wire %zu B (%d frames) | payload/frame=%zu B\n",
           pk_len, kem_pk_frames, ct_len, kem_ct_frames, sig_wire, sig_frames, payload);
    printf("Total handshake frames: %d  (PK + SIG + CT)\n",
           kem_pk_frames + sig_frames + kem_ct_frames);
    fflush(stdout);

    int p1[2], p2[2];
    if (pipe(p1) != 0 || pipe(p2) != 0) { perror("pipe"); return 1; }
    long *ecu2_hs     = shm_alloc(sizeof(long)*MAX_TRIALS);
    long *ecu2_keygen = shm_alloc(sizeof(long)*MAX_TRIALS);
    long *ecu2_sign   = shm_alloc(sizeof(long)*MAX_TRIALS);
    long *ecu2_dec    = shm_alloc(sizeof(long)*MAX_TRIALS);
    int  *ecu2_ss     = shm_alloc(sizeof(int)*MAX_TRIALS);
    int  *ecu2_st     = shm_alloc(sizeof(int)*MAX_TRIALS);   /* v3: 0 ok, 1 comm, 2 abort received */
    long *fails       = shm_alloc(sizeof(long)*F_N);
    long *ecu1_enc    = calloc(n_trials, sizeof(long));
    long *ecu1_verify = calloc(n_trials, sizeof(long));
    int  *ecu1_ss     = calloc(n_trials, sizeof(int));
    int  *ecu1_sig_ok = calloc(n_trials, sizeof(int));
    int  *ecu1_st     = calloc(n_trials, sizeof(int));          /* v3: 0 ok, 1 comm, 2 aborted */
    if (!ecu1_enc || !ecu1_verify || !ecu1_ss || !ecu1_sig_ok || !ecu1_st) { perror("calloc"); return 1; }

    long *ecu1_rxspan = calloc(n_trials, sizeof(long));        /* v4: MCU 1st PK -> last SIG frame */
    if (g_remote) {
        /* v4: only ECU2 runs here; ECU1 is the MCU on the bus */
        if (g_xl) { fprintf(stderr, "--remote-ecu1 supports CAN FD only\n"); return 1; }
        g_r_enc = ecu1_enc; g_r_verify = ecu1_verify; g_r_ss = ecu1_ss;
        g_r_sig_ok = ecu1_sig_ok; g_r_st = ecu1_st; g_r_rxspan = ecu1_rxspan;
        strncpy(g_iface, g_iface2, sizeof(g_iface) - 1);
        strcpy(g_iface1, "mcu");
        pin_self(g_cpu2, "ECU2");
        ecu2(-1, -1, n_trials, ecu2_hs, ecu2_keygen, ecu2_sign, ecu2_dec, ecu2_ss, fails, ecu2_st);
    } else {
    pid_t ecu2_pid = fork();
    if (ecu2_pid < 0) { perror("fork"); return 1; }
    if (ecu2_pid == 0) {
        close(p1[0]); close(p2[1]);
        strncpy(g_iface, g_iface2, sizeof(g_iface) - 1);   /* v3 */
        pin_self(g_cpu2, "ECU2");
        ecu2(p2[0], p1[1], n_trials, ecu2_hs, ecu2_keygen, ecu2_sign, ecu2_dec, ecu2_ss, fails, ecu2_st);
        exit(0);
    }
    close(p1[1]); close(p2[0]);
    strncpy(g_iface, g_iface1, sizeof(g_iface) - 1);       /* v3 */
    pin_self(g_cpu1, "ECU1");
    ecu1(p1[0], p2[1], n_trials, ecu1_enc, ecu1_verify, ecu1_ss, ecu1_sig_ok, fails, ecu1_st);
    waitpid(ecu2_pid, NULL, 0);
    }

    int ss_match = 0, sig_pass = 0;
    int *ss_ok_row = calloc(n_trials, sizeof(int));
    const char **status = calloc(n_trials, sizeof(char *));
    int n_ok = 0, n_abort = 0, n_vfail = 0, n_ssmm = 0, n_comm = 0;
    for (int t = 0; t < n_trials; t++) {
        int aborted = (ecu1_st[t] == 2 || ecu2_st[t] == 2);
        ss_ok_row[t] = (!aborted && ecu1_ss[t] == ecu2_ss[t]) ? 1 : 0;
        if (ss_ok_row[t]) ss_match++;
        if (ecu1_sig_ok[t]) sig_pass++;
        /* v3: one status per trial; precedence abort > comm > verify > secret */
        if (aborted)                                   { status[t] = "abort_verify"; n_abort++; }
        else if (ecu1_st[t] == 1 || ecu2_st[t] == 1)   { status[t] = "comm_fail";    n_comm++; }
        else if (!ecu1_sig_ok[t])                      { status[t] = "verify_fail";  n_vfail++; }
        else if (!ss_ok_row[t])                        { status[t] = "ss_mismatch";  n_ssmm++; }
        else                                           { status[t] = "ok";           n_ok++; }
    }
    printf("Status: ok=%d abort_verify=%d verify_fail=%d ss_mismatch=%d comm_fail=%d (of %d)\n",
           n_ok, n_abort, n_vfail, n_ssmm, n_comm, n_trials);
    printf("SS match: %d/%d trials  |  Signature verify: %d/%d trials%s\n",
           ss_match, n_trials, sig_pass, n_trials,
           (g_sig_probe.kind == SIG_NONE) ? "  (SIG=NONE: counted as ok)" : "");
    printf("Failures: keygen=%ld sign=%ld decaps=%ld comm_ecu2=%ld | encaps=%ld verify=%ld comm_ecu1=%ld\n\n",
           fails[F_KEYGEN], fails[F_SIGN], fails[F_DECAPS], fails[F_COMM2],
           fails[F_ENCAPS], fails[F_VERIFY], fails[F_COMM1]);
    if (g_remote) {   /* v4 */
        long *ok_span = calloc(n_trials, sizeof(long)); int ks = 0;
        for (int t = 0; t < n_trials; t++) if (strcmp(status[t], "ok") == 0) ok_span[ks++] = ecu1_rxspan[t];
        printf("MCU ECU1: clock %u Hz | RNG fallback in %d trials\n", g_r_hz, g_r_rngfb);
        print_stats("MCU rx PK..SIG", ok_span, ks);
        printf("\n");
        free(ok_span);
    }

    /* v3: statistics over successful trials only; aborted trials separately */
    {
        long *f_hs = calloc(n_trials, sizeof(long)), *f_kg = calloc(n_trials, sizeof(long));
        long *f_sg = calloc(n_trials, sizeof(long)), *f_vf = calloc(n_trials, sizeof(long));
        long *f_en = calloc(n_trials, sizeof(long)), *f_dc = calloc(n_trials, sizeof(long));
        long *a_hs = calloc(n_trials, sizeof(long));
        int k = 0, ka = 0;
        for (int t = 0; t < n_trials; t++) {
            if (strcmp(status[t], "ok") == 0) {
                f_hs[k] = ecu2_hs[t]; f_kg[k] = ecu2_keygen[t]; f_sg[k] = ecu2_sign[t];
                f_vf[k] = ecu1_verify[t]; f_en[k] = ecu1_enc[t]; f_dc[k] = ecu2_dec[t]; k++;
            } else if (strcmp(status[t], "abort_verify") == 0) {
                a_hs[ka++] = ecu2_hs[t];
            }
        }
        printf("-- successful trials (status=ok) --\n");
        print_stats("Handshake total",   f_hs, k);
        print_stats("Keygen (ECU2)",     f_kg, k);
        print_stats("Sign (ECU2)",       f_sg, k);
        print_stats("Verify (ECU1)",     f_vf, k);
        print_stats("Encaps (ECU1)",     f_en, k);
        print_stats("Decaps (ECU2)",     f_dc, k);
        if (ka > 0) {
            printf("-- aborted trials (status=abort_verify): time from t0 to ABORT received --\n");
            print_stats("Time to abort",  a_hs, ka);
        }
        free(f_hs); free(f_kg); free(f_sg); free(f_vf); free(f_en); free(f_dc); free(a_hs);
    }

    if (dump_path) {
        dump_trials_csv(dump_path, n_trials, ecu2_hs, ecu2_keygen, ecu2_sign,
                        ecu1_verify, ecu1_enc, ecu2_dec, ss_ok_row, ecu1_sig_ok, status);
        printf("Dumped %d trials to %s\n", n_trials, dump_path);
    }

    free(ecu1_enc); free(ecu1_verify); free(ecu1_ss); free(ecu1_sig_ok); free(ss_ok_row);
    free(ecu1_st); free(status);
    return 0;
}
