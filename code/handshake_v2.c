/*
 * handshake_v2.c — handshake revisado (v2) entre duas ECUs Linux sobre SocketCAN (CAN FD). 14/12/2026.
 *
 * Protocolo: o da implementação de referência (model/protocol/pqcan.py, classes ECU2v2/ECU1v2), com os formatos em pqcan_v2.h. Os bytes no fio foram conferidos
 * contra o pqcan.py por v2_test/test_v2_compat.py (mesmo pqcan_v2.c que este programa usa).
 *
 *   ECU2 (respondedora) -> ANN  (0x100) = epoch | len(pk) | pk | Sign(sk_id, ann_body)    [chave efêmera anunciada]
 *   ECU1 (iniciadora)   -> REQ  (0x101) = epoch | idlen | "ECU1" | nonce | ct | tag1       [só se a assinatura verifica]
 *   ECU2                -> RSP  (0x102) = tag2                                            [só se tag1 confere]
 *   Fragmentação v2: [seq][tag = epoch & 0xFF] + 62 B por frame de 64 B (BRS).
 *   ECU1 aceita só época maior que a última aceita; ECU2 usa cada chave efêmera uma vez e a apaga.
 *   Harness (fora do pqcan.py, só para não esperar o timeout): ABORT1 0x103 (ECU1 -> ECU2) e ABORT2 0x10A
 *   (ECU2 -> ECU1), um frame cada.
 *
 * Processos: como o handshake_matrix_v4 (E1): ECU1 = processo pai, ECU2 = filho (fork), cada um na sua
 * interface (--iface-ecu1 can0 --iface-ecu2 can1 = dois adaptadores no MESMO barramento) e no seu núcleo
 * (--cpu-ecu1 / --cpu-ecu2). A chave pública de longo prazo da ECU2 vai pelo pipe (provisionamento de fábrica).
 * Funções de KEM/assinatura (liboqs + OpenSSL para ECDH/ECDSA) copiadas sem mudança do handshake_matrix_v4.c.
 *
 * Janelas (CLOCK_MONOTONIC, o mesmo relógio nos dois processos, por tentativa):
 *   fora de qualquer janela (ECU2): keygen do KEM efêmero (keygen_us), assinatura do ANN (sign_us), pré-hash
 *        do anúncio no transcrito, sincronização pelo pipe.
 *   t_full_us: do instante imediatamente antes do 1o frame do ANN (ECU2) até a ECU1 conferir o RSP.
 *        = ANN no fio + remontagem + verify + caminho crítico. É o handshake "frio" (anúncio não antecipado).
 *   t_crit_us: da ECU1 começar o encaps até conferir o RSP = encaps + nonce + transcrito + HKDF + tag1 +
 *        REQ no fio + decaps + HKDF + tag1/tag2 (ECU2) + RSP no fio + conferência. É o que sobra no caminho
 *        crítico quando o ANN já foi recebido e verificado antes (o propósito do anúncio antecipado).
 *        Pré-hash: SHA-256(ann_body | sig) é calculado quando o ANN é aceito (ECU1) / montado (ECU2), fora de
 *        t_crit; o transcrito final é o mesmo do pqcan.py (só a ordem do cálculo muda).
 *   hs_us (coluna do v4): janela da ECU2 = do 1o frame do ANN até o RSP entregue ao socket.
 *   verify_us (ECU1), encaps_us (ECU1), decaps_us (ECU2): só a primitiva.
 *   kdf1_us (ECU1): transcrito final + 3 HKDF + tag1 + tag2 esperado. kdf2_us (ECU2): transcrito final +
 *        3 HKDF + conferência de tag1 + tag2. SHA-256/HMAC/HKDF = pqcan_v2.c (C portável, sem as instruções
 *        SHA do ARMv8 que o OpenSSL usaria): é o mesmo código das MCUs; kdf*_us mostra o custo à parte.
 *
 * Status por tentativa: ok | abort_sig (assinatura do ANN inválida: --tamper) | abort_kc (tag1 ou tag2 não
 *   conferem: --tamper-kc) | abort_epoch (época não nova) | comm_fail | ss_mismatch (ks diferente).
 *   Estatísticas só sobre "ok".
 *
 * CSV (--dump): as colunas do handshake_matrix_v4 e mais t_crit_us,t_full_us,kdf1_us,kdf2_us,ann_frames,req_frames
 *   tag,kem,sig,transport,cold,warmup,cpu_ecu1,cpu_ecu2,trial,hs_us,keygen_us,sign_us,verify_us,encaps_us,
 *   decaps_us,ss_ok,sig_ok,iface,status,t_crit_us,t_full_us,kdf1_us,kdf2_us,ann_frames,req_frames
 *   (transport = FD, cold = 0; ss_ok = 1 se a chave de sessão ks das duas ECUs coincide; sig_ok = verify passou)
 *
 * Compilar (Variscite):  gcc -O2 -Wall -o handshake_v2 handshake_v2.c pqcan_v2.c -loqs -lcrypto
 * Uso:  ./handshake_v2 <KEM> <SIG> [trials] [opções]
 *   KEM: ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 | ECDH-P256
 *   SIG: ML-DSA-44 | ML-DSA-65 | ML-DSA-87 | Falcon-512 | Falcon-1024 | ECDSA-P256 | ECDSA-P384
 *   --iface NAME | --iface-ecu1 NAME --iface-ecu2 NAME   (padrão vcan0)
 *   --cpu-ecu1 N --cpu-ecu2 N   --warmup none|keygen|all (padrão keygen, como o v4)
 *   --tamper N     ECU2 corrompe 1 byte da assinatura do ANN nas tentativas 0, N, 2N... (-> abort_sig)
 *   --tamper-kc N  ECU1 corrompe 1 byte do tag1 nas tentativas 0, N, 2N...             (-> abort_kc)
 *   --dump CSV  --tag TEXTO  --selftest (só o autoteste SHA-256/HMAC/HKDF e sai)
 * Exemplo E1 (par físico, como a E1):
 *   ./handshake_v2 ML-KEM-768 ML-DSA-44 1000 --iface-ecu1 can0 --iface-ecu2 can1 --cpu-ecu1 2 --cpu-ecu2 3 \
 *       --dump v2.csv --tag v2_idle
 *
 * Autora: Eduarda C. Pissolatto, PUCRS / uOttawa Mitacs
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
#include <errno.h>
#include <fcntl.h>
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
#include <openssl/err.h>
#include <openssl/rand.h>
#include "pqcan_v2.h"

#define MAX_TRIALS 20000
#define FRAME_LEN  64
#define RCV_TIMEOUT_S 2
#define ECU1_NAME "ECU1"
#define ECU2_NAME "ECU2"

typedef enum { WARM_NONE = 0, WARM_KEYGEN = 1, WARM_ALL = 2 } warm_t;
static warm_t g_warmup = WARM_KEYGEN;
static int g_preinit_rng = 0;
static int g_tamper = 0, g_tamper_kc = 0;
static char g_iface[IFNAMSIZ] = "vcan0", g_iface1[IFNAMSIZ] = "vcan0", g_iface2[IFNAMSIZ] = "vcan0";
static int g_cpu1 = -1, g_cpu2 = -1;
static char g_tag[128] = "none";

/* ==================================================================== (copiado do handshake_matrix_v4.c) */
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
/* ==================================================================== (fim da cópia do v4) */

/* ====================================================================
 * Ajudantes (us_diff, zalloc, shm, pipes, afinidade: como o v4)
 * ==================================================================== */
static char g_kem_alg[64], g_sig_alg[64];

static long us_diff(struct timespec a, struct timespec b) {
    return (b.tv_sec - a.tv_sec) * 1000000L + (b.tv_nsec - a.tv_nsec) / 1000L;
}
static int cmp_long(const void *a, const void *b) {
    long la = *(const long *)a, lb = *(const long *)b;
    return (la > lb) - (la < lb);
}
static uint8_t *zalloc(size_t n) {
    uint8_t *p = calloc(n ? n : 1, 1);
    if (!p) { perror("calloc"); exit(1); }
    return p;
}
static void *shm_alloc(size_t bytes) {
    void *p = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { perror("mmap"); exit(1); }
    memset(p, 0, bytes);
    return p;
}
static int pipe_put(int fd, const void *buf, size_t n) {
    const uint8_t *p = buf;
    while (n > 0) { ssize_t w = write(fd, p, n); if (w <= 0) return -1; p += w; n -= (size_t)w; }
    return 0;
}
static int pipe_get(int fd, void *buf, size_t n) {
    uint8_t *p = buf;
    while (n > 0) { ssize_t r = read(fd, p, n); if (r <= 0) return -1; p += r; n -= (size_t)r; }
    return 0;
}
static void pin_self(int cpu, const char *who) {
    if (cpu >= 0) {
        cpu_set_t set; CPU_ZERO(&set); CPU_SET(cpu, &set);
        if (sched_setaffinity(0, sizeof(set), &set) != 0) {
            fprintf(stderr, "warning: %s: sched_setaffinity(cpu %d) failed: ", who, cpu); perror("");
        }
    }
    fprintf(stderr, "[affinity] %s running on CPU %d (requested %d)\n", who, sched_getcpu(), cpu);
}
static void now(struct timespec *t) { clock_gettime(CLOCK_MONOTONIC, t); }

/* aquecimento em material descartável (= warmup_ecu do v4, sem o caminho SIG_NONE) */
static void warmup_ecu(kem_ctx_t *kem, sig_ctx_t *sig) {
    if (g_preinit_rng) { uint8_t rb[32]; OQS_randombytes(rb, sizeof rb); RAND_bytes(rb, sizeof rb); }
    if (g_warmup == WARM_NONE) return;
    uint8_t *d_pk = zalloc(kem->pk_len), *d_sk = zalloc(kem->sk_len);
    kem_keypair(kem, d_pk, d_sk);
    if (g_warmup == WARM_ALL) {
        uint8_t *d_ct = zalloc(kem->ct_len), *d_ss = zalloc(kem->ss_len), *d_ss2 = zalloc(kem->ss_len);
        kem_encaps(kem, d_ct, d_ss, d_pk); kem_decaps(kem, d_ss2, d_ct, d_sk);
        free(d_ct); free(d_ss); free(d_ss2);
    }
    free(d_pk); free(d_sk);
    uint8_t *s_pk = zalloc(sig->pk_len), *s_sk = zalloc(sig->sk_len);
    sig_keypair(sig, s_pk, s_sk);
    if (g_warmup == WARM_ALL) {
        uint8_t msg[32]; memset(msg, 0xA5, sizeof msg);
        uint8_t *w = zalloc(sig->sig_wire_len); size_t sl = sig->sig_wire_len;
        sig_sign(sig, w, &sl, msg, sizeof msg, s_sk, s_pk);
        sig_verify(sig, msg, sizeof msg, w, sig->sig_wire_len, s_pk);
        free(w);
    }
    free(s_pk); free(s_sk);
}

/* ====================================================================
 * SocketCAN (CAN FD, 64 B, BRS). Um socket de RX por processo, com filtro; TX sem nada para receber.
 * ==================================================================== */
static int open_can_v2(const char *iface, const uint32_t *ids, int nids) {
    int s = socket(PF_CAN, SOCK_RAW, CAN_RAW);
    if (s < 0) { perror("socket"); exit(1); }
    int on = 1;
    setsockopt(s, SOL_CAN_RAW, CAN_RAW_FD_FRAMES, &on, sizeof on);
    struct can_filter f[4];
    for (int i = 0; i < nids && i < 4; i++) { f[i].can_id = ids[i]; f[i].can_mask = CAN_SFF_MASK; }
    setsockopt(s, SOL_CAN_RAW, CAN_RAW_FILTER, nids ? f : NULL, (socklen_t)(nids * sizeof(struct can_filter)));
    struct ifreq ifr; memset(&ifr, 0, sizeof ifr);
    strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);
    if (ioctl(s, SIOCGIFINDEX, &ifr) < 0) { fprintf(stderr, "interface '%s': %s\n", iface, strerror(errno)); exit(1); }
    struct sockaddr_can addr; memset(&addr, 0, sizeof addr);
    addr.can_family = AF_CAN; addr.can_ifindex = ifr.ifr_ifindex;
    if (bind(s, (struct sockaddr *)&addr, sizeof addr) < 0) { perror("bind"); exit(1); }
    struct timeval tv = {.tv_sec = RCV_TIMEOUT_S, .tv_usec = 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    return s;
}
static void drain(int s) {
    struct canfd_frame fr;
    int fl = fcntl(s, F_GETFL, 0);
    fcntl(s, F_SETFL, fl | O_NONBLOCK);
    while (read(s, &fr, sizeof fr) > 0) {}
    fcntl(s, F_SETFL, fl);
}
static int g_enobufs_warned = 0;
/* mensagem v2 fragmentada; 0 ok, -1 erro de escrita (ENOBUFS: txqueuelen pequeno) */
static int tx_v2(int s, uint32_t id, const uint8_t *msg, size_t len, uint8_t tag) {
    struct canfd_frame fr; memset(&fr, 0, sizeof fr);
    fr.can_id = id; fr.flags = CANFD_BRS; fr.len = FRAME_LEN;
    for (unsigned k = 0; k < V2_NFRAMES(len); k++) {
        v2_frame(fr.data, msg, len, tag, k);
        if (write(s, &fr, sizeof fr) != (ssize_t)sizeof fr) {
            if (errno == ENOBUFS && !g_enobufs_warned) {
                g_enobufs_warned = 1;
                fprintf(stderr, "write: ENOBUFS (aumente o txqueuelen: ip link set <if> txqueuelen 1000)\n");
            }
            return -1;
        }
    }
    return 0;
}
static int tx_abort(int s, uint32_t id, uint8_t code) {
    struct canfd_frame fr; memset(&fr, 0, sizeof fr);
    fr.can_id = id; fr.flags = CANFD_BRS; fr.len = FRAME_LEN; fr.data[0] = code;
    return write(s, &fr, sizeof fr) == (ssize_t)sizeof fr ? 0 : -1;
}
#define RX_OK      0
#define RX_COMM   (-1)   /* timeout / erro de leitura */
#define RX_BROKEN (-2)   /* remontagem abortada (quebra de sequência, tamanho) */
#define RX_ABORT  (-3)   /* chegou ABORT do outro lado; código em *code */
static int rx_v2(int s, uint32_t id, uint32_t abort_id, v2_rx_t *rx, uint8_t *code, struct timespec *t_first) {
    struct canfd_frame fr;
    int first = 1;
    for (;;) {
        if (read(s, &fr, sizeof fr) <= 0) return RX_COMM;
        uint32_t cid = fr.can_id & CAN_SFF_MASK;
        if (cid == abort_id) { if (code) *code = fr.data[0]; return RX_ABORT; }
        if (cid != id || fr.len != FRAME_LEN) continue;
        int r = v2_rx_push(rx, fr.data);
        if (r >= 0 && first && t_first) { now(t_first); first = 0; }
        if (r == 1) return RX_OK;
        if (r == -2) return RX_BROKEN;
    }
}

/* ====================================================================
 * Resultados por tentativa (memória compartilhada: cada campo escrito por um só processo)
 * ==================================================================== */
typedef struct {
    /* ECU2 */
    struct timespec t_ann0;   /* imediatamente antes do 1o frame do ANN */
    long hs, keygen, sign, decaps, kdf2;
    int st2;                  /* 0 ok, 1 comm, 2 recebeu ABORT1, 3 tag1 não confere */
    uint32_t ks2; int siglen;
    /* ECU1 */
    long verify, encaps, kdf1, t_crit, t_full;
    int st1;                  /* 0 ok, 1 comm, 2 assinatura inválida, 3 confirmação de chave, 4 época velha */
    uint32_t ks1;
} trial_t;

static kem_ctx_t g_kem; static sig_ctx_t g_sig;
static size_t g_P;           /* tamanho do prefixo do ann_body */

/* assinatura "crua" (sem o prefixo de tamanho do v3/v4) a partir do sig_sign do v4 */
static int sign_raw(sig_ctx_t *c, uint8_t *out, size_t *olen, const uint8_t *m, size_t ml,
                    const uint8_t *sk, const uint8_t *pk, uint8_t *wire) {
    size_t wl = c->sig_wire_len;
    if (sig_sign(c, wire, &wl, m, ml, sk, pk) != 0) return -1;
    size_t inner = ((size_t)wire[0] << 8) | wire[1];
    if (inner > c->sig_max_len) return -1;
    memcpy(out, wire + 2, inner); *olen = inner;
    return 0;
}

/* ====================================================================
 * ECU2 — respondedora
 * ==================================================================== */
static void ecu2(int pipe_r, int pipe_w, int n, trial_t *T, long *fails) {
    kem_ctx_t *kem = &g_kem; sig_ctx_t *sig = &g_sig;
    warmup_ecu(kem, sig);
    uint8_t *spk = zalloc(sig->pk_len), *ssk = zalloc(sig->sk_len);
    if (sig_keypair(sig, spk, ssk) != 0) fails[0]++;
    pipe_put(pipe_w, &sig->pk_len, sizeof sig->pk_len);
    pipe_put(pipe_w, spk, sig->pk_len);

    const uint32_t rx_ids[2] = {V2_ID_REQ, V2_ID_ABORT1};
    int rx = open_can_v2(g_iface, rx_ids, 2), tx = open_can_v2(g_iface, NULL, 0);
    /* annb = [prefixo P][pk][sig]: ann_body | sig contíguos; o ANN no fio sai de annb + P - 6 */
    size_t cap_ann = g_P + kem->pk_len + sig->sig_max_len;
    uint8_t *annb = zalloc(cap_ann), *wire = zalloc(sig->sig_wire_len), *sk = zalloc(kem->sk_len);
    size_t max_req = V2_REQ_LEN(strlen(ECU1_NAME) + 0u, kem->ct_len) + 64;   /* folga para outro id */
    size_t cap_req = V2_NFRAMES(max_req) * V2_PAYLOAD;
    uint8_t *reqb = zalloc(cap_req), *ss = zalloc(kem->ss_len);

    for (int i = 0; i < n; i++) {
        trial_t *t = &T[i];
        uint32_t epoch = (uint32_t)i + 1;
        uint8_t tag = (uint8_t)epoch, code = 0;
        struct timespec a, b, c0, c1;
        int used = 0;

        /* ---- fora da janela: chave efêmera, anúncio assinado, pré-hash ---- */
        v2_ann_prefix(annb, ECU2_NAME, g_kem_alg, g_sig_alg, epoch);
        now(&a);
        if (kem_keypair(kem, annb + g_P, sk) != 0) fails[0]++;
        now(&b); t->keygen = us_diff(a, b);
        size_t sl = 0;
        now(&a);
        if (sign_raw(sig, annb + g_P + kem->pk_len, &sl, annb, g_P + kem->pk_len, ssk, spk, wire) != 0) fails[1]++;
        now(&b); t->sign = us_diff(a, b);
        t->siglen = (int)sl;
        v2_sha256_ctx trc;
        v2_sha256_init(&trc); v2_sha256_update(&trc, annb, g_P + kem->pk_len + sl);   /* ann_body | sig */
        uint8_t *ann = annb + g_P - 6;                    /* epoch | len(pk) sobrescrevem o fim do prefixo */
        size_t ann_len = 6 + kem->pk_len + sl;
        v2_put_be32(ann, epoch); ann[4] = (uint8_t)(kem->pk_len >> 8); ann[5] = (uint8_t)kem->pk_len;
        if (g_tamper > 0 && (i % g_tamper) == 0 && sl > 0) ann[6 + kem->pk_len + sl / 2] ^= 0x01;

        drain(rx);
        char r = 1;
        pipe_put(pipe_w, &r, 1); pipe_get(pipe_r, &r, 1);

        /* ---- janela da ECU2 ---- */
        now(&t->t_ann0);
        __sync_synchronize();
        t->st2 = 0;
        if (tx_v2(tx, V2_ID_ANN, ann, ann_len, tag) != 0) { t->st2 = 1; fails[2]++; }
        v2_rx_t q; v2_rx_init(&q, reqb, cap_req, tag, max_req);
        int rc = t->st2 ? RX_COMM : rx_v2(rx, V2_ID_REQ, V2_ID_ABORT1, &q, &code, NULL);
        if (rc == RX_ABORT) { now(&b); t->st2 = 2; t->hs = us_diff(t->t_ann0, b); goto erase; }
        if (rc != RX_OK) { now(&b); t->st2 = 1; t->hs = us_diff(t->t_ann0, b); fails[2]++; goto erase; }
        {
            const uint8_t *m = V2_RX_MSG(&q); size_t ml = V2_RX_LEN(&q);
            size_t il = ml >= 5 ? m[4] : 0;
            if (ml < 21 + il + 16 || ml - 21 - il - 16 != kem->ct_len || v2_be32(m) != epoch || used) {
                tx_abort(tx, V2_ID_ABORT2, 0x03);
                now(&b); t->st2 = 1; t->hs = us_diff(t->t_ann0, b); fails[2]++; goto erase;
            }
            used = 1;                                     /* uso único da época */
            const uint8_t *ct = m + 21 + il;
            now(&a);
            if (kem_decaps(kem, ss, ct, sk) != 0) fails[3]++;
            now(&b); t->decaps = us_diff(a, b);
            uint8_t tr[32], kc1[32], kc2[32], ks[32], t1[16], t2[16];
            now(&c0);
            v2_sha256_update(&trc, m + 5, il); v2_sha256_update(&trc, m + 5 + il, V2_NONCE);
            v2_sha256_update(&trc, ct, kem->ct_len); v2_sha256_final(&trc, tr);
            v2_derive(ss, kem->ss_len, tr, kc1, kc2, ks);
            v2_mac16(kc1, tr, t1);
            int kc_ok = v2_eq(t1, m + ml - 16, 16);
            if (kc_ok) v2_mac16(kc2, tr, t2);
            now(&c1); t->kdf2 = us_diff(c0, c1);
            if (!kc_ok) {
                tx_abort(tx, V2_ID_ABORT2, 0x02);
                now(&b); t->st2 = 3; t->hs = us_diff(t->t_ann0, b); goto erase;
            }
            if (tx_v2(tx, V2_ID_RSP, t2, 16, tag) != 0) { t->st2 = 1; fails[2]++; }
            now(&b); t->hs = us_diff(t->t_ann0, b);
            t->ks2 = v2_khash(ks);
            memset(kc1, 0, 32); memset(kc2, 0, 32); memset(ks, 0, 32);
        }
erase:
        memset(sk, 0, kem->sk_len);                       /* chave efêmera apagada após o uso */
        memset(ss, 0, kem->ss_len);
    }
    free(spk); free(ssk); free(annb); free(wire); free(sk); free(reqb); free(ss);
}

/* ====================================================================
 * ECU1 — iniciadora
 * ==================================================================== */
static void ecu1(int pipe_r, int pipe_w, int n, trial_t *T, long *fails) {
    kem_ctx_t *kem = &g_kem; sig_ctx_t *sig = &g_sig;
    warmup_ecu(kem, sig);
    size_t spl = 0;
    pipe_get(pipe_r, &spl, sizeof spl);
    if (spl != sig->pk_len) { fprintf(stderr, "ECU1: unexpected SIG pk length %zu\n", spl); exit(1); }
    uint8_t *spk = zalloc(spl);
    pipe_get(pipe_r, spk, spl);

    const uint32_t rx_ids[3] = {V2_ID_ANN, V2_ID_RSP, V2_ID_ABORT2};
    int rx = open_can_v2(g_iface, rx_ids, 3), tx = open_can_v2(g_iface, NULL, 0);
    /* remontagem do ANN com o corpo em annb + P - 8: a pk cai em annb + P e o prefixo é escrito por cima de
     * len|epoch|len(pk) depois de lidos; ann_body | sig ficam contíguos para o verify e o transcrito. */
    size_t max_ann = 6 + kem->pk_len + sig->sig_max_len;
    size_t cap_ann = V2_NFRAMES(max_ann) * V2_PAYLOAD;
    uint8_t *annb = zalloc(g_P + cap_ann), *wire = zalloc(2 + sig->sig_max_len);
    size_t l1 = strlen(ECU1_NAME), req_len = V2_REQ_LEN(l1, kem->ct_len);
    uint8_t *req = zalloc(req_len), *ss = zalloc(kem->ss_len), rspb[V2_PAYLOAD * 2];
    uint32_t last_epoch = 0;

    for (int i = 0; i < n; i++) {
        trial_t *t = &T[i];
        struct timespec a, b, c0, c1, tf;
        uint8_t code = 0;
        drain(rx);
        char r = 1;
        pipe_get(pipe_r, &r, 1); pipe_put(pipe_w, &r, 1);
        t->st1 = 0;

        v2_rx_t q; v2_rx_init(&q, annb + g_P - 8, cap_ann, -1, max_ann);
        int rc = rx_v2(rx, V2_ID_ANN, 0xFFFFFFFFu, &q, &code, NULL);
        if (rc != RX_OK) { t->st1 = 1; fails[4]++; continue; }
        const uint8_t *m = V2_RX_MSG(&q); size_t ml = V2_RX_LEN(&q);
        uint32_t e = v2_be32(m); size_t pkl = ((size_t)m[4] << 8) | m[5];
        if (ml < 6 || pkl != kem->pk_len || ml - 6 - pkl > sig->sig_max_len) { t->st1 = 1; fails[4]++; continue; }
        size_t sl = ml - 6 - pkl;
        uint8_t tag = (uint8_t)e;
        if (e <= last_epoch) {                            /* só época nova */
            tx_abort(tx, V2_ID_ABORT1, 0x04);
            t->st1 = 4; continue;
        }
        v2_ann_prefix(annb, ECU2_NAME, g_kem_alg, g_sig_alg, e);       /* ann_body = prefixo | pk */
        wire[0] = (uint8_t)(sl >> 8); wire[1] = (uint8_t)sl; memcpy(wire + 2, annb + g_P + pkl, sl);
        now(&a);
        int vrc = sig_verify(sig, annb, g_P + pkl, wire, 2 + sl, spk);
        now(&b); t->verify = us_diff(a, b);
        if (vrc != 0) {                                    /* falha fechada: sem encaps */
            tx_abort(tx, V2_ID_ABORT1, 0x01);
            now(&tf); t->t_full = us_diff(T[i].t_ann0, tf);
            t->st1 = 2; continue;
        }
        last_epoch = e;
        v2_sha256_ctx trc;
        v2_sha256_init(&trc); v2_sha256_update(&trc, annb, g_P + pkl + sl);   /* pré-hash (fora de t_crit) */

        /* ---- caminho crítico ---- */
        uint8_t tr[32], kc1[32], kc2[32], ks[32], t1[16], t2[16];
        uint8_t *p = req;
        v2_put_be32(p, e); p += 4; *p++ = (uint8_t)l1; memcpy(p, ECU1_NAME, l1); p += l1;
        uint8_t *n1 = p; p += V2_NONCE;
        uint8_t *ct = p; p += kem->ct_len;
        now(&c0);
        now(&a);
        if (kem_encaps(kem, ct, ss, annb + g_P) != 0) fails[5]++;
        now(&b); t->encaps = us_diff(a, b);
        OQS_randombytes(n1, V2_NONCE);
        now(&a);
        v2_sha256_update(&trc, ECU1_NAME, l1); v2_sha256_update(&trc, n1, V2_NONCE);
        v2_sha256_update(&trc, ct, kem->ct_len); v2_sha256_final(&trc, tr);
        v2_derive(ss, kem->ss_len, tr, kc1, kc2, ks);
        v2_mac16(kc1, tr, t1);
        v2_mac16(kc2, tr, t2);
        now(&b); t->kdf1 = us_diff(a, b);
        memcpy(p, t1, 16);
        if (g_tamper_kc > 0 && (i % g_tamper_kc) == 0) p[0] ^= 0x01;
        if (tx_v2(tx, V2_ID_REQ, req, req_len, tag) != 0) { t->st1 = 1; fails[4]++; }
        v2_rx_t rq; v2_rx_init(&rq, rspb, sizeof rspb, tag, 64);
        rc = t->st1 ? RX_COMM : rx_v2(rx, V2_ID_RSP, V2_ID_ABORT2, &rq, &code, NULL);
        int ok = (rc == RX_OK && V2_RX_LEN(&rq) == 16 && v2_eq(V2_RX_MSG(&rq), t2, 16));
        now(&c1);
        t->t_crit = us_diff(c0, c1);
        t->t_full = us_diff(T[i].t_ann0, c1);
        if (rc == RX_ABORT) t->st1 = (code == 0x02) ? 3 : 1;
        else if (rc != RX_OK) { t->st1 = 1; fails[4]++; }
        else if (!ok) t->st1 = 3;
        else t->ks1 = v2_khash(ks);
        memset(ss, 0, kem->ss_len); memset(kc1, 0, 32); memset(kc2, 0, 32); memset(ks, 0, 32);
    }
    free(spk); free(annb); free(wire); free(req); free(ss);
}

/* ====================================================================
 * Estatística e CSV
 * ==================================================================== */
static int pct_idx(int n, int p) {
    int idx = (p * n + 99) / 100 - 1;
    if (idx < 0) idx = 0;
    if (idx > n - 1) idx = n - 1;
    return idx;
}
static void print_stats(const char *name, const long *arr, int n) {
    if (n <= 0) { printf("%-18s n=   0  (no successful trial)\n", name); return; }
    long *s = malloc(n * sizeof(long)); if (!s) return;
    memcpy(s, arr, n * sizeof(long)); qsort(s, n, sizeof(long), cmp_long);
    double sum = 0, var = 0;
    for (int i = 0; i < n; i++) sum += s[i];
    double mean = sum / n;
    for (int i = 0; i < n; i++) var += (s[i] - mean) * (s[i] - mean);
    double sd = 0;
    if (n > 1) { double v = var / (n - 1), g = v > 1 ? v / 2 : 1; for (int k = 0; k < 60 && v > 0; k++) g = 0.5 * (g + v / g); sd = v > 0 ? g : 0; }
    printf("%-18s n=%4d  min=%6ld  p50=%6ld  avg=%6.0f  p95=%6ld  p99=%6ld  max=%6ld  sd=%5.0f  (us)\n",
           name, n, s[0], s[n / 2], mean, s[pct_idx(n, 95)], s[pct_idx(n, 99)], s[n - 1], sd);
    free(s);
}
static void usage(const char *p) {
    fprintf(stderr, "Usage: %s <KEM> <SIG> [trials] [--iface NAME | --iface-ecu1 NAME --iface-ecu2 NAME] [--cpu-ecu1 N]\n"
                    "       [--cpu-ecu2 N] [--warmup none|keygen|all] [--preinit-rng] [--tamper N] [--tamper-kc N]\n"
                    "       [--dump CSV] [--tag TEXT] [--selftest]\n", p);
    fprintf(stderr, "KEMs: ML-KEM-512 ML-KEM-768 ML-KEM-1024 ECDH-P256\n");
    fprintf(stderr, "SIGs: ML-DSA-44 ML-DSA-65 ML-DSA-87 Falcon-512 Falcon-1024 ECDSA-P256 ECDSA-P384\n");
}

int main(int argc, char **argv) {
    if (argc >= 2 && !strcmp(argv[1], "--selftest")) {
        int r = v2_selftest();
        printf("v2_selftest (SHA-256 abc, RFC 4231 #1-2, RFC 5869 #1): %s\n", r ? "FAILED" : "ok");
        return r ? 1 : 0;
    }
    if (argc < 3) { usage(argv[0]); return 1; }
    int n = 1, i = 3;
    const char *dump = NULL;
    if (i < argc && strncmp(argv[i], "--", 2) != 0) n = atoi(argv[i++]);
    for (; i < argc; i++) {
        const char *a = argv[i]; int hv = (i + 1 < argc);
        if (!strcmp(a, "--iface") && hv) { ++i; strncpy(g_iface1, argv[i], IFNAMSIZ - 1); strncpy(g_iface2, argv[i], IFNAMSIZ - 1); }
        else if (!strcmp(a, "--iface-ecu1") && hv) strncpy(g_iface1, argv[++i], IFNAMSIZ - 1);
        else if (!strcmp(a, "--iface-ecu2") && hv) strncpy(g_iface2, argv[++i], IFNAMSIZ - 1);
        else if (!strcmp(a, "--cpu-ecu1") && hv) g_cpu1 = atoi(argv[++i]);
        else if (!strcmp(a, "--cpu-ecu2") && hv) g_cpu2 = atoi(argv[++i]);
        else if (!strcmp(a, "--tamper") && hv) g_tamper = atoi(argv[++i]);
        else if (!strcmp(a, "--tamper-kc") && hv) g_tamper_kc = atoi(argv[++i]);
        else if (!strcmp(a, "--preinit-rng")) g_preinit_rng = 1;
        else if (!strcmp(a, "--dump") && hv) dump = argv[++i];
        else if (!strcmp(a, "--warmup") && hv) {
            const char *w = argv[++i];
            if (!strcmp(w, "none")) g_warmup = WARM_NONE;
            else if (!strcmp(w, "keygen")) g_warmup = WARM_KEYGEN;
            else if (!strcmp(w, "all")) g_warmup = WARM_ALL;
            else { usage(argv[0]); return 1; }
        }
        else if (!strcmp(a, "--tag") && hv) {
            strncpy(g_tag, argv[++i], sizeof g_tag - 1);
            for (char *c = g_tag; *c; c++) if (*c == ',' || *c == '\n' || *c == '\r') *c = '_';
        }
        else { fprintf(stderr, "unknown or incomplete option: %s\n", a); usage(argv[0]); return 1; }
    }
    if (n < 1) n = 1;
    if (n > MAX_TRIALS) n = MAX_TRIALS;
    strncpy(g_kem_alg, argv[1], sizeof g_kem_alg - 1);
    strncpy(g_sig_alg, argv[2], sizeof g_sig_alg - 1);
    if (!strcmp(g_sig_alg, "NONE")) { fprintf(stderr, "v2 needs a signature (the announcement is signed)\n"); return 1; }
    if (kem_init(&g_kem, g_kem_alg) < 0) { fprintf(stderr, "Unknown KEM: %s\n", g_kem_alg); return 1; }
    if (sig_init(&g_sig, g_sig_alg) < 0) { fprintf(stderr, "Unknown SIG: %s\n", g_sig_alg); return 1; }
    if (v2_selftest() != 0) { fprintf(stderr, "v2_selftest FAILED (SHA-256/HMAC/HKDF)\n"); return 1; }
    g_P = V2_PREFIX_LEN(strlen(ECU2_NAME), strlen(g_kem_alg), strlen(g_sig_alg));

    unsigned ann_fr = V2_NFRAMES(6 + g_kem.pk_len + g_sig.sig_max_len);
    unsigned req_fr = V2_NFRAMES(V2_REQ_LEN(strlen(ECU1_NAME), g_kem.ct_len));
    static const char *warm_name[] = {"none", "keygen", "all"};
    printf("\n=== handshake v2: KEM=%s + SIG=%s | FD on %s/%s | warmup=%s | cpu_ecu1=%d cpu_ecu2=%d | trials=%d | tamper=%d tamper_kc=%d | tag=%s ===\n",
           g_kem_alg, g_sig_alg, g_iface1, g_iface2, warm_name[g_warmup], g_cpu1, g_cpu2, n, g_tamper, g_tamper_kc, g_tag);
    printf("ANN <= %u frames (pk %zu B + sig <= %zu B) | REQ %u frames (ct %zu B) | RSP 1 frame | critical path %u frames\n",
           ann_fr, g_kem.pk_len, g_sig.sig_max_len, req_fr, g_kem.ct_len, req_fr + 1);
    fflush(stdout);

    trial_t *T = shm_alloc(sizeof(trial_t) * n);
    long *fails = shm_alloc(sizeof(long) * 8);   /* 0 keygen 1 sign 2 comm2 3 decaps | 4 comm1 5 encaps */
    int p1[2], p2[2];
    if (pipe(p1) || pipe(p2)) { perror("pipe"); return 1; }
    pid_t pid = fork();
    if (pid < 0) { perror("fork"); return 1; }
    if (pid == 0) {
        close(p1[0]); close(p2[1]);
        strncpy(g_iface, g_iface2, IFNAMSIZ - 1);
        pin_self(g_cpu2, "ECU2");
        ecu2(p2[0], p1[1], n, T, fails);
        _exit(0);
    }
    close(p1[1]); close(p2[0]);
    strncpy(g_iface, g_iface1, IFNAMSIZ - 1);
    pin_self(g_cpu1, "ECU1");
    ecu1(p1[0], p2[1], n, T, fails);
    waitpid(pid, NULL, 0);

    const char **status = calloc(n, sizeof(char *));
    int *ss_ok = calloc(n, sizeof(int));
    int c_ok = 0, c_sig = 0, c_kc = 0, c_ep = 0, c_comm = 0, c_ssm = 0;
    for (int t = 0; t < n; t++) {
        int s1 = T[t].st1, s2 = T[t].st2;
        ss_ok[t] = (s1 == 0 && s2 == 0 && T[t].ks1 == T[t].ks2);
        if (s1 == 4)                      { status[t] = "abort_epoch"; c_ep++; }
        else if (s1 == 2 || s2 == 2)      { status[t] = "abort_sig";   c_sig++; }
        else if (s1 == 3 || s2 == 3)      { status[t] = "abort_kc";    c_kc++; }
        else if (s1 == 1 || s2 == 1)      { status[t] = "comm_fail";   c_comm++; }
        else if (!ss_ok[t])               { status[t] = "ss_mismatch"; c_ssm++; }
        else                              { status[t] = "ok";          c_ok++; }
    }
    printf("Status: ok=%d abort_sig=%d abort_kc=%d abort_epoch=%d comm_fail=%d ss_mismatch=%d (of %d)\n",
           c_ok, c_sig, c_kc, c_ep, c_comm, c_ssm, n);
    printf("Failures: keygen=%ld sign=%ld comm_ecu2=%ld decaps=%ld | comm_ecu1=%ld encaps=%ld\n\n",
           fails[0], fails[1], fails[2], fails[3], fails[4], fails[5]);
    {
        enum { NC = 10 };
        static const char *names[NC] = {"t_crit (ECU1)", "t_full (ANN..RSP)", "hs (ECU2 window)", "Verify (ECU1)",
                                        "Encaps (ECU1)", "Decaps (ECU2)", "KDF+MAC (ECU1)", "KDF+MAC (ECU2)",
                                        "Keygen (ECU2)", "Sign (ECU2)"};
        long *col[NC]; int k = 0;
        for (int j = 0; j < NC; j++) col[j] = calloc(n, sizeof(long));
        long *ab = calloc(n, sizeof(long)), *akc = calloc(n, sizeof(long)); int na = 0, nk = 0;
        for (int t = 0; t < n; t++) {
            trial_t *x = &T[t];
            if (!strcmp(status[t], "ok")) {
                long v[NC] = {x->t_crit, x->t_full, x->hs, x->verify, x->encaps, x->decaps, x->kdf1, x->kdf2, x->keygen, x->sign};
                for (int j = 0; j < NC; j++) col[j][k] = v[j];
                k++;
            } else if (!strcmp(status[t], "abort_sig")) ab[na++] = x->t_full;
            else if (!strcmp(status[t], "abort_kc")) akc[nk++] = x->t_crit;
        }
        printf("-- successful trials (status=ok) --\n");
        for (int j = 0; j < NC; j++) print_stats(names[j], col[j], k);
        if (na) { printf("-- abort_sig: from ANN start to the failed verify + ABORT sent --\n"); print_stats("Time to abort", ab, na); }
        if (nk) { printf("-- abort_kc: ECU1 time from encaps start to the ABORT/mismatch --\n"); print_stats("Time to abort", akc, nk); }
        for (int j = 0; j < NC; j++) free(col[j]);
        free(ab); free(akc);
    }
    if (dump) {
        FILE *f = fopen(dump, "a");
        if (!f) fprintf(stderr, "warning: could not open dump file '%s'\n", dump);
        else {
            fseek(f, 0, SEEK_END);
            if (ftell(f) == 0)
                fprintf(f, "tag,kem,sig,transport,cold,warmup,cpu_ecu1,cpu_ecu2,trial,hs_us,keygen_us,sign_us,verify_us,"
                           "encaps_us,decaps_us,ss_ok,sig_ok,iface,status,t_crit_us,t_full_us,kdf1_us,kdf2_us,ann_frames,req_frames\n");
            for (int t = 0; t < n; t++) {
                trial_t *x = &T[t];
                unsigned af = x->siglen ? V2_NFRAMES(6 + g_kem.pk_len + (size_t)x->siglen) : ann_fr;
                fprintf(f, "%s,%s,%s,FD,0,%s,%d,%d,%d,%ld,%ld,%ld,%ld,%ld,%ld,%d,%d,%s/%s,%s,%ld,%ld,%ld,%ld,%u,%u\n",
                        g_tag, g_kem_alg, g_sig_alg, warm_name[g_warmup], g_cpu1, g_cpu2, t,
                        x->hs, x->keygen, x->sign, x->verify, x->encaps, x->decaps, ss_ok[t], x->st1 != 2,
                        g_iface1, g_iface2, status[t], x->t_crit, x->t_full, x->kdf1, x->kdf2, af, req_fr);
            }
            fclose(f);
            printf("Dumped %d trials to %s\n", n, dump);
        }
    }
    free(status); free(ss_ok);
    kem_free_ctx(&g_kem); sig_free_ctx(&g_sig);
    return 0;
}
