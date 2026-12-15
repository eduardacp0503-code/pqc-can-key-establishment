/* ecc_mcu.c — ECDSA (keygen + sign) e ECDH-P256 (keygen + decaps) com mbedTLS 3.6.8 para a ECU2 da E3. 06/12/2026.
 * Formato no fio idêntico ao handshake_matrix_v3/v4 e ao ecu1_fw/ecc_mcu.c:
 *   - ECDSA: chave pública = ponto não comprimido (65 B P-256, 97 B P-384); assinatura DER;
 *     hash SHA-256 (P-256) ou SHA-384 (P-384) sobre a mensagem (= PK do KEM). sk = escalar big-endian (32/48 B).
 *   - ECDH-P256 como KEM: pk = ponto de 65 B; ct = ponto efêmero da ECU1 (65 B); ss = coordenada x (32 B).
 * Carregamento do grupo e leitura de chaves ficam dentro da operação medida (como o EC_KEY do OpenSSL no v4). */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#include <stdint.h>
#include <stddef.h>
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/ecp.h"
#include "mbedtls/sha256.h"
#include "mbedtls/sha512.h"
#include "mbedtls/memory_buffer_alloc.h"

int randombytes(uint8_t *buf, size_t n);
static int f_rng(void *p, unsigned char *b, size_t n) { (void)p; return randombytes(b, n); }

#ifndef ECC_HEAP_BYTES
#define ECC_HEAP_BYTES 24576
#endif
unsigned char ecc_heap[ECC_HEAP_BYTES] __attribute__((aligned(8)));

void *ecc_null_calloc(size_t n, size_t sz) { (void)n; (void)sz; return NULL; }
void ecc_null_free(void *p) { (void)p; }
void ecc_halt(int code) { (void)code; for (;;) {} }

void ecc_init(void) { mbedtls_memory_buffer_alloc_init(ecc_heap, sizeof ecc_heap); }

/* par de chaves no grupo gid: sk = d (nb bytes, big-endian), pk = ponto não comprimido (pkl bytes) */
static int gen_pair(mbedtls_ecp_group_id gid, size_t nb, size_t pkl, uint8_t *pk, uint8_t *sk) {
    mbedtls_ecp_group g; mbedtls_mpi d; mbedtls_ecp_point Q;
    mbedtls_ecp_group_init(&g); mbedtls_mpi_init(&d); mbedtls_ecp_point_init(&Q);
    size_t ol = 0;
    int rc = mbedtls_ecp_group_load(&g, gid);
    if (!rc) rc = mbedtls_ecp_gen_keypair(&g, &d, &Q, f_rng, NULL);
    if (!rc) rc = mbedtls_mpi_write_binary(&d, sk, nb);
    if (!rc) rc = mbedtls_ecp_point_write_binary(&g, &Q, MBEDTLS_ECP_PF_UNCOMPRESSED, &ol, pk, pkl);
    if (!rc && ol != pkl) rc = -1;
    mbedtls_ecp_point_free(&Q); mbedtls_mpi_free(&d); mbedtls_ecp_group_free(&g);
    return rc ? -1 : 0;
}

int ecdh_p256_keygen(uint8_t *pk, uint8_t *sk) { return gen_pair(MBEDTLS_ECP_DP_SECP256R1, 32, 65, pk, sk); }
int ecdsa_keygen(int is384, uint8_t *pk, uint8_t *sk) {
    return is384 ? gen_pair(MBEDTLS_ECP_DP_SECP384R1, 48, 97, pk, sk)
                 : gen_pair(MBEDTLS_ECP_DP_SECP256R1, 32, 65, pk, sk);
}

/* ECDH "decaps": ss = x(d * ct), ct = ponto efêmero da ECU1 */
int ecdh_p256_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    mbedtls_ecp_group g; mbedtls_mpi d, z; mbedtls_ecp_point P;
    mbedtls_ecp_group_init(&g); mbedtls_mpi_init(&d); mbedtls_mpi_init(&z); mbedtls_ecp_point_init(&P);
    int rc = mbedtls_ecp_group_load(&g, MBEDTLS_ECP_DP_SECP256R1);
    if (!rc) rc = mbedtls_ecp_point_read_binary(&g, &P, ct, 65);
    if (!rc) rc = mbedtls_mpi_read_binary(&d, sk, 32);
    if (!rc) rc = mbedtls_ecdh_compute_shared(&g, &z, &P, &d, f_rng, NULL);
    if (!rc) rc = mbedtls_mpi_write_binary(&z, ss, 32);
    mbedtls_ecp_point_free(&P); mbedtls_mpi_free(&z); mbedtls_mpi_free(&d); mbedtls_ecp_group_free(&g);
    return rc ? -1 : 0;
}

/* assinatura DER (até 72 B em P-256, 104 B em P-384) sobre SHA-256/SHA-384 de m */
int ecdsa_sign(int is384, uint8_t *der, size_t *derlen, const uint8_t *m, size_t ml, const uint8_t *sk) {
    uint8_t h[48];
    size_t hl = is384 ? 48 : 32;
    if (is384) mbedtls_sha512(m, ml, h, 1); else mbedtls_sha256(m, ml, h, 0);
    mbedtls_ecdsa_context c;
    mbedtls_ecdsa_init(&c);
    int rc = mbedtls_ecp_group_load(&c.grp, is384 ? MBEDTLS_ECP_DP_SECP384R1 : MBEDTLS_ECP_DP_SECP256R1);
    if (!rc) rc = mbedtls_mpi_read_binary(&c.d, sk, is384 ? 48 : 32);
    uint8_t buf[MBEDTLS_ECDSA_MAX_LEN];
    size_t ol = 0;
    if (!rc) rc = mbedtls_ecdsa_write_signature(&c, is384 ? MBEDTLS_MD_SHA384 : MBEDTLS_MD_SHA256,
                                                h, hl, buf, sizeof buf, &ol, f_rng, NULL);
    mbedtls_ecdsa_free(&c);
    if (rc) return -1;
    for (size_t i = 0; i < ol; i++) der[i] = buf[i];
    *derlen = ol;
    return 0;
}
