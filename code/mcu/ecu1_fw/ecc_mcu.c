/* ecc_mcu.c — ECDSA (verify) e ECDH-P256 (encaps) com mbedTLS 3.6.8 para a ECU1 da E2. 06/12/2026.
 * Formato no fio idêntico ao handshake_matrix_v3/v4 (OpenSSL na Variscite):
 *   - ECDSA: chave pública = ponto não comprimido (65 B P-256, 97 B P-384); assinatura DER;
 *     hash SHA-256 (P-256) ou SHA-384 (P-384) sobre a mensagem (= PK do KEM).
 *   - ECDH-P256 como KEM: pk = ponto de 65 B; ct = ponto efêmero de 65 B; ss = coordenada x (32 B).
 * O carregamento do grupo e a leitura da chave ficam dentro da janela medida, como no OpenSSL
 * (a Variscite reconstrói o EC_KEY a cada verify). */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#include <stdint.h>
#include <stddef.h>
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/sha256.h"
#include "mbedtls/sha512.h"
#include "mbedtls/memory_buffer_alloc.h"

int randombytes(uint8_t *buf, size_t n);
static int f_rng(void *p, unsigned char *b, size_t n) { (void)p; return randombytes(b, n); }

#ifndef ECC_HEAP_BYTES
#define ECC_HEAP_BYTES 8704   /* também serve de spk_buf em main.c (só no provisionamento) */
#endif
unsigned char ecc_heap[ECC_HEAP_BYTES] __attribute__((aligned(8)));
size_t ecc_heap_peak;                       /* pico de uso do heap (diagnóstico) */

void *ecc_null_calloc(size_t n, size_t sz) { (void)n; (void)sz; return NULL; }
void ecc_null_free(void *p) { (void)p; }
void ecc_halt(int code) { (void)code; for (;;) {} }

void ecc_init(void) { mbedtls_memory_buffer_alloc_init(ecc_heap, sizeof ecc_heap); }

static void heap_peak(void) {
#if defined(MBEDTLS_MEMORY_DEBUG)
    size_t cur, blk; mbedtls_memory_buffer_alloc_max_get(&cur, &blk); ecc_heap_peak = cur;
#endif
}

static int ecdsa_verify(mbedtls_ecp_group_id gid, int is384, const uint8_t *sig, size_t siglen,
                        const uint8_t *m, size_t mlen, const uint8_t *pk, size_t pklen) {
    uint8_t h[48];
    size_t hl = is384 ? 48 : 32;
    if (is384) mbedtls_sha512(m, mlen, h, 1); else mbedtls_sha256(m, mlen, h, 0);
    mbedtls_ecdsa_context c;
    mbedtls_ecdsa_init(&c);
    int rc = mbedtls_ecp_group_load(&c.grp, gid);
    if (!rc) rc = mbedtls_ecp_point_read_binary(&c.grp, &c.Q, pk, pklen);
    if (!rc) rc = mbedtls_ecdsa_read_signature(&c, h, hl, sig, siglen);
    heap_peak();
    mbedtls_ecdsa_free(&c);
    return rc ? -1 : 0;
}

int ecdsa_p256_vrfy(const uint8_t *sg, size_t sl, const uint8_t *m, size_t ml, const uint8_t *cx, size_t cl,
                    const uint8_t *pk) { (void)cx; (void)cl; return ecdsa_verify(MBEDTLS_ECP_DP_SECP256R1, 0, sg, sl, m, ml, pk, 65); }
int ecdsa_p384_vrfy(const uint8_t *sg, size_t sl, const uint8_t *m, size_t ml, const uint8_t *cx, size_t cl,
                    const uint8_t *pk) { (void)cx; (void)cl; return ecdsa_verify(MBEDTLS_ECP_DP_SECP384R1, 1, sg, sl, m, ml, pk, 97); }

/* ECDH-P256 "encaps": par efêmero (d, Q); ct = Q; ss = x(d * peer) */
int ecdh_p256_enc(unsigned char *ct, unsigned char *ss, const unsigned char *pk) {
    mbedtls_ecp_group g; mbedtls_mpi d, z; mbedtls_ecp_point Q, P;
    mbedtls_ecp_group_init(&g); mbedtls_mpi_init(&d); mbedtls_mpi_init(&z);
    mbedtls_ecp_point_init(&Q); mbedtls_ecp_point_init(&P);
    size_t ol = 0;
    int rc = mbedtls_ecp_group_load(&g, MBEDTLS_ECP_DP_SECP256R1);
    if (!rc) rc = mbedtls_ecp_point_read_binary(&g, &P, pk, 65);
    if (!rc) rc = mbedtls_ecdh_gen_public(&g, &d, &Q, f_rng, NULL);
    if (!rc) rc = mbedtls_ecp_point_write_binary(&g, &Q, MBEDTLS_ECP_PF_UNCOMPRESSED, &ol, ct, 65);
    if (!rc && ol != 65) rc = -1;
    if (!rc) rc = mbedtls_ecdh_compute_shared(&g, &z, &P, &d, f_rng, NULL);
    if (!rc) rc = mbedtls_mpi_write_binary(&z, ss, 32);
    heap_peak();
    mbedtls_ecp_point_free(&P); mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&z); mbedtls_mpi_free(&d); mbedtls_ecp_group_free(&g);
    return rc ? -1 : 0;
}
