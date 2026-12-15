/* mbedtls_config.h mínimo para a ECU2 da E3 (06/12/2026): ECDSA (P-256/P-384, sign+verify) e ECDH-P256 (keygen+shared). Mesmo config da ECU1.
 * Substitui o config padrão do mbedTLS 3.6.8 por estar antes no caminho de include (-I mbedtls_cfg).
 * Heap: alocador de buffer estático do próprio mbedTLS (sem malloc da newlib). */
#ifndef E2_MBEDTLS_CONFIG_H
#define E2_MBEDTLS_CONFIG_H
#define MBEDTLS_HAVE_ASM
#define MBEDTLS_NO_PLATFORM_ENTROPY
#define MBEDTLS_PLATFORM_C
#define MBEDTLS_PLATFORM_MEMORY
#define MBEDTLS_MEMORY_BUFFER_ALLOC_C
#define MBEDTLS_BIGNUM_C
#define MBEDTLS_ECP_C
#define MBEDTLS_ECP_DP_SECP256R1_ENABLED
#define MBEDTLS_ECP_DP_SECP384R1_ENABLED
#define MBEDTLS_ECP_NIST_OPTIM
#define MBEDTLS_ECP_WINDOW_SIZE 4
#define MBEDTLS_ECP_FIXED_POINT_OPTIM 0
#define MBEDTLS_ECDSA_C
#define MBEDTLS_ECDH_C
#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C
#define MBEDTLS_SHA256_C
#define MBEDTLS_SHA384_C
#define MBEDTLS_SHA512_C
/* sem libc de sistema: calloc/free padrão nunca usados (o alocador estático é instalado em ecc_init);
 * exit vira laço infinito. Evita puxar malloc/stdio da newlib. */
#include <stddef.h>
void *ecc_null_calloc(size_t n, size_t sz);
void ecc_null_free(void *p);
void ecc_halt(int code);
#define MBEDTLS_PLATFORM_STD_CALLOC ecc_null_calloc
#define MBEDTLS_PLATFORM_STD_FREE   ecc_null_free
#define MBEDTLS_PLATFORM_EXIT_MACRO ecc_halt
#endif
