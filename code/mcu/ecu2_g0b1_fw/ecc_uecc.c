/* ecc_uecc.c — alternativa ao ecc_mcu.c (mbedTLS) da ECU2 da E3, com micro-ecc v2.1 (kmackay). 14/12/2026.
 * Exporta os mesmos símbolos do ecc_mcu.c; build.ps1 -Set ecc -Ecc uecc escolhe este arquivo.
 * Formato no fio idêntico ao ecc_mcu.c e ao ecu1_fw/ecc_uecc.c:
 *   - ECDSA: pk = ponto não comprimido (0x04||x||y: 65 B P-256, 97 B P-384); sk = escalar big-endian (32/48 B);
 *     assinatura DER (r||s do micro-ecc convertido aqui); hash SHA-256 (P-256) ou SHA-384 (P-384) do mbedTLS.
 *   - ECDH-P256 como KEM: pk = ponto de 65 B; ct = ponto efêmero da ECU1 (65 B); ss = coordenada x (32 B).
 * O mbedTLS só entra pelo SHA-2; os stubs de calloc/free/exit são os exigidos por mbedtls_cfg. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "uECC.h"
#include "mbedtls/sha256.h"
#include "mbedtls/sha512.h"

int randombytes(uint8_t *buf, size_t n);
static int uecc_rng(uint8_t *d, unsigned n) { randombytes(d, n); return 1; }

void *ecc_null_calloc(size_t n, size_t sz) { (void)n; (void)sz; return NULL; }
void ecc_null_free(void *p) { (void)p; }
void ecc_halt(int code) { (void)code; for (;;) {} }
void ecc_init(void) { uECC_set_rng(uecc_rng); }

/* par de chaves: sk = escalar big-endian (nb bytes); pk = 0x04||x||y */
static int gen_pair(uECC_Curve c, uint8_t *pk, uint8_t *sk) {
    pk[0] = 0x04;
    return uECC_make_key(pk + 1, sk, c) ? 0 : -1;
}
int ecdh_p256_keygen(uint8_t *pk, uint8_t *sk) { return gen_pair(uECC_secp256r1(), pk, sk); }
int ecdsa_keygen(int is384, uint8_t *pk, uint8_t *sk) {
    return gen_pair(is384 ? uECC_secp384r1() : uECC_secp256r1(), pk, sk);
}

/* ECDH "decaps": ss = x(d * ct), ct = ponto efêmero da ECU1 (validado antes do produto) */
int ecdh_p256_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    if (ct[0] != 0x04 || !uECC_valid_public_key(ct + 1, uECC_secp256r1())) return -1;
    return uECC_shared_secret(ct + 1, sk, ss, uECC_secp256r1()) ? 0 : -1;
}

/* INTEGER DER mínimo de um inteiro sem sinal big-endian de n bytes; devolve bytes escritos */
static size_t der_int(uint8_t *o, const uint8_t *v, size_t n) {
    while (n > 1 && *v == 0) { v++; n--; }
    size_t pad = (v[0] & 0x80) ? 1 : 0;
    o[0] = 0x02; o[1] = (uint8_t)(n + pad);
    if (pad) o[2] = 0;
    memcpy(o + 2 + pad, v, n);
    return 2 + pad + n;
}

/* assinatura DER (até 72 B em P-256, 104 B em P-384) sobre SHA-256/SHA-384 de m */
int ecdsa_sign(int is384, uint8_t *der, size_t *derlen, const uint8_t *m, size_t ml, const uint8_t *sk) {
    uint8_t h[48], rs[96], body[2 * (3 + 48)];
    size_t n = is384 ? 48 : 32;
    if (is384) mbedtls_sha512(m, ml, h, 1); else mbedtls_sha256(m, ml, h, 0);
    if (!uECC_sign(sk, h, (unsigned)n, rs, is384 ? uECC_secp384r1() : uECC_secp256r1())) return -1;
    size_t bl = der_int(body, rs, n);
    bl += der_int(body + bl, rs + n, n);
    if (bl > 127) return -1;                      /* forma curta do comprimento basta: máx. 102 B */
    der[0] = 0x30; der[1] = (uint8_t)bl;
    memcpy(der + 2, body, bl);
    *derlen = bl + 2;
    return 0;
}
