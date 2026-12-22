/* ecc_uecc.c — alternativa ao ecc_mcu.c com micro-ecc v2.1 (kmackay, 04/12/2026) para ECDSA-P256/P384 (verify)
 * e ECDH-P256 (encaps). 06/12/2026. Mesmo formato no fio (OpenSSL no v3/v4): pk = ponto não comprimido (0x04||x||y),
 * assinatura DER (convertida aqui para r||s), hash SHA-256/SHA-384 (do mbedTLS), ss = coordenada x (32 B).
 * Exporta os mesmos símbolos do ecc_mcu.c; build.ps1 -Ecc uecc escolhe este arquivo. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "uECC.h"
#include "mbedtls/sha256.h"
#include "mbedtls/sha512.h"

int randombytes(uint8_t *buf, size_t n);
static int uecc_rng(uint8_t *d, unsigned n) { randombytes(d, n); return 1; }

/* spk_buf de main.c aponta para cá (mesmo tamanho do ecc_mcu.c) */
unsigned char ecc_heap[1920] __attribute__((aligned(8)));
/* stubs exigidos pelo config do mbedTLS (só o SHA-2 dele é usado aqui) */
void *ecc_null_calloc(size_t n, size_t sz) { (void)n; (void)sz; return NULL; }
void ecc_null_free(void *p) { (void)p; }
void ecc_halt(int code) { (void)code; for (;;) {} }
void ecc_init(void) { uECC_set_rng(uecc_rng); }

/* DER SEQUENCE{INTEGER r, INTEGER s} -> r||s com n bytes cada. 0 = ok */
static int der_to_raw(const uint8_t *d, size_t dl, uint8_t *rs, size_t n) {
    size_t i = 0;
    if (dl < 8 || d[i++] != 0x30) return -1;
    size_t L = d[i++]; if (L & 0x80) return -1; if (i + L != dl) return -1;
    for (int k = 0; k < 2; k++) {
        if (i + 2 > dl || d[i++] != 0x02) return -1;
        size_t il = d[i++]; if (il & 0x80 || i + il > dl || il == 0) return -1;
        const uint8_t *p = d + i; size_t pl = il; i += il;
        while (pl > n && *p == 0) { p++; pl--; }
        if (pl > n) return -1;
        memset(rs + k * n, 0, n - pl); memcpy(rs + k * n + (n - pl), p, pl);
    }
    return (i == dl) ? 0 : -1;
}

static int verify(uECC_Curve c, size_t n, const uint8_t *sig, size_t sl, const uint8_t *m, size_t ml,
                  const uint8_t *pk) {
    uint8_t h[48], rs[96];
    if (n == 48) mbedtls_sha512(m, ml, h, 1); else mbedtls_sha256(m, ml, h, 0);
    if (pk[0] != 0x04 || der_to_raw(sig, sl, rs, n)) return -1;
    return uECC_verify(pk + 1, h, (unsigned)n, rs, c) ? 0 : -1;
}
int ecdsa_p256_vrfy(const uint8_t *sg, size_t sl, const uint8_t *m, size_t ml, const uint8_t *cx, size_t cl,
                    const uint8_t *pk) { (void)cx; (void)cl; return verify(uECC_secp256r1(), 32, sg, sl, m, ml, pk); }
int ecdsa_p384_vrfy(const uint8_t *sg, size_t sl, const uint8_t *m, size_t ml, const uint8_t *cx, size_t cl,
                    const uint8_t *pk) { (void)cx; (void)cl; return verify(uECC_secp384r1(), 48, sg, sl, m, ml, pk); }

int ecdh_p256_enc(unsigned char *ct, unsigned char *ss, const unsigned char *pk) {
    uint8_t priv[32];
    if (pk[0] != 0x04) return -1;
    ct[0] = 0x04;
    if (!uECC_make_key(ct + 1, priv, uECC_secp256r1())) return -1;
    int ok = uECC_shared_secret(pk + 1, priv, ss, uECC_secp256r1());
    memset(priv, 0, sizeof priv);
    return ok ? 0 : -1;
}
