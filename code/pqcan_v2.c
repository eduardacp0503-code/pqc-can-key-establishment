/* pqcan_v2.c — ver pqcan_v2.h. 14/12/2026. C99, sem alocação dinâmica, sem dependências. */
#include <string.h>
#include "pqcan_v2.h"

/* ================================================================ SHA-256 (FIPS 180-4) */
static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(uint32_t h[8], const uint8_t *p) {
    uint32_t w[16], a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], k = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t x;
        if (i < 16) {
            x = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16) | ((uint32_t)p[4 * i + 2] << 8) | p[4 * i + 3];
        } else {
            uint32_t w15 = w[(i - 15) & 15], w2 = w[(i - 2) & 15];
            x = w[i & 15] + (ROR(w15, 7) ^ ROR(w15, 18) ^ (w15 >> 3)) + w[(i - 7) & 15] +
                (ROR(w2, 17) ^ ROR(w2, 19) ^ (w2 >> 10));
        }
        w[i & 15] = x;
        uint32_t t1 = k + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + x;
        uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        k = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += k;
}

void v2_sha256_init(v2_sha256_ctx *c) {
    static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    memcpy(c->h, iv, sizeof iv);
    c->n = 0; c->used = 0;
}
void v2_sha256_update(v2_sha256_ctx *c, const void *m, size_t len) {
    const uint8_t *p = (const uint8_t *)m;
    c->n += len;
    if (c->used) {
        size_t t = 64 - c->used; if (t > len) t = len;
        memcpy(c->buf + c->used, p, t); c->used += (uint32_t)t; p += t; len -= t;
        if (c->used < 64) return;
        sha256_block(c->h, c->buf); c->used = 0;
    }
    while (len >= 64) { sha256_block(c->h, p); p += 64; len -= 64; }
    if (len) { memcpy(c->buf, p, len); c->used = (uint32_t)len; }
}
void v2_sha256_final(v2_sha256_ctx *c, uint8_t out[32]) {
    uint64_t bits = c->n * 8;
    uint8_t pad = 0x80, z = 0, L[8];
    for (int i = 0; i < 8; i++) L[i] = (uint8_t)(bits >> (56 - 8 * i));
    v2_sha256_update(c, &pad, 1);
    while (c->used != 56) v2_sha256_update(c, &z, 1);
    v2_sha256_update(c, L, 8);
    for (int i = 0; i < 8; i++) {
        out[4 * i] = (uint8_t)(c->h[i] >> 24); out[4 * i + 1] = (uint8_t)(c->h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(c->h[i] >> 8); out[4 * i + 3] = (uint8_t)c->h[i];
    }
}
void v2_sha256(const void *m, size_t len, uint8_t out[32]) {
    v2_sha256_ctx c; v2_sha256_init(&c); v2_sha256_update(&c, m, len); v2_sha256_final(&c, out);
}

/* ================================================================ HMAC-SHA256 (RFC 2104) e HKDF (RFC 5869) */
void v2_hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *m, size_t mlen, uint8_t out[32]) {
    uint8_t k0[64], pad[64], ih[32];
    v2_sha256_ctx c;
    memset(k0, 0, 64);
    if (klen > 64) v2_sha256(key, klen, k0); else if (klen) memcpy(k0, key, klen);
    for (int i = 0; i < 64; i++) pad[i] = k0[i] ^ 0x36;
    v2_sha256_init(&c); v2_sha256_update(&c, pad, 64); v2_sha256_update(&c, m, mlen); v2_sha256_final(&c, ih);
    for (int i = 0; i < 64; i++) pad[i] = k0[i] ^ 0x5c;
    v2_sha256_init(&c); v2_sha256_update(&c, pad, 64); v2_sha256_update(&c, ih, 32); v2_sha256_final(&c, out);
    memset(k0, 0, 64); memset(pad, 0, 64);
}
int v2_hkdf_sha256(const uint8_t *ikm, size_t ilen, const uint8_t *salt, size_t slen,
                   const uint8_t *info, size_t infolen, uint8_t *out, size_t olen) {
    static const uint8_t zero[32] = {0};
    uint8_t prk[32], t[32], blk[64 + 32 + 1];
    if (olen > 255u * 32u || infolen > 64) return -1;
    if (!salt || !slen) { salt = zero; slen = 32; }
    v2_hmac_sha256(salt, slen, ikm, ilen, prk);
    size_t done = 0, tl = 0;
    for (uint8_t i = 1; done < olen; i++) {
        memcpy(blk, t, tl); memcpy(blk + tl, info, infolen); blk[tl + infolen] = i;
        v2_hmac_sha256(prk, 32, blk, tl + infolen + 1, t); tl = 32;
        size_t n = olen - done < 32 ? olen - done : 32;
        memcpy(out + done, t, n); done += n;
    }
    memset(prk, 0, 32); memset(t, 0, 32);
    return 0;
}

/* ================================================================ protocolo */
void v2_put_be32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
uint32_t v2_be32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }

size_t v2_ann_prefix(uint8_t *out, const char *ecu2, const char *kem, const char *sig, uint32_t epoch) {
    size_t n = 0, l;
    memcpy(out, "PQCAN-ANN-v2|", 13); n = 13;
    l = strlen(ecu2); memcpy(out + n, ecu2, l); n += l; out[n++] = '|';
    l = strlen(kem);  memcpy(out + n, kem, l);  n += l; out[n++] = '|';
    l = strlen(sig);  memcpy(out + n, sig, l);  n += l; out[n++] = '|';
    v2_put_be32(out + n, epoch); n += 4; out[n++] = '|';
    return n;
}
void v2_derive(const uint8_t *ss, size_t sslen, const uint8_t tr[32],
               uint8_t kc1[32], uint8_t kc2[32], uint8_t ks[32]) {
    v2_hkdf_sha256(ss, sslen, tr, 32, (const uint8_t *)"kc1", 3, kc1, 32);
    v2_hkdf_sha256(ss, sslen, tr, 32, (const uint8_t *)"kc2", 3, kc2, 32);
    v2_hkdf_sha256(ss, sslen, tr, 32, (const uint8_t *)"session", 7, ks, 32);
}
void v2_mac16(const uint8_t k[32], const uint8_t tr[32], uint8_t out[16]) {
    uint8_t m[32]; v2_hmac_sha256(k, 32, tr, 32, m); memcpy(out, m, 16);
}
int v2_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0; for (size_t i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}
uint32_t v2_khash(const uint8_t k[32]) {
    uint64_t s = 0; for (int i = 0; i < 8; i++) s = s * 31 + k[i];
    return (uint32_t)(s & 0x7fffffffu);
}

void v2_frame(uint8_t out[64], const uint8_t *msg, size_t len, uint8_t tag, unsigned k) {
    /* corpo = len(2, BE) | msg; o fragmento k leva o corpo[62k .. 62k+62) */
    out[0] = (uint8_t)k; out[1] = tag;
    for (unsigned j = 0; j < V2_PAYLOAD; j++) {
        size_t pos = (size_t)k * V2_PAYLOAD + j;    /* posição no corpo */
        uint8_t b;
        if (pos == 0) b = (uint8_t)(len >> 8);
        else if (pos == 1) b = (uint8_t)len;
        else if (pos - 2 < len) b = msg[pos - 2];
        else b = 0;
        out[2 + j] = b;
    }
}

void v2_rx_init(v2_rx_t *r, uint8_t *buf, size_t cap, int tag, size_t max_len) {
    r->buf = buf; r->cap = cap; r->got = 0; r->need = 0; r->have_need = 0; r->seq = 0;
    r->tag = tag; r->max_len = max_len;
}
int v2_rx_push(v2_rx_t *r, const uint8_t fr[64]) {
    if (r->tag < 0 && fr[0] == 0) r->tag = fr[1];           /* trava na 1a tag com seq 0 */
    if (r->tag < 0 || fr[1] != (uint8_t)r->tag) return -1;  /* alheio: descarta */
    if (fr[0] != r->seq) return -2;                         /* quebra de sequência: aborta */
    if (r->got + V2_PAYLOAD > r->cap) return -2;
    memcpy(r->buf + r->got, fr + 2, V2_PAYLOAD); r->got += V2_PAYLOAD; r->seq++;
    if (!r->have_need) {
        r->need = ((uint32_t)r->buf[0] << 8) | r->buf[1]; r->have_need = 1;
        if (r->need > r->max_len) return -2;
        if ((size_t)V2_NFRAMES(r->need) * V2_PAYLOAD > r->cap) return -2;
    }
    return (r->got >= (size_t)r->need + 2) ? 1 : 0;
}

/* ================================================================ autoteste */
static int hexeq(const uint8_t *b, const char *hex, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned v = 0;
        for (int j = 0; j < 2; j++) {
            char c = hex[2 * i + j];
            v = (v << 4) | (unsigned)(c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10);
        }
        if (b[i] != v) return 0;
    }
    return 1;
}
int v2_selftest(void) {
    uint8_t out[42], key[22], salt[13], info[10];
    /* 1: FIPS 180-4 / NIST, SHA-256("abc") */
    v2_sha256("abc", 3, out);
    if (!hexeq(out, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", 32)) return 1;
    /* 2: RFC 4231, caso 1 */
    memset(key, 0x0b, 20);
    v2_hmac_sha256(key, 20, (const uint8_t *)"Hi There", 8, out);
    if (!hexeq(out, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", 32)) return 2;
    /* 3: RFC 4231, caso 2 */
    v2_hmac_sha256((const uint8_t *)"Jefe", 4, (const uint8_t *)"what do ya want for nothing?", 28, out);
    if (!hexeq(out, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", 32)) return 3;
    /* 4: RFC 5869, caso 1 (OKM de 42 B) */
    memset(key, 0x0b, 22);
    for (int i = 0; i < 13; i++) salt[i] = (uint8_t)i;
    for (int i = 0; i < 10; i++) info[i] = (uint8_t)(0xf0 + i);
    v2_hkdf_sha256(key, 22, salt, 13, info, 10, out, 42);
    if (!hexeq(out, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", 42)) return 4;
    return 0;
}
