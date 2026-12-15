/* pqcan_v2.h — núcleo do protocolo v2 (handshake revisado), comum ao par Linux (handshake_v2.c), às imagens
 * _v2 das MCUs (e2_mcu/ecu1_fw/main_v2.c, e2_mcu/ecu2_g0b1_fw/main_v2.c) e ao teste de compatibilidade
 * (v2_test/). 14/12/2026.
 *
 * Referência de bytes: model/protocol/pqcan.py (ECU1v2/ECU2v2,
 * v2_frames/v2_recv, ann_body, hkdf, mac). O teste v2_test/test_v2_compat.py confere os bytes no fio.
 *
 *   ANN (0x100, ECU2 -> ECU1) = epoch(4, BE) | len(pk)(2, BE) | pk | sig
 *        sig = Sign(sk_id, ann_body), ann_body = "PQCAN-ANN-v2|" ECU2 "|" KEM "|" SIG "|" epoch(4, BE) "|" pk
 *   REQ (0x101, ECU1 -> ECU2) = epoch(4) | idlen(1) | ECU1-id | nonce(16) | ct | tag1(16)
 *   RSP (0x102, ECU2 -> ECU1) = tag2(16)
 *   tr = SHA-256(ann_body | sig | ECU1-id | nonce | ct);  kc1, kc2, ks = HKDF-SHA256(ss, salt = tr,
 *   info = "kc1" | "kc2" | "session", 32 B);  tag1 = HMAC(kc1, tr)[:16];  tag2 = HMAC(kc2, tr)[:16]
 *   Fragmento (frame CAN FD de 64 B): [seq][tag = epoch & 0xFF][62 B]; o corpo é len(msg)(2, BE) | msg,
 *   o último fragmento é completado com zeros. Fragmento com tag alheia = descartado; quebra de sequência
 *   = mensagem abortada.
 *
 * Fora do pqcan.py (só do harness, para não esperar o timeout num aborto):
 *   0x103 ABORT1 (ECU1 -> ECU2) [0x01]: assinatura do ANN inválida (ou época velha: [0x04]).
 *   0x10A ABORT2 (ECU2 -> ECU1) [0x02]: tag1 não confere (confirmação de chave); [0x03]: REQ malformado.
 *   No pqcan.py o aborto é silencioso (o outro lado esgota o tempo). Nenhum dos dois entra na janela de
 *   uma tentativa "ok".
 *
 * SHA-256/HMAC/HKDF: implementação própria, compacta e portável (C99, sem alocação), conferida contra
 * FIPS 180-4 ("abc"), RFC 4231 (casos 1 e 2) e RFC 5869 (caso 1) em v2_selftest() e, no PC, contra
 * hashlib/hmac/cryptography do Python (v2_test/test_v2_compat.py).
 */
#ifndef PQCAN_V2_H
#define PQCAN_V2_H
#include <stdint.h>
#include <stddef.h>

#define V2_ID_ANN    0x100
#define V2_ID_REQ    0x101
#define V2_ID_RSP    0x102
#define V2_ID_ABORT1 0x103
#define V2_ID_ABORT2 0x10A
#define V2_PAYLOAD   62
#define V2_NONCE     16
#define V2_TAGLEN    16
#define V2_NFRAMES(len) ((unsigned)(((len) + 2 + V2_PAYLOAD - 1) / V2_PAYLOAD))
/* prefixo do ann_body: 13 + |ECU2| + 1 + |KEM| + 1 + |SIG| + 1 + 4 + 1 */
#define V2_PREFIX_LEN(l2, lk, ls) (13u + (l2) + 1u + (lk) + 1u + (ls) + 1u + 4u + 1u)
/* REQ: 4 + 1 + |ECU1| + 16 + ct + 16 */
#define V2_REQ_LEN(l1, ct) (4u + 1u + (l1) + V2_NONCE + (ct) + V2_TAGLEN)

/* ---------------------------------------------------------------- SHA-256 / HMAC / HKDF */
typedef struct { uint32_t h[8]; uint64_t n; uint8_t buf[64]; uint32_t used; } v2_sha256_ctx;
void v2_sha256_init(v2_sha256_ctx *c);
void v2_sha256_update(v2_sha256_ctx *c, const void *m, size_t len);
void v2_sha256_final(v2_sha256_ctx *c, uint8_t out[32]);
void v2_sha256(const void *m, size_t len, uint8_t out[32]);
void v2_hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *m, size_t mlen, uint8_t out[32]);
/* HKDF-SHA256 (RFC 5869) genérico; olen <= 255*32. salt NULL/0 = 32 zeros */
int v2_hkdf_sha256(const uint8_t *ikm, size_t ilen, const uint8_t *salt, size_t slen,
                   const uint8_t *info, size_t infolen, uint8_t *out, size_t olen);

/* ---------------------------------------------------------------- protocolo */
/* escreve o prefixo do ann_body (ann_body = prefixo | pk); devolve o tamanho */
size_t v2_ann_prefix(uint8_t *out, const char *ecu2, const char *kem, const char *sig, uint32_t epoch);
/* kc1, kc2, ks = HKDF(ss, salt = tr, info) */
void v2_derive(const uint8_t *ss, size_t sslen, const uint8_t tr[32],
               uint8_t kc1[32], uint8_t kc2[32], uint8_t ks[32]);
void v2_mac16(const uint8_t k[32], const uint8_t tr[32], uint8_t out[16]);
int  v2_eq(const uint8_t *a, const uint8_t *b, size_t n);           /* 1 se iguais, tempo constante */
void v2_put_be32(uint8_t *p, uint32_t v);
uint32_t v2_be32(const uint8_t *p);
/* hash curto do segredo (igual ao v3/v4: s = s*31 + k[i] sobre 8 bytes, & 0x7fffffff), aqui sobre ks */
uint32_t v2_khash(const uint8_t k[32]);

/* fragmento k (0..V2_NFRAMES(len)-1) da mensagem msg[len] com a tag dada -> out[64] */
void v2_frame(uint8_t out[64], const uint8_t *msg, size_t len, uint8_t tag, unsigned k);

/* remontagem (= v2_recv do pqcan.py). buf recebe o corpo (len(2) | msg | zeros);
 * cap >= V2_NFRAMES(max_len) * 62. tag = -1: trava na tag do primeiro fragmento com seq 0. */
typedef struct { uint8_t *buf; size_t cap, got, max_len; uint32_t need; uint8_t seq; int tag, have_need; } v2_rx_t;
void v2_rx_init(v2_rx_t *r, uint8_t *buf, size_t cap, int tag, size_t max_len);
/* 0 = falta fragmento; 1 = mensagem completa; -1 = fragmento alheio (descartado); -2 = abortada */
int  v2_rx_push(v2_rx_t *r, const uint8_t fr[64]);
#define V2_RX_MSG(r) ((r)->buf + 2)
#define V2_RX_LEN(r) ((size_t)(r)->need)

/* 0 se SHA-256("abc"), RFC 4231 casos 1-2 e RFC 5869 caso 1 conferem; senão o nº do primeiro que falhou */
int v2_selftest(void);

#endif
