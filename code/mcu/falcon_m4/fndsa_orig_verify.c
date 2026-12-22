/* fndsa_orig_verify.c -- verificador Falcon-512 "formato original" (= PQClean/liboqs Falcon-512 nao-padded) em cima do
 * codigo otimizado para Cortex-M4 do FN-DSA do pqm4 (crypto_sign/fndsa_provisional-512/m4f). 21/12/2026.
 *
 * POR QUE EXISTE: o FN-DSA do pqm4 verifica um esquema DIFERENTE do Falcon-512 do liboqs na Variscite:
 *   (1) hash-to-point do FN-DSA = SHAKE256(nonce || SHAKE256(pk)[64] || 0x00 || len(ctx) || ctx || msg);
 *       o Falcon original (liboqs) = SHAKE256(nonce || msg).
 *   (2) o api.c do pqm4 exige assinatura de exatamente 666 B (FNDSA_SIGNATURE_SIZE(9)); o liboqs "Falcon-512" emite
 *       assinaturas de tamanho variavel (<= 752 B; 754 B no fio com os 2 B de comprimento do protocolo).
 * O proprio fonte do pqm4 traz o "modo Falcon original" (util.c: hash_id comecando com o byte 0xFF -> hash = nonce||msg),
 * e o comp_decode do FN-DSA aceita bytes finais zero. O formato de pk (0x09 + 896 B) e o de assinatura
 * (0x39 | nonce[40] | s2 comprimido) sao os mesmos. Esta funcao e uma copia de inner_verify() (vrfy.c) com 3 diferencas:
 *   - id = "\xFF" (modo Falcon original: sem hash da chave publica, sem contexto);
 *   - comprimento da assinatura livre (>= 42 e <= 752), sem exigir 666 B;
 *   - temporarios na pilha (a imagem nao tem RAM estatica sobrando).
 * O resto (decodificacao, NTT, norma, limite beta^2 = 34 034 726 para logn = 9) e o mesmo codigo do pqm4.
 *
 * Interface igual a do PQClean/ liboqs (detached): 0 = valida, -1 = invalida, assinatura = [0x39][nonce 40][s2].
 * Provado contra assinaturas do PQClean falcon-512/clean no PC (host_test/), e contra o PQClean verify na placa
 * (autoteste do bench_main.c). Nada aqui altera arquivos do pqm4. */
#include "inner.h"

int fndsa_orig_falcon512_verify(const uint8_t *sig, size_t sig_len,
                                const uint8_t *m, size_t mlen, const uint8_t *pk)
{
    enum { LOGN = 9, N = 1 << LOGN, NONCELEN = 40, PKLEN = 897 };
    if (sig_len < 1 + NONCELEN + 1 || sig_len > 752) return -1;
    if (sig[0] != 0x30 + LOGN || pk[0] != LOGN) return -1;

    uint8_t tmpbuf[4 * N + 31];
    uint16_t *t1 = (uint16_t *)(void *)(((uintptr_t)tmpbuf + 31) & ~(uintptr_t)31);
    uint16_t *t2 = t1 + N;
    static const char ID_ORIG_FALCON[2] = { (char)0xFF, 0 };
    uint8_t hk[64];
    memset(hk, 0, sizeof hk);                           /* nao usado no modo Falcon original */

    /* t1 <- h (chave publica decodificada, em NTT) */
    if (mqpoly_decode(LOGN, pk + 1, t1) != PKLEN - 1) return -1;
    mqpoly_ext_to_int(LOGN, t1);
    mqpoly_int_to_ntt(LOGN, t1);

    /* t2 <- s2 (assinatura decodificada, em NTT); norma de s2 */
    if (!comp_decode(LOGN, sig + 1 + NONCELEN, sig_len - 1 - NONCELEN, (int16_t *)t2)) return -1;
    uint32_t norm2 = mqpoly_sqnorm_signed(LOGN, t2);
    mqpoly_signed_to_int(LOGN, t2);
    mqpoly_int_to_ntt(LOGN, t2);

    /* t2 <- s2*h */
    mqpoly_mul_ntt(LOGN, t2, t1);
    mqpoly_ntt_to_int(LOGN, t2);

    /* t1 <- c = hash_to_point(nonce || msg) */
    hash_to_point(LOGN, sig + 1, hk, NULL, 0, ID_ORIG_FALCON, m, mlen, t1);
    mqpoly_ext_to_int(LOGN, t1);

    /* s1 = c - s2*h e sua norma */
    mqpoly_sub(LOGN, t1, t2);
    mqpoly_int_to_ext(LOGN, t1);
    uint32_t norm1 = mqpoly_sqnorm_ext(LOGN, t1);

    if (norm1 >= -norm2) return -1;                     /* overflow */
    return mqpoly_sqnorm_is_acceptable(LOGN, norm1 + norm2) ? 0 : -1;
}
