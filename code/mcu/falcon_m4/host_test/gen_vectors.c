/* gen_vectors.c -- teste de interoperabilidade NO PC (Linux/WSL) + gerador dos vetores do bench da placa. 21/12/2026.
 *   - assina com o PQClean falcon-512/clean (mesma base de codigo do liboqs que a Variscite usa; formato "nao-padded");
 *   - verifica com (a) o proprio PQClean e (b) fndsa_orig_falcon512_verify (FN-DSA do pqm4 em modo Falcon original);
 *   - tentativas adulteradas (1 bit da assinatura, da mensagem, da pk) devem ser rejeitadas pelos dois;
 *   - mede a distribuicao dos tamanhos de assinatura (quantas > 666 B, o limite do formato padded/FN-DSA);
 *   - escreve ../bench_vectors.h com NV vetores (pk fixa, mensagens de 800 B = tamanho da PK do ML-KEM-512).
 * Determinista (PRNG xorshift com semente fixa): rodar de novo gera o mesmo arquivo.
 * No PC o FN-DSA roda em C (archflags.h zerado numa COPIA), nao no assembly do M4: o que isto prova e a logica de
 * formato/hash/norma; o assembly e conferido pelo autoteste do bench na propria placa. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "api.h"   /* PQClean falcon-512 clean */

#define NV 8
#define MLEN 800
#define NSTAT 300

int fndsa_orig_falcon512_verify(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
#define PQ_VERIFY PQCLEAN_FALCON512_CLEAN_crypto_sign_verify

static uint64_t xs = 0x243F6A8885A308D3ull;
static uint64_t rnd64(void) { xs ^= xs << 13; xs ^= xs >> 7; xs ^= xs << 17; return xs; }
int PQCLEAN_randombytes(uint8_t *b, size_t n) { for (size_t i = 0; i < n; i++) b[i] = (uint8_t)(rnd64() >> 24); return 0; }
int randombytes(uint8_t *b, size_t n) { return PQCLEAN_randombytes(b, n); }

static uint8_t pk[897], sk[1281];
static int fail = 0;
#define CHECK(c, what) do { if (!(c)) { printf("FALHA: %s\n", what); fail++; } } while (0)

int main(void) {
    PQCLEAN_FALCON512_CLEAN_crypto_sign_keypair(pk, sk);
    static uint8_t msg[NSTAT][MLEN], sig[NSTAT][800];
    size_t sl[NSTAT];
    int over666 = 0, minl = 9999, maxl = 0; double sum = 0;
    for (int i = 0; i < NSTAT; i++) {
        PQCLEAN_randombytes(msg[i], MLEN);
        PQCLEAN_FALCON512_CLEAN_crypto_sign_signature(sig[i], &sl[i], msg[i], MLEN, sk);
        if (sl[i] > 666) over666++;
        if ((int)sl[i] < minl) minl = (int)sl[i];
        if ((int)sl[i] > maxl) maxl = (int)sl[i];
        sum += (double)sl[i];
        CHECK(PQ_VERIFY(sig[i], sl[i], msg[i], MLEN, pk) == 0, "PQClean verify de assinatura propria");
        CHECK(fndsa_orig_falcon512_verify(sig[i], sl[i], msg[i], MLEN, pk) == 0, "FN-DSA(modo Falcon original) verify de assinatura do PQClean");
        uint8_t t[800];
        memcpy(t, sig[i], sl[i]); t[100 + (i % 300)] ^= 1u << (i & 7);
        CHECK(PQ_VERIFY(t, sl[i], msg[i], MLEN, pk) != 0, "PQClean deveria rejeitar assinatura adulterada");
        CHECK(fndsa_orig_falcon512_verify(t, sl[i], msg[i], MLEN, pk) != 0, "FN-DSA deveria rejeitar assinatura adulterada");
        uint8_t mt[MLEN]; memcpy(mt, msg[i], MLEN); mt[i % MLEN] ^= 0x10;
        CHECK(PQ_VERIFY(sig[i], sl[i], mt, MLEN, pk) != 0, "PQClean deveria rejeitar mensagem adulterada");
        CHECK(fndsa_orig_falcon512_verify(sig[i], sl[i], mt, MLEN, pk) != 0, "FN-DSA deveria rejeitar mensagem adulterada");
        uint8_t pt[897]; memcpy(pt, pk, 897); pt[1 + (i * 7) % 896] ^= 1;
        CHECK(fndsa_orig_falcon512_verify(sig[i], sl[i], msg[i], MLEN, pt) != 0, "FN-DSA deveria rejeitar pk adulterada");
        /* a mesma assinatura com zeros no fim (formato padded, 666 B) tambem deve ser aceita pelo FN-DSA */
        if (sl[i] <= 666) {
            uint8_t pd[666]; memset(pd, 0, sizeof pd); memcpy(pd, sig[i], sl[i]);
            CHECK(fndsa_orig_falcon512_verify(pd, 666, msg[i], MLEN, pk) == 0, "FN-DSA verify da versao padded (666 B)");
        }
    }
    printf("n=%d assinaturas PQClean falcon-512: tamanho min %d / media %.1f / max %d; > 666 B: %d (%.2f%%)\n",
           NSTAT, minl, sum / NSTAT, maxl, over666, 100.0 * over666 / NSTAT);
    printf("falhas: %d  => %s\n", fail, fail ? "NAO INTEROPERA" : "INTEROPERA (aceita tudo que o PQClean assina; rejeita adulteracoes)");

    FILE *f = fopen("bench_vectors.h", "w");
    fprintf(f, "/* gerado por host_test/gen_vectors.c (PQClean falcon-512/clean, PRNG determinista); NAO editar */\n");
    fprintf(f, "#define BV_N %d\n#define BV_MLEN %d\n#define BV_SIGMAX 752\n", NV, MLEN);
    fprintf(f, "static const uint8_t BV_PK[897] = {");
    for (int k = 0; k < 897; k++) fprintf(f, "%s%u,", k % 24 ? "" : "\n", pk[k]);
    fprintf(f, "};\nstatic const uint16_t BV_SIGLEN[BV_N] = {");
    for (int i = 0; i < NV; i++) fprintf(f, "%zu,", sl[i]);
    fprintf(f, "};\nstatic const uint8_t BV_SIG[BV_N][BV_SIGMAX] = {");
    for (int i = 0; i < NV; i++) { fprintf(f, "\n{"); for (size_t k = 0; k < 752; k++) fprintf(f, "%s%u,", k % 24 ? "" : "\n", k < sl[i] ? sig[i][k] : 0); fprintf(f, "},"); }
    fprintf(f, "\n};\nstatic const uint8_t BV_MSG[BV_N][BV_MLEN] = {");
    for (int i = 0; i < NV; i++) { fprintf(f, "\n{"); for (int k = 0; k < MLEN; k++) fprintf(f, "%s%u,", k % 24 ? "" : "\n", msg[i][k]); fprintf(f, "},"); }
    fprintf(f, "\n};\n");
    fclose(f);
    printf("escrito bench_vectors.h (%d vetores)\n", NV);
    return fail ? 1 : 0;
}
