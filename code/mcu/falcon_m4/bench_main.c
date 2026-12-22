/* bench_main.c -- microbenchmark do verify Falcon-512 no STM32G431 (ECU1 do E2), 21/12/2026.
 * Compara, nos MESMOS vetores (assinaturas PQClean falcon-512/clean de mensagens de 800 B = PK do ML-KEM-512),
 *   impl 0 = PQClean falcon-512/clean verify  (o Falcon medido no I2: controle; 0,91 Mciclos = 5,68 ms no handshake)
 *   impl 1 = FN-DSA do pqm4 (assembly M4) em modo Falcon original (fndsa_orig_verify.c)
 * Configuracao identica a do E2/I2: clock_init() copiado de ..\ecu1_fw\main.c (HSE 16 MHz -> PLL 160 MHz, boost,
 * FLASH_ACR = 4 WS + PRFTEN + ICEN + DCEN), DWT->CYCCNT, -O3, pilha de 12 KB na SRAM1/2, entradas copiadas para a RAM
 * antes de cada chamada (como o handshake, que verifica buffers em RAM). Cada chamada e cronometrada isoladamente
 * (c1 - c0), N = BN chamadas por implementacao, alternando a ordem a cada vetor.
 * Saida: frames CAN FD (nominal 1 Mbit/s, dados DATA_MBPS) repetidos a cada ~1 s; ler com candump na Variscite (can0):
 *   0x300 resumo impl 0 | 0x301 resumo impl 1 | 0x302 autoteste | 0x310..0x32D ciclos brutos impl 0 | 0x340..0x35D impl 1
 * Cada frame = 16 palavras de 32 bits little-endian. Decodificacao: parse_bench_log.py.
 * LEDs (ativos em nivel baixo, como no E2): vermelho PA2 = bench terminou e autoteste OK; verde PA0 = autoteste FALHOU;
 * azul PA1 alterna a cada rodada de transmissao. Marcador PA13 (analisador): alto durante cada chamada do FN-DSA.
 * ATENCAO: PA13 = SWDIO. Como no E2, este firmware desliga o SWD; regravar so por DFU (BOOT0). */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "g431.h"
#include "bench_vectors.h"          /* gerado por host_test/run_host_test.sh */

#ifndef DATA_MBPS
#define DATA_MBPS 5
#endif
#ifndef BENCH_ID
#define BENCH_ID 1
#endif
#define CPU_HZ 160000000u
#define BN 480                       /* chamadas por implementacao (BN % BV_N == 0) */
_Static_assert(BN % BV_N == 0, "BN multiplo de BV_N");
#define NW (BN / 16)                 /* frames de ciclos brutos por implementacao */

int pqclean512_verify(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
int fnorig512_verify(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);

/* o verify nao usa RNG; os simbolos existem so para linkar o PQClean inteiro */
int randombytes(uint8_t *b, size_t n) { memset(b, 0, n); return -1; }
int PQCLEAN_randombytes(uint8_t *b, size_t n) { memset(b, 0, n); return -1; }

/* ---- clock: copia literal de ..\ecu1_fw\main.c (linhas 87-105) ---- */
static void clock_init(void) {
    RCC_CR |= (1u << 16);                                   /* HSEON */
    while (!(RCC_CR & (1u << 17))) {}
    RCC_APB1ENR1 |= (1u << 28);                             /* PWREN */
    PWR_CR5 &= ~(1u << 8);                                  /* boost (R1MODE = 0) para > 150 MHz */
    FLASH_ACR = (FLASH_ACR & ~0xFu) | 4u | (1u << 8) | (1u << 9) | (1u << 10);
    while ((FLASH_ACR & 0xFu) != 4u) {}
    RCC_PLLCFGR = 3u | ((4u - 1u) << 4) | (80u << 8) | (1u << 20) | (1u << 21) | (1u << 24);
    RCC_CR |= (1u << 24);
    while (!(RCC_CR & (1u << 25))) {}
    RCC_CFGR = (RCC_CFGR & ~0xF0u) | (8u << 4);             /* AHB /2 durante a troca (RM0440, boost) */
    RCC_CFGR = (RCC_CFGR & ~3u) | 3u;                       /* SW = PLL */
    while (((RCC_CFGR >> 2) & 3u) != 3u) {}
    for (volatile int i = 0; i < 200; i++) {}
    RCC_CFGR &= ~0xF0u;                                     /* AHB /1 */
    RCC_CCIPR = (RCC_CCIPR & ~(3u << 24)) | (1u << 24);     /* FDCANSEL = PLLQ */
    DEMCR |= (1u << 24); DWT_CYCCNT = 0; DWT_CTRL |= 1u;    /* contador de ciclos */
}
static void leds_init(void) {
    RCC_AHB2ENR |= 1u;
    GPIOA_BSRR = 0x7u;
    GPIOA_MODER = (GPIOA_MODER & ~0x3Fu) | 0x15u;
    GPIOA_BSRR = (1u << (16 + 13));
    GPIOA_MODER = (GPIOA_MODER & ~(3u << 26)) | (1u << 26);
}
#define MARK_HI() (GPIOA_BSRR = (1u << 13))
#define MARK_LO() (GPIOA_BSRR = (1u << (16 + 13)))
#define LED_ON(n)  (GPIOA_BSRR = (1u << (16 + (n))))
#define LED_OFF(n) (GPIOA_BSRR = (1u << (n)))
/* ---- FDCAN: copia de ..\ecu1_fw\main.c (fdcan_init, can_recover, can_send), so TX ---- */
static void fdcan_init(void) {
    RCC_AHB2ENR |= (1u << 1);
    GPIOB_BSRR = (1u << (16 + 7));                          /* PB7 = 0 -> buffer RXD habilitado */
    GPIOB_MODER = (GPIOB_MODER & ~(3u << 14)) | (1u << 14);
    GPIOB_MODER = (GPIOB_MODER & ~(0xFu << 16)) | (0xAu << 16);
    GPIOB_OSPEEDR |= (0xFu << 16);
    GPIOB_AFRH = (GPIOB_AFRH & ~0xFFu) | 0x99u;
    RCC_APB1ENR1 |= (1u << 25);
    FDCAN_CCCR |= 1u; while (!(FDCAN_CCCR & 1u)) {}
    FDCAN_CCCR |= 2u;
    FDCAN_CKDIV = 0;
    FDCAN_CCCR = (FDCAN_CCCR & ~(1u << 6)) | (1u << 8) | (1u << 9);
    FDCAN_NBTP = ((20u - 1) << 25) | (0u << 16) | ((59u - 1) << 8) | (20u - 1);
#if DATA_MBPS == 2
    FDCAN_DBTP = (1u << 23) | (0u << 16) | ((29u - 1) << 8) | ((10u - 1) << 4) | (10u - 1);
    FDCAN_TDCR = (30u << 8);
#elif DATA_MBPS == 5
    FDCAN_DBTP = (1u << 23) | (0u << 16) | ((11u - 1) << 8) | ((4u - 1) << 4) | (4u - 1);
    FDCAN_TDCR = (12u << 8);
#else
#error DATA_MBPS
#endif
    for (uint32_t a = SRAMCAN_BASE; a < SRAMCAN_BASE + 0x350u; a += 4) REG(a) = 0;
    REG(SRAMCAN_FLS) = (0u << 30) | (1u << 27) | (0x100u << 16) | 0x104u;
    FDCAN_RXGFC = (1u << 16) | (0u << 4) | (2u << 2) | 3u;
    FDCAN_TXBC = 0;
    FDCAN_CCCR &= ~1u; while (FDCAN_CCCR & 1u) {}
}
static void can_recover(void) {
    if ((FDCAN_PSR & (1u << 7)) && (FDCAN_CCCR & 1u)) FDCAN_CCCR &= ~1u;   /* bus-off: reinicia */
}
static void can_send(uint16_t id, const uint32_t w16[16]) {
    uint32_t t0 = DWT_CYCCNT;
    while (FDCAN_TXFQS & (1u << 21)) {                      /* fila cheia */
        can_recover();
        if (DWT_CYCCNT - t0 > CPU_HZ / 2) return;           /* sem ACK de ninguem: nao trava o loop */
    }
    uint32_t pi = (FDCAN_TXFQS >> 16) & 3u, a = SRAMCAN_TFQ + pi * SRAMCAN_ELEM;
    REG(a) = (uint32_t)id << 18;
    REG(a + 4) = (15u << 16) | (1u << 21) | (1u << 20);     /* DLC 15 = 64 B, FDF, BRS */
    for (int k = 0; k < 16; k++) REG(a + 8 + 4 * k) = w16[k];
    FDCAN_TXBAR = 1u << pi;
}

/* ---- bench ---- */
static uint32_t cyc[2][BN];
static uint32_t srt[BN];
static uint8_t g_pk[897], g_sig[BV_SIGMAX], g_msg[BV_MLEN];
typedef int (*vfn)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
static const vfn IMPL[2] = { pqclean512_verify, fnorig512_verify };

static void load(int v) {
    memcpy(g_pk, BV_PK, sizeof g_pk); memcpy(g_sig, BV_SIG[v], sizeof g_sig); memcpy(g_msg, BV_MSG[v], sizeof g_msg);
}
static void sort_u32(uint32_t *a, int n) {                  /* shell sort */
    for (int gap = n / 2; gap > 0; gap /= 2)
        for (int i = gap; i < n; i++) { uint32_t t = a[i]; int j = i; for (; j >= gap && a[j - gap] > t; j -= gap) a[j] = a[j - gap]; a[j] = t; }
}
static uint32_t nr(const uint32_t *s, int n, int p) { int k = (p * n + 99) / 100 - 1; return s[k < 0 ? 0 : k]; }   /* nearest-rank */

int main(void) {
    leds_init(); clock_init(); fdcan_init();

    /* ---- autoteste: valida, rejeita adulteracao de assinatura / mensagem ---- */
    uint32_t st = 0;
    int pq_ok = 1, fn_ok = 1, pq_rs = 1, fn_rs = 1, pq_rm = 1, fn_rm = 1;
    for (int v = 0; v < BV_N; v++) {
        load(v);
        if (pqclean512_verify(g_sig, BV_SIGLEN[v], g_msg, BV_MLEN, g_pk) != 0) pq_ok = 0;
        if (fnorig512_verify(g_sig, BV_SIGLEN[v], g_msg, BV_MLEN, g_pk) != 0) fn_ok = 0;
        g_sig[60 + v] ^= 0x04;
        if (pqclean512_verify(g_sig, BV_SIGLEN[v], g_msg, BV_MLEN, g_pk) == 0) pq_rs = 0;
        if (fnorig512_verify(g_sig, BV_SIGLEN[v], g_msg, BV_MLEN, g_pk) == 0) fn_rs = 0;
        load(v); g_msg[v * 37] ^= 0x01;
        if (pqclean512_verify(g_sig, BV_SIGLEN[v], g_msg, BV_MLEN, g_pk) == 0) pq_rm = 0;
        if (fnorig512_verify(g_sig, BV_SIGLEN[v], g_msg, BV_MLEN, g_pk) == 0) fn_rm = 0;
    }
    st = (uint32_t)pq_ok | (uint32_t)fn_ok << 1 | (uint32_t)pq_rs << 2 | (uint32_t)fn_rs << 3 | (uint32_t)pq_rm << 4 | (uint32_t)fn_rm << 5;
    int selftest_ok = (st == 0x3Fu);

    /* ---- aquecimento (1 volta nos vetores) e medicao ---- */
    for (int v = 0; v < BV_N; v++) { load(v); (void)pqclean512_verify(g_sig, BV_SIGLEN[v], g_msg, BV_MLEN, g_pk); load(v); (void)fnorig512_verify(g_sig, BV_SIGLEN[v], g_msg, BV_MLEN, g_pk); }
    int bad[2] = {0, 0};
    for (int r = 0; r < BN; r++) {
        int v = r % BV_N;
        for (int k = 0; k < 2; k++) {
            int impl = (r & 1) ? 1 - k : k;
            load(v);
            if (impl) MARK_HI();
            uint32_t c0 = DWT_CYCCNT;
            int rc = IMPL[impl](g_sig, BV_SIGLEN[v], g_msg, BV_MLEN, g_pk);
            uint32_t c1 = DWT_CYCCNT;
            if (impl) MARK_LO();
            cyc[impl][r] = c1 - c0; if (rc != 0) bad[impl]++;
        }
    }
    uint32_t sum[2][8];
    for (int impl = 0; impl < 2; impl++) {
        memcpy(srt, cyc[impl], sizeof srt); sort_u32(srt, BN);
        uint64_t s = 0; for (int i = 0; i < BN; i++) s += srt[i];
        uint32_t *w = sum[impl];
        w[0] = srt[0]; w[1] = nr(srt, BN, 50); w[2] = nr(srt, BN, 99); w[3] = srt[BN - 1]; w[4] = (uint32_t)(s / BN); w[5] = (uint32_t)bad[impl];
        w[6] = nr(srt, BN, 1); w[7] = nr(srt, BN, 95);
    }
    if (selftest_ok && !bad[0] && !bad[1]) { LED_ON(2); } else { LED_ON(0); }

    /* ---- transmissao periodica ---- */
    for (uint32_t round = 0;; round++) {
        uint32_t w[16];
        for (int impl = 0; impl < 2; impl++) {
            memset(w, 0, sizeof w);
            w[0] = 0x464E3031u; w[1] = BENCH_ID; w[2] = (uint32_t)impl; w[3] = BN; w[4] = CPU_HZ; w[5] = FLASH_ACR;
            memcpy(&w[6], sum[impl], sizeof sum[impl]);        /* w[6..13]: min p50 p99 max mean bad p1 p95 */
            w[14] = round; w[15] = BV_N;
            can_send((uint16_t)(0x300 + impl), w);
        }
        memset(w, 0, sizeof w);
        w[0] = 0x464E3032u; w[1] = BENCH_ID; w[2] = st; w[3] = BV_N;
        for (int v = 0; v < BV_N && v < 8; v++) w[4 + v] = BV_SIGLEN[v];
        can_send(0x302, w);
        for (int impl = 0; impl < 2; impl++)
            for (int f = 0; f < NW; f++) can_send((uint16_t)((impl ? 0x340 : 0x310) + f), &cyc[impl][16 * f]);
        if (round & 1) LED_ON(1); else LED_OFF(1);
        uint32_t t = DWT_CYCCNT;
        while (DWT_CYCCNT - t < CPU_HZ) can_recover();          /* ~1 s */
    }
}
