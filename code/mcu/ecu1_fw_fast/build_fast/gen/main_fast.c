/* main.c — firmware da ECU1 (iniciador) no STM32G431 do WeAct USB2CANFD V2, para a E2. 30/11/2026.
 *
 * Papel: o mesmo da função ecu1() do handshake_matrix_v3/v4, contra a Variscite rodando
 *   handshake_matrix_v4 --remote-ecu1 (só ECU2).
 * Protocolo no fio (CAN FD, frames de 64 B com BRS, IDs de 11 bits), idêntico ao v3:
 *   ECU2 -> ECU1  0x100 PK do KEM (fragmentado)      0x102 assinatura [len_hi len_lo] + sig (fragmentada)
 *   ECU1 -> ECU2  0x101 CT do KEM (se a assinatura verifica)   0x103 ABORT [0x01] (se não verifica)
 *   Fora da janela medida (v4): 0x104 SIG_PK (ECU2 -> ECU1, 1x por execução), 0x105 REPORT (ECU1 -> ECU2).
 *   A assinatura é sobre a PK do KEM (msg = pk), contexto vazio (FIPS 204, como o liboqs).
 * Cripto: pqm4 (ML-KEM-512/768/1024 m4fstack, ML-DSA-44/65/87 m4fstack), TODOS na mesma imagem
 *   (build.ps1 liga cada esquema à parte e renomeia a API: mlkem<N>_enc, mldsa<N>_verify). A combinação
 *   é escolhida em tempo de execução pelo SIG_PK (0x104): [len sig_pk][sig_pk][len kem_pk].
 *   Medição: DWT->CYCCNT a CPU_HZ.
 * Histórico: 1ª versão (uma combinação por imagem) validada em 30/11/2026 com ML-KEM-768 + ML-DSA-44.
 * Hardware: HSE 16 MHz [VERIFICAR o cristal do V2]; SYSCLK 160 MHz (boost); FDCAN a 80 MHz (PLLQ);
 *   FDCAN1 em PB8 (RX, também BOOT0) / PB9 (TX), AF9 [VERIFICAR]; nominal 1 Mbit/s, dados DATA_MBPS (2 ou 5),
 *   ponto de amostragem 75% (o mesmo do cálculo padrão do Linux acima de 800 kbit/s).
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "g431.h"

#ifndef DATA_MBPS
#define DATA_MBPS 5
#endif
#define CPU_HZ 160000000u

#define NF(n)    (((n) + 63) / 64)
/* tamanhos FIPS 203 / FIPS 204 (conferidos contra os api.h/params.h do pqm4 em sizes_check.c) */
typedef int (*enc_fn)(unsigned char *ct, unsigned char *ss, const unsigned char *pk);
typedef int (*vrfy_fn)(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,
                       const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);
int mlkem512_enc(unsigned char *, unsigned char *, const unsigned char *);
int mlkem768_enc(unsigned char *, unsigned char *, const unsigned char *);
int mlkem1024_enc(unsigned char *, unsigned char *, const unsigned char *);
int mldsa44_verify(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
int mldsa65_verify(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
int mldsa87_verify(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
/* 06/12: ECDH-P256 e ECDSA-P256/P384 via mbedTLS 3.6.8 (ecc_mcu.c), formato do OpenSSL no v3/v4 */
int ecdh_p256_enc(unsigned char *, unsigned char *, const unsigned char *);
int ecdsa_p256_vrfy(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
int ecdsa_p384_vrfy(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
void ecc_init(void);
#define NKEM 4
static const struct { uint16_t pk, ct; enc_fn enc; } KEMS[NKEM] = {
    {800, 768, mlkem512_enc}, {1184, 1088, mlkem768_enc}, {1568, 1568, mlkem1024_enc},
    {65, 65, ecdh_p256_enc}};
/* 06/12: Falcon do PQClean (clean), assinatura destacada no formato do liboqs; sem contexto */
int falcon512_verify(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
int falcon1024_verify(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
static int fn512_vrfy(const uint8_t *sg, size_t sl, const uint8_t *m, size_t ml, const uint8_t *c, size_t cl,
                      const uint8_t *pk) { (void)c; (void)cl; return falcon512_verify(sg, sl, m, ml, pk); }
static int fn1024_vrfy(const uint8_t *sg, size_t sl, const uint8_t *m, size_t ml, const uint8_t *c, size_t cl,
                       const uint8_t *pk) { (void)c; (void)cl; return falcon1024_verify(sg, sl, m, ml, pk); }
#define NDSA 7
static const struct { uint16_t pk, sig; vrfy_fn vrfy; } DSAS[NDSA] = {
    {1312, 2420, mldsa44_verify}, {1952, 3309, mldsa65_verify}, {2592, 4627, mldsa87_verify},
    {897, 752, fn512_vrfy}, {1793, 1462, fn1024_vrfy},
    {65, 72, ecdsa_p256_vrfy}, {97, 104, ecdsa_p384_vrfy}};   /* sig = DER máx. (ECDSA_DER_MAX do v3) */
#define KEM_PK_MAX 1568
#define KEM_CT_MAX 1568
#define DSA_PK_MAX 2592
#define SIG_WIRE_MAX (2 + 4627)              /* sig_wire_len do v3 (liboqs) = 2 + tamanho máx. */
#define PK_FR_MAX  NF(KEM_PK_MAX)
#define SIG_FR_MAX NF(SIG_WIRE_MAX)
#define SPK_FR_MAX NF(4 + DSA_PK_MAX)

#define ID_PK 0x100
#define ID_CT 0x101
#define ID_SIG 0x102
#define ID_ABORT 0x103
#define ID_SIGPK 0x104
#define ID_REPORT 0x105

static uint8_t kem_pk[PK_FR_MAX * 64], sigw[SIG_FR_MAX * 64];
/* 06/12: spk_buf divide a memória com o heap do mbedTLS (ecc_heap, 8,5 KB): só é usado no provisionamento,
 * e o alocador é reiniciado (ecc_init) logo depois. */
extern unsigned char ecc_heap[];
#define spk_buf ecc_heap
_Static_assert(SPK_FR_MAX * 64 <= 2688, "spk_buf cabe no ecc_heap");
static uint8_t sig_pk[DSA_PK_MAX], ct[KEM_CT_MAX], ss[32];
/* diagnóstico por SWD (STM32CubeProgrammer -r32 <endereço de g_diag> 16): etapa, frames rx, tentativas, PSR */
volatile uint32_t g_diag[4];

/* ------------------------------------------------------------------ relógio */
static void clock_init(void) {
    RCC_CR |= (1u << 16);                                   /* HSEON */
    while (!(RCC_CR & (1u << 17))) {}
    RCC_APB1ENR1 |= (1u << 28);                             /* PWREN */
    PWR_CR5 &= ~(1u << 8);                                  /* boost (R1MODE = 0) para > 150 MHz */
    FLASH_ACR = (FLASH_ACR & ~0xFu) | 4u | (1u << 8) | (1u << 9) | (1u << 10);   /* build_fast */
    while ((FLASH_ACR & 0xFu) != 4u) {}
    /* HSE 16 / M 4 = 4 MHz; x N 80 = 320 MHz; R /2 = 160 MHz (SYSCLK); Q /4 = 80 MHz (FDCAN) */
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

/* ------------------------------------------------------------------ RNG */
static int g_rng_fallback = 0;
static uint32_t g_xs = 0x9E3779B9u;
static void rng_init(void) {
    RCC_CRRCR |= 1u;                                        /* HSI48ON (CLK48SEL = 00 = HSI48) */
    for (int i = 0; i < 1000000 && !(RCC_CRRCR & 2u); i++) {}
    RCC_AHB2ENR |= (1u << 26);
    RNG_CR |= (1u << 2);
}
static uint32_t rng_word(void) {
    if (!g_rng_fallback) {
        for (int i = 0; i < 100000; i++) {
            uint32_t sr = RNG_SR;
            if (sr & 0x66u) break;                          /* erro de relógio/semente */
            if (sr & 1u) return RNG_DR;
        }
        g_rng_fallback = 1;                                 /* registrado em cada REPORT */
        g_xs ^= DWT_CYCCNT;
    }
    g_xs ^= g_xs << 13; g_xs ^= g_xs >> 17; g_xs ^= g_xs << 5;
    return g_xs;
}
int randombytes(uint8_t *buf, size_t n) {
    while (n) { uint32_t w = rng_word(); for (int k = 0; k < 4 && n; k++, n--) { *buf++ = (uint8_t)w; w >>= 8; } }
    return 0;
}
int PQCLEAN_randombytes(uint8_t *buf, size_t n) { return randombytes(buf, n); }

/* ------------------------------------------------------------------ FDCAN */
static void leds_init(void) {
    RCC_AHB2ENR |= 1u;                                      /* GPIOA */
    GPIOA_BSRR = 0x7u;                                      /* PA0..PA2 em nível alto = LEDs apagados */
    GPIOA_MODER = (GPIOA_MODER & ~0x3Fu) | 0x15u;           /* PA0..PA2 = saída */
    /* 06/12: PA13 (SWDIO, furo 2 do P1) = marcador para o analisador lógico: alto durante verify+encaps.
     * Desliga o SWD (a gravação continua pelo DFU com BOOT0). */
    GPIOA_BSRR = (1u << (16 + 13));
    GPIOA_MODER = (GPIOA_MODER & ~(3u << 26)) | (1u << 26);
}
#define MARK_HI() (GPIOA_BSRR = (1u << 13))
#define MARK_LO() (GPIOA_BSRR = (1u << (16 + 13)))
#define LED_ON(n)  (GPIOA_BSRR = (1u << (16 + (n))))
#define LED_OFF(n) (GPIOA_BSRR = (1u << (n)))
#define LED_RX 0
#define LED_TX 1
#define LED_READY 2

static void fdcan_init(void) {
    RCC_AHB2ENR |= (1u << 1);                               /* GPIOB */
    /* PB7 = CAN_RXD_EN = /OE do buffer U5 (SN74LVC1G125) entre o RXD do transceptor e o PB8. Tem
     * pull-up de 10 k (R9): sem levar PB7 a nível baixo o MCU nunca vê o barramento (o PB8 fica
     * puxado para GND por R13 = dominante permanente). Esquemático WeAct USB2CANFDV2 v1.0. */
    GPIOB_BSRR = (1u << (16 + 7));                          /* PB7 = 0 -> buffer habilitado */
    GPIOB_MODER = (GPIOB_MODER & ~(3u << 14)) | (1u << 14); /* PB7 = saída */
    GPIOB_MODER = (GPIOB_MODER & ~(0xFu << 16)) | (0xAu << 16);   /* PB8, PB9 = AF */
    GPIOB_OSPEEDR |= (0xFu << 16);
    GPIOB_AFRH = (GPIOB_AFRH & ~0xFFu) | 0x99u;             /* AF9 = FDCAN1 */
    RCC_APB1ENR1 |= (1u << 25);                             /* FDCANEN */

    FDCAN_CCCR |= 1u; while (!(FDCAN_CCCR & 1u)) {}
    FDCAN_CCCR |= 2u;                                       /* CCE */
    FDCAN_CKDIV = 0;
    FDCAN_CCCR = (FDCAN_CCCR & ~(1u << 6)) | (1u << 8) | (1u << 9);   /* DAR = 0, FDOE, BRSE */
    /* nominal 1 Mbit/s: 80 tq, amostra em 60 (75%) */
    FDCAN_NBTP = ((20u - 1) << 25) | (0u << 16) | ((59u - 1) << 8) | (20u - 1);
#if DATA_MBPS == 2
    FDCAN_DBTP = (1u << 23) | (0u << 16) | ((29u - 1) << 8) | ((10u - 1) << 4) | (10u - 1);   /* 40 tq */
    FDCAN_TDCR = (30u << 8);
#elif DATA_MBPS == 5
    FDCAN_DBTP = (1u << 23) | (0u << 16) | ((11u - 1) << 8) | ((4u - 1) << 4) | (4u - 1);     /* 16 tq */
    FDCAN_TDCR = (12u << 8);
#else
#error DATA_MBPS
#endif
    for (uint32_t a = SRAMCAN_BASE; a < SRAMCAN_BASE + 0x350u; a += 4) REG(a) = 0;
    REG(SRAMCAN_FLS) = (0u << 30) | (1u << 27) | (0x100u << 16) | 0x104u;   /* faixa 0x100..0x104 -> FIFO0 */
    /* 30/11: com ANFS = rejeitar, nenhum frame chegava à FIFO0 (filtro ou campo errado [VERIFICAR]).
     * Agora: frames std sem filtro correspondente também vão para a FIFO0 (ANFS = 00); o firmware
     * já separa por ID em software. Estendidos e remotos continuam rejeitados. */
    FDCAN_RXGFC = (1u << 16) | (0u << 4) | (2u << 2) | 3u;
    FDCAN_TXBC = 0;                                         /* TX em FIFO */
    FDCAN_CCCR &= ~1u; while (FDCAN_CCCR & 1u) {}
}
#ifdef SLOW_CRYPTO_20MHZ
/* 06/12: só durante verify/encaps, HCLK = 160/8 = 20 MHz com 0 wait states (condição do pqm4: NUCLEO-L4R5ZI a
 * 20 MHz, results/speed/ml-dsa.md). PLL e FDCAN (80 MHz, PLLQ) continuam iguais; os ciclos do DWT contam HCLK.
 * Descer: primeiro o prescaler, depois a latência. Subir: primeiro a latência, depois /2 e /1 (RM0440, boost). */
static void slow_enter(void) {
    RCC_CFGR = (RCC_CFGR & ~0xF0u) | (10u << 4);            /* AHB /8 */
    for (volatile int i = 0; i < 20; i++) {}
    FLASH_ACR = (FLASH_ACR & ~0xFu) | 0u; while ((FLASH_ACR & 0xFu) != 0u) {}
}
static void slow_exit(void) {
    FLASH_ACR = (FLASH_ACR & ~0xFu) | 4u; while ((FLASH_ACR & 0xFu) != 4u) {}
    RCC_CFGR = (RCC_CFGR & ~0xF0u) | (8u << 4);             /* AHB /2 */
    for (volatile int i = 0; i < 200; i++) {}
    RCC_CFGR &= ~0xF0u;                                     /* AHB /1 */
}
#define SLOW_FLAG 1u
#else
static void slow_enter(void) {}
static void slow_exit(void) {}
#define SLOW_FLAG 0u
#endif
static void can_recover(void) {
    if ((FDCAN_PSR & (1u << 7)) && (FDCAN_CCCR & 1u)) FDCAN_CCCR &= ~1u;   /* bus-off: reinicia */
}
static void can_send(uint16_t id, const uint8_t *data, size_t len) {
    while (FDCAN_TXFQS & (1u << 21)) can_recover();        /* fila cheia */
    uint32_t pi = (FDCAN_TXFQS >> 16) & 3u, a = SRAMCAN_TFQ + pi * SRAMCAN_ELEM;
    REG(a) = (uint32_t)id << 18;
    REG(a + 4) = (15u << 16) | (1u << 21) | (1u << 20);    /* DLC 15 = 64 B, FDF, BRS */
    uint32_t w[16] = {0};
    memcpy(w, data, len > 64 ? 64 : len);
    for (int k = 0; k < 16; k++) REG(a + 8 + 4 * k) = w[k];
    FDCAN_TXBAR = 1u << pi;
}
static void can_send_msg(uint16_t id, const uint8_t *buf, size_t len) {
    for (size_t off = 0; off < len; off += 64) can_send(id, buf + off, len - off);
}
/* 1 se leu um frame */
static int can_recv(uint16_t *id, uint8_t *data) {
    if (!(FDCAN_RXF0S & 0xFu)) return 0;
    uint32_t gi = (FDCAN_RXF0S >> 8) & 3u, a = SRAMCAN_RF0 + gi * SRAMCAN_ELEM;
    *id = (uint16_t)((REG(a) >> 18) & 0x7FFu);
    uint32_t w[16];
    for (int k = 0; k < 16; k++) w[k] = REG(a + 8 + 4 * k);
    memcpy(data, w, 64);
    FDCAN_RXF0A = gi;
    return 1;
}

/* ------------------------------------------------------------------ protocolo */
static void put32(uint8_t *p, uint32_t v) { p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24; }
static void report(uint8_t type, uint8_t status, uint32_t trial, uint32_t v_cyc, uint32_t e_cyc,
                   uint32_t hash, uint32_t span) {
    uint8_t r[64] = {0};
    r[0] = type; r[1] = status;
    put32(r + 2, trial); put32(r + 6, v_cyc); put32(r + 10, e_cyc); put32(r + 14, hash);
    put32(r + 18, CPU_HZ); put32(r + 22, span); r[26] = (uint8_t)g_rng_fallback;
    r[27] = (uint8_t)SLOW_FLAG;   /* 1 = ciclos de verify/encaps medidos a 20 MHz, 0 WS (o campo Hz continua 160 MHz) */
    can_send(ID_REPORT, r, 64);
}

int main(void) {
    leds_init();
    g_diag[0] = 1; clock_init();
    g_diag[0] = 2; rng_init(); ecc_init();
    g_diag[0] = 3; fdcan_init();
    g_diag[0] = 4; LED_ON(LED_READY);                      /* vermelho aceso = inicialização completa */

    int provisioned = 0, spk_n = 0, spk_fr = 0, pk_n = 0, sig_n = 0, ki = 0, di = 0;
    int PK_FR = 0, SIG_FR = 0, KEM_PK = 0, KEM_CT = 0, DSA_SIG = 0;
    uint32_t trial = 0, t_first = 0, t_last = 0, t_rx = 0, t_spk = 0;
    uint32_t t_hs = 0;   /* 06/12: último frame DO HANDSHAKE (com tráfego de fundo, t_rx nunca fica parado) */
    uint8_t fr[64];
    uint16_t id;

    for (;;) {
        can_recover();
        if (can_recv(&id, fr)) {
            t_rx = DWT_CYCCNT; g_diag[1]++;
            LED_ON(LED_RX);                                /* verde: recebendo uma tentativa */
            if (id == ID_SIGPK) {                         /* (re)provisionamento: nova execução do v4 */
                if (spk_n == 0 || (t_rx - t_spk) > CPU_HZ / 10) {   /* início de mensagem nova */
                    spk_n = 0;
                    uint32_t l = ((uint32_t)fr[0] << 8) | fr[1];
                    spk_fr = (l <= DSA_PK_MAX) ? (int)NF(4 + l) : 0;
                }
                t_spk = t_rx;
                if (spk_fr && spk_n < spk_fr) memcpy(spk_buf + 64 * spk_n++, fr, 64);
                if (spk_fr && spk_n == spk_fr) {
                    uint32_t l = ((uint32_t)spk_buf[0] << 8) | spk_buf[1];
                    uint32_t kl = ((uint32_t)spk_buf[2 + l] << 8) | spk_buf[3 + l];
                    int d = -1, k = -1;
                    for (int j = 0; j < NDSA; j++) if (DSAS[j].pk == l) d = j;
                    for (int j = 0; j < NKEM; j++) if (KEMS[j].pk == kl) k = j;
                    if (d >= 0 && k >= 0) {
                        di = d; ki = k;
                        KEM_PK = KEMS[k].pk; KEM_CT = KEMS[k].ct; DSA_SIG = DSAS[d].sig;
                        PK_FR = NF(KEM_PK); SIG_FR = NF(2 + DSA_SIG);
                        memcpy(sig_pk, spk_buf + 2, l);
                        provisioned = 1; trial = 0; pk_n = sig_n = 0;
                        report(1, 0, 0, 0, 0, 0, 0);       /* READY */
                    }                                     /* combinação sem suporte: sem READY */
                    spk_n = 0;
                    ecc_init();                           /* spk_buf = ecc_heap: reinicia o alocador */
                }
            } else if (provisioned && id == ID_PK && pk_n < PK_FR) {
                if (pk_n == 0) t_first = t_rx;
                t_hs = t_rx;
                memcpy(kem_pk + 64 * pk_n++, fr, 64);
            } else if (provisioned && id == ID_SIG && sig_n < SIG_FR) {
                memcpy(sigw + 64 * sig_n++, fr, 64);
                t_last = t_rx; t_hs = t_rx;
            }
        }
        if ((pk_n || sig_n) && (DWT_CYCCNT - t_hs) > CPU_HZ / 2) {
            /* tentativa incompleta há 0,5 s: descarta e avisa a ECU2 (status comm) */
            if (provisioned) report(2, 1, trial++, 0, 0, 0, 0);
            pk_n = sig_n = 0;
        }

        if (provisioned && pk_n == PK_FR && sig_n == SIG_FR) {
            uint32_t inner = ((uint32_t)sigw[0] << 8) | sigw[1];
            MARK_HI();
            slow_enter();
            uint32_t c0 = DWT_CYCCNT;
            int rc = (inner <= (uint32_t)DSA_SIG)
                ? DSAS[di].vrfy(sigw + 2, inner, kem_pk, KEM_PK, NULL, 0, sig_pk) : -1;
            uint32_t c1 = DWT_CYCCNT;
            slow_exit();
            if (rc != 0) {
                const uint8_t abort_code[1] = {0x01};
                MARK_LO();
                can_send_msg(ID_ABORT, abort_code, 1);
                report(2, 2, trial, c1 - c0, 0, 0, t_last - t_first);
            } else {
                slow_enter();
                uint32_t c2 = DWT_CYCCNT;
                KEMS[ki].enc(ct, ss, kem_pk);
                uint32_t c3 = DWT_CYCCNT;
                slow_exit();
                MARK_LO();
                can_send_msg(ID_CT, ct, KEM_CT);
                int64_t s = 0;
                for (int k = 0; k < 8; k++) s = s * 31 + ss[k];
                report(2, 0, trial, c1 - c0, c3 - c2, (uint32_t)(s & 0x7fffffff), t_last - t_first);
            }
            trial++; g_diag[2] = trial;
            pk_n = sig_n = 0;
            LED_OFF(LED_RX);
            if (trial & 1) LED_ON(LED_TX); else LED_OFF(LED_TX);   /* azul alterna a cada tentativa */
        }
        g_diag[3] = FDCAN_PSR;
    }
}
