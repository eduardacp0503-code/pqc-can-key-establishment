/* main_v2.c — firmware da ECU1 (iniciadora) no STM32G431 (WeAct USB2CANFD V2) com o protocolo v2. 14/12/2026.
 *
 * Mesmo hardware, relógio, FDCAN, RNG e tabelas de esquemas do main.c (E2/E3, v1), que continua intacto.
 * Protocolo: pqcan_v2.h (= pqcan.py do orientador, ECU1v2). Par: e2_mcu/ecu2_g0b1_fw/main_v2.c (ECU2, G0B1);
 * controlador: e3_ctl_v2.c (Variscite).
 *
 *   ECU2 -> ECU1  0x104 SIG_PK (1x por execução, fora de qualquer janela):
 *                 [len(sig_pk) 2 B BE][sig_pk][len(kem_pk) 2 B BE][versão = 2][tamper_kc]
 *   ECU2 -> ECU1  0x100 ANN  = epoch | len(pk) | pk | Sign(sk_id, ann_body)       (fragmentos v2)
 *   ECU1 -> ECU2  0x101 REQ  = epoch | 4 | "ECU1" | nonce | ct | tag1             (só se a assinatura verifica)
 *   ECU2 -> ECU1  0x102 RSP  = tag2
 *   ECU1 -> ECU2  0x103 ABORT1 [0x01 assinatura | 0x04 época velha];  ECU2 -> ECU1 0x10A ABORT2 [0x02 tag1 | 0x03 REQ]
 *   ECU1 -> todos 0x105 REPORT, 64 B LE:
 *       type 1 (READY): [18..21] CPU_HZ  [28] versão do protocolo (2)
 *       type 2 (por anúncio): [1] status 0 ok | 1 comunicação | 2 assinatura inválida | 3 confirmação de chave |
 *              4 época velha   [2..5] época   [6..9] ciclos do verify   [10..13] ciclos do encaps
 *              [14..17] hash de ks (v2_khash)   [18..21] CPU_HZ   [22..25] t_crit (ciclos: início do encaps ->
 *              RSP conferido)   [26] RNG fallback   [27] SLOW_FLAG   [28..31] ciclos de transcrito+HKDF+tag1+tag2
 *              [32..35] ciclos do 1o ao último frame do ANN   [36..39] ciclos do 1o frame do ANN ao RSP conferido
 *              [40] versão (2)
 * Pré-hash: SHA-256(ann_body | sig) é calculado logo depois do verify, fora de t_crit (como no handshake_v2.c).
 * Marcador PA13 (analisador lógico): alto do início do verify até o REQ entregue à FIFO de TX.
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
#include "pqcan_v2.h"
static const char *const KEM_NAME[NKEM] = {"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ECDH-P256"};
static const char *const DSA_NAME[NDSA] = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "Falcon-512", "Falcon-1024",
                                           "ECDSA-P256", "ECDSA-P384"};
#define KEM_PK_MAX 1568
#define KEM_CT_MAX 1568
#define DSA_PK_MAX 2592
#define SIG_MAX    4627
#define P_MAX      V2_PREFIX_LEN(4, 11, 11)                 /* "ECU2", nomes de até 11 caracteres */
#define ANN_MAX    (6 + KEM_PK_MAX + SIG_MAX)
#define ANN_CAP    (V2_NFRAMES(ANN_MAX) * V2_PAYLOAD)
#define REQ_MAX    V2_REQ_LEN(4, KEM_CT_MAX)
#define SPK_FR_MAX NF(6 + DSA_PK_MAX)

#define ID_SIGPK  0x104
#define ID_REPORT 0x105

/* annb: [prefixo P][pk][sig] depois da remontagem (o corpo v2 é remontado em annb + P - 8, ver main) */
static uint8_t annb[P_MAX + ANN_CAP] __attribute__((aligned(4)));
static uint8_t reqb[REQ_MAX] __attribute__((aligned(4))), rspb[2 * V2_PAYLOAD];
extern unsigned char ecc_heap[];
#define spk_buf ecc_heap                                    /* como no main.c: só no provisionamento */
_Static_assert(SPK_FR_MAX * 64 <= 8704, "spk_buf cabe no ecc_heap");
static uint8_t sig_pk[DSA_PK_MAX], ss[32];
volatile uint32_t g_diag[4];
volatile int32_t g_selftest = -1;                           /* v2_selftest() no boot (SWD) */

/* ------------------------------------------------------------------ relógio */
static void clock_init(void) {
    RCC_CR |= (1u << 16);                                   /* HSEON */
    while (!(RCC_CR & (1u << 17))) {}
    RCC_APB1ENR1 |= (1u << 28);                             /* PWREN */
    PWR_CR5 &= ~(1u << 8);                                  /* boost (R1MODE = 0) para > 150 MHz */
    FLASH_ACR = (FLASH_ACR & ~0xFu) | 4u | (1u << 8) | (1u << 9) | (1u << 10);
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

/* ------------------------------------------------------------------ protocolo v2 */
static void put32(uint8_t *p, uint32_t v) { p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24; }
static void send_v2(uint16_t id, const uint8_t *msg, size_t len, uint8_t tag) {
    uint8_t fr[64];
    for (unsigned k = 0; k < V2_NFRAMES(len); k++) { v2_frame(fr, msg, len, tag, k); can_send(id, fr, 64); }
}
static void send_abort(uint16_t id, uint8_t code) { uint8_t fr[64] = {0}; fr[0] = code; can_send(id, fr, 64); }
static void report_ready(void) {
    uint8_t r[64] = {0};
    r[0] = 1; put32(r + 18, CPU_HZ); r[26] = (uint8_t)g_rng_fallback; r[27] = (uint8_t)SLOW_FLAG; r[28] = 2;
    can_send(ID_REPORT, r, 64);
}
typedef struct { uint8_t st; uint32_t epoch, v, e, hash, crit, kdf, span, full; } rep_t;
static void report2(const rep_t *x) {
    uint8_t r[64] = {0};
    r[0] = 2; r[1] = x->st;
    put32(r + 2, x->epoch); put32(r + 6, x->v); put32(r + 10, x->e); put32(r + 14, x->hash);
    put32(r + 18, CPU_HZ); put32(r + 22, x->crit); r[26] = (uint8_t)g_rng_fallback; r[27] = (uint8_t)SLOW_FLAG;
    put32(r + 28, x->kdf); put32(r + 32, x->span); put32(r + 36, x->full); r[40] = 2;
    can_send(ID_REPORT, r, 64);
}

int main(void) {
    leds_init();
    g_diag[0] = 1; clock_init();
    g_diag[0] = 2; rng_init(); ecc_init();
    g_selftest = v2_selftest();
    g_diag[0] = 3; fdcan_init();
    g_diag[0] = 4; LED_ON(LED_READY);

    int provisioned = 0, spk_n = 0, spk_fr = 0, ki = 0, di = 0, tamper_kc = 0;
    size_t P = 0, KEM_PK = 0, KEM_CT = 0, DSA_SIG = 0;
    uint32_t last_epoch = 0, t_rx = 0, t_spk = 0, t_first = 0, t_last = 0;
    int ann_active = 0;
    v2_rx_t rx;
    uint8_t fr[64];
    uint16_t id;

    for (;;) {
        can_recover();
        if (can_recv(&id, fr)) {
            t_rx = DWT_CYCCNT; g_diag[1]++;
            if (id == ID_SIGPK) {                              /* (re)provisionamento */
                if (spk_n == 0 || (t_rx - t_spk) > CPU_HZ / 10) {
                    spk_n = 0;
                    uint32_t l = ((uint32_t)fr[0] << 8) | fr[1];
                    spk_fr = (l <= DSA_PK_MAX) ? (int)NF(6 + l) : 0;
                }
                t_spk = t_rx;
                if (spk_fr && spk_n < spk_fr) memcpy(spk_buf + 64 * spk_n++, fr, 64);
                if (spk_fr && spk_n == spk_fr) {
                    uint32_t l = ((uint32_t)spk_buf[0] << 8) | spk_buf[1];
                    uint32_t kl = ((uint32_t)spk_buf[2 + l] << 8) | spk_buf[3 + l];
                    uint8_t ver = spk_buf[4 + l];
                    int d = -1, k = -1;
                    for (int j = 0; j < NDSA; j++) if (DSAS[j].pk == l) d = j;
                    for (int j = 0; j < NKEM; j++) if (KEMS[j].pk == kl) k = j;
                    if (d >= 0 && k >= 0 && ver == 2) {
                        di = d; ki = k; tamper_kc = spk_buf[5 + l];
                        KEM_PK = KEMS[k].pk; KEM_CT = KEMS[k].ct; DSA_SIG = DSAS[d].sig;
                        P = V2_PREFIX_LEN(4, strlen(KEM_NAME[k]), strlen(DSA_NAME[d]));
                        memcpy(sig_pk, spk_buf + 2, l);
                        provisioned = 1; last_epoch = 0; ann_active = 0;
                        report_ready();
                    }
                    spk_n = 0;
                    ecc_init();
                }
            } else if (provisioned && id == V2_ID_ANN) {
                if (!ann_active) {
                    v2_rx_init(&rx, annb + P - 8, sizeof annb - (P - 8), -1, ANN_MAX);
                    ann_active = 1; t_first = t_rx; LED_ON(LED_RX);
                }
                t_last = t_rx;
                int r = v2_rx_push(&rx, fr);
                if (r == -2) { ann_active = 0; LED_OFF(LED_RX); }      /* ANN quebrado: a ECU2 esgota o tempo */
                else if (r == 1) {
                    ann_active = 0;
                    rep_t x = {0};
                    const uint8_t *m = V2_RX_MSG(&rx); size_t ml = V2_RX_LEN(&rx);
                    x.epoch = (ml >= 4) ? v2_be32(m) : 0;
                    x.span = t_last - t_first;
                    size_t pkl = (ml >= 6) ? (((size_t)m[4] << 8) | m[5]) : 0;
                    if (ml < 6 || pkl != KEM_PK || ml - 6 - pkl > DSA_SIG) { x.st = 1; report2(&x); LED_OFF(LED_RX); continue; }
                    size_t sl = ml - 6 - pkl;
                    uint8_t tag = (uint8_t)x.epoch;
                    if (x.epoch <= last_epoch) { send_abort(V2_ID_ABORT1, 0x04); x.st = 4; report2(&x); LED_OFF(LED_RX); continue; }
                    v2_ann_prefix(annb, "ECU2", KEM_NAME[ki], DSA_NAME[di], x.epoch);   /* ann_body = prefixo | pk */
                    MARK_HI();
                    slow_enter();
                    uint32_t c0 = DWT_CYCCNT;
                    int vrc = DSAS[di].vrfy(annb + P + pkl, sl, annb, P + pkl, NULL, 0, sig_pk);
                    uint32_t c1 = DWT_CYCCNT;
                    slow_exit();
                    x.v = c1 - c0;
                    if (vrc != 0) {                               /* falha fechada: sem encaps */
                        MARK_LO();
                        send_abort(V2_ID_ABORT1, 0x01);
                        x.st = 2; report2(&x); LED_OFF(LED_RX); continue;
                    }
                    last_epoch = x.epoch;
                    v2_sha256_ctx trc;
                    v2_sha256_init(&trc); v2_sha256_update(&trc, annb, P + pkl + sl);   /* pré-hash, fora de t_crit */

                    /* ---- caminho crítico ---- */
                    uint8_t *q = reqb, tr[32], kc1[32], kc2[32], ks[32], t2[16];
                    v2_put_be32(q, x.epoch); q[4] = 4; memcpy(q + 5, "ECU1", 4);
                    uint8_t *n1 = q + 9, *ct = q + 25, *t1 = q + 25 + KEM_CT;
                    uint32_t c2 = DWT_CYCCNT;
                    slow_enter();
                    uint32_t c3 = DWT_CYCCNT;
                    KEMS[ki].enc(ct, ss, annb + P);
                    uint32_t c4 = DWT_CYCCNT;
                    slow_exit();
                    x.e = c4 - c3;
                    randombytes(n1, V2_NONCE);
                    uint32_t c5 = DWT_CYCCNT;
                    v2_sha256_update(&trc, "ECU1", 4); v2_sha256_update(&trc, n1, V2_NONCE);
                    v2_sha256_update(&trc, ct, KEM_CT); v2_sha256_final(&trc, tr);
                    v2_derive(ss, 32, tr, kc1, kc2, ks);
                    v2_mac16(kc1, tr, t1);
                    v2_mac16(kc2, tr, t2);
                    x.kdf = DWT_CYCCNT - c5;
                    if (tamper_kc > 0 && ((x.epoch - 1) % (uint32_t)tamper_kc) == 0) t1[0] ^= 0x01;   /* = --tamper-kc do handshake_v2 */
                    size_t req_len = V2_REQ_LEN(4, KEM_CT);
                    send_v2(V2_ID_REQ, reqb, req_len, tag);
                    MARK_LO();
                    /* RSP (tag2) ou ABORT2, até 2 s */
                    v2_rx_t rr; v2_rx_init(&rr, rspb, sizeof rspb, tag, 64);
                    int got = 0; uint8_t code = 0;
                    uint32_t tw = DWT_CYCCNT;
                    while (!got && (DWT_CYCCNT - tw) < 2u * CPU_HZ) {
                        can_recover();
                        if (!can_recv(&id, fr)) continue;
                        if (id == V2_ID_ABORT2) { got = 2; code = fr[0]; }
                        else if (id == V2_ID_RSP) { int r2 = v2_rx_push(&rr, fr); if (r2 == 1) got = 1; else if (r2 == -2) got = 3; }
                    }
                    int ok = (got == 1 && V2_RX_LEN(&rr) == 16 && v2_eq(V2_RX_MSG(&rr), t2, 16));
                    uint32_t c6 = DWT_CYCCNT;
                    x.crit = c6 - c2; x.full = c6 - t_first;
                    if (ok) { x.st = 0; x.hash = v2_khash(ks); }
                    else if (got == 1 || (got == 2 && code == 0x02)) x.st = 3;
                    else x.st = 1;
                    memset(ss, 0, 32); memset(kc1, 0, 32); memset(kc2, 0, 32); memset(ks, 0, 32);
                    report2(&x);
                    g_diag[2] = x.epoch;
                    LED_OFF(LED_RX);
                    if (x.epoch & 1) LED_ON(LED_TX); else LED_OFF(LED_TX);
                }
            }
        }
        if (ann_active && (DWT_CYCCNT - t_last) > CPU_HZ / 2) { ann_active = 0; LED_OFF(LED_RX); }   /* ANN incompleto */
        g_diag[3] = FDCAN_PSR;
    }
}
