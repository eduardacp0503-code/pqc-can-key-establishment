/* main.c — firmware da ECU2 (respondedora) no STM32G0B1 do WeAct USB2CANFD V1, para a E3. 06/12/2026.
 *
 * Papel: o mesmo da função ecu2() do handshake_matrix_v4 (modo quente = "warmup keygen": keygen do KEM e
 * assinatura ficam ANTES da janela medida), mas rodando no MCU; a ECU1 é o firmware do STM32G431
 * (ecu1_fw, inalterado) e a Variscite (e3_ctl.c) é só controlador/registrador.
 *
 * ---------------------------------------------------------------- protocolo no CAN FD (11 bits, 64 B, BRS)
 *   0x100 PK      ECU2 -> ECU1  PK do KEM, NF(pk) frames de 64 B
 *   0x101 CT      ECU1 -> ECU2  CT do KEM, NF(ct) frames
 *   0x102 SIG     ECU2 -> ECU1  [len_hi len_lo][assinatura][zeros], total 2+SIG_MAX, NF(.) frames
 *   0x103 ABORT   ECU1 -> ECU2  [0x01]: assinatura rejeitada
 *   0x104 SIG_PK  ECU2 -> ECU1  1x por execução: [len(sig_pk) 2 B BE][sig_pk][len(kem_pk) 2 B BE]
 *   0x105 REPORT  ECU1 -> todos type 1 = READY; type 2 = por tentativa (ver ecu1_fw/main.c, report())
 *   0x106 ECU2_REPORT  ECU2 -> controlador, 64 B, little-endian (layout abaixo)
 *   0x107 START   controlador -> ECU2: [kem_idx, sig_idx, trials_hi, trials_lo, tamper_n]
 *         kem_idx: 0/1/2 = ML-KEM-512/768/1024, 3 = ECDH-P256
 *         sig_idx: 0/1/2 = ML-DSA-44/65/87, 3/4 = Falcon-512/1024, 5/6 = ECDSA-P256/P384
 *         tamper_n > 0: inverte 1 byte da assinatura nas tentativas 0, N, 2N... (posição do v4:
 *         signature[2 + (sig_wire_len-2)/2] ^= 1)
 *
 * ---------------------------------------------------------------- layout do ECU2_REPORT (0x106), 64 B, LE
 *   comum a todos os tipos: [0] type  [1] status  [27..30] ticks_hz (u32)  [31] rng_fallback (sempre 1: sem TRNG)
 *                           [32..35] pico de pilha usado em bytes (u32; só nos tipos 0, 3 e 9, 0 nos demais)
 *   type 0 (ACK do START): [1] 0 = ok, 1 = combinação não existe nesta imagem
 *                          [2] imagem (0 mldsa, 1 falcon, 2 ecc)  [3] filtro de RX ok (1 = frames 0x100..0x107 chegam à FIFO0)
 *                          [36..39] tamanho total da pilha em bytes (u32)
 *   type 3 (keygen da assinatura de longo prazo): [1] 0 ok / 1 falha  [2..5] keygen_ticks (u32)
 *   type 2 (por tentativa): [1] status (0 ok, 1 falha de comunicação/timeout, 2 abortada pela ECU1)
 *                          [2..5] trial  [6..9] keygen_ticks (KEM)  [10..13] sign_ticks  [14..17] decaps_ticks
 *                          [18..21] hs_ticks  [22..25] ss_hash  [26] ss_match (1 se igual ao hash do REPORT da ECU1)
 *   type 9 (fim da execução): [1] 0 ok, 1 sem READY da ECU1 (nenhuma tentativa feita), 2 outro erro
 *                          [2..5] tentativas executadas
 * ss_hash = s*31+ss[k] sobre ss[0..7], mascarado 0x7fffffff (igual ao v4 e à ECU1).
 * hs_ticks: do instante imediatamente antes de transmitir o primeiro frame da PK até o fim do decaps
 *   (em ABORT: até a chegada do ABORT; em timeout: até o estouro do timeout, sem decaps).
 *
 * Hardware: HSE 16 MHz; PLL 16 x20 = 320 MHz; R/5 = 64 MHz (SYSCLK, máximo do G0, 2 WS); Q/4 = 80 MHz (FDCAN).
 * Cronômetro: TIM2 (32 bits) livre a HCLK = 64 MHz (volta a cada 67 s; as diferenças em uint32 só são
 * válidas abaixo disso). FDCAN1 em PB8/PB9 (AF3), nominal 1 Mbit/s, dados 5 Mbit/s com BRS, ponto de
 * amostragem 75%: os mesmos parâmetros da ECU1 e do bg_fw.
 * RNG: o G0B1 NÃO tem TRNG [VERIFICAR no RM0444: nenhum nó rng no dts do Zephyr para o g0b1; o CMSIS lido
 * não mostrou RNG_BASE]. Usa-se um DRBG baseado em SHAKE256 semeado pelo UID de 96 bits + TIM2 (e
 * re-misturado com o TIM2 a cada START e a cada tentativa). Serve SÓ para benchmark; rng_fallback = 1 sempre.
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "g0b1.h"
#include "fips202.h"

#ifndef DATA_MBPS
#define DATA_MBPS 5
#endif
#if !defined(HAVE_MLDSA) && !defined(HAVE_FALCON) && !defined(HAVE_ECC)
#error defina HAVE_MLDSA, HAVE_FALCON ou HAVE_ECC
#endif
#define TICKS_HZ 64000000u
#ifdef HAVE_MLDSA
#define SET_ID 0
#elif defined(HAVE_FALCON)
#define SET_ID 1
#else
#define SET_ID 2
#endif

#define NF(n) (((n) + 63) / 64)

/* ------------------------------------------------------------------ esquemas (PQClean, prefixados por esquema) */
int PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair(uint8_t *, uint8_t *);
int PQCLEAN_MLKEM512_CLEAN_crypto_kem_dec(uint8_t *, const uint8_t *, const uint8_t *);
int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(uint8_t *, uint8_t *);
int PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(uint8_t *, const uint8_t *, const uint8_t *);
int PQCLEAN_MLKEM1024_CLEAN_crypto_kem_keypair(uint8_t *, uint8_t *);
int PQCLEAN_MLKEM1024_CLEAN_crypto_kem_dec(uint8_t *, const uint8_t *, const uint8_t *);
#ifdef HAVE_MLDSA
#define DECL_MLDSA(N) \
    int PQCLEAN_MLDSA##N##_CLEAN_crypto_sign_keypair(uint8_t *, uint8_t *); \
    int PQCLEAN_MLDSA##N##_CLEAN_crypto_sign_signature_ctx(uint8_t *, size_t *, const uint8_t *, size_t, \
                                                           const uint8_t *, size_t, const uint8_t *);
DECL_MLDSA(44) DECL_MLDSA(65) DECL_MLDSA(87)
#endif
#ifdef HAVE_FALCON
#define DECL_FALCON(N) \
    int PQCLEAN_FALCON##N##_CLEAN_crypto_sign_keypair(uint8_t *, uint8_t *); \
    int PQCLEAN_FALCON##N##_CLEAN_crypto_sign_signature(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *);
DECL_FALCON(512) DECL_FALCON(1024)
#endif
#ifdef HAVE_ECC
int ecdh_p256_keygen(uint8_t *pk, uint8_t *sk);
int ecdh_p256_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
int ecdsa_keygen(int is384, uint8_t *pk, uint8_t *sk);
int ecdsa_sign(int is384, uint8_t *der, size_t *derlen, const uint8_t *m, size_t ml, const uint8_t *sk);
void ecc_init(void);
#endif

/* tamanhos {pk, sk, ct|sig}: FIPS 203 / FIPS 204, PQClean api.h; ECDSA: sig = DER máx. (ECDSA_DER_MAX do v3) */
static const struct { uint16_t pk, sk, ct; } KEMI[4] = {
    {800, 1632, 768}, {1184, 2400, 1088}, {1568, 3168, 1568}, {65, 32, 65}};
static const struct { uint16_t pk, sk, sig; } SIGI[7] = {
    {1312, 2560, 2420}, {1952, 4032, 3309}, {2592, 4896, 4627},
    {897, 1281, 752}, {1793, 2305, 1462},
    {65, 32, 72}, {97, 48, 104}};
#define KEM_PK_MAX 1568
#define KEM_SK_MAX 3168
#define KEM_CT_MAX 1568
#if defined(HAVE_MLDSA)
#define SIG_PK_MAX 2592
#define SIG_SK_MAX 4896
#define SIG_MAX    4627
#elif defined(HAVE_FALCON)
#define SIG_PK_MAX 1793
#define SIG_SK_MAX 2305
#define SIG_MAX    1462
#else
#define SIG_PK_MAX 97
#define SIG_SK_MAX 48
#define SIG_MAX    104
#endif
#define WIRE_A NF(2 + SIG_MAX)
#define WIRE_B NF(4 + SIG_PK_MAX)
#define WBUF_FR (WIRE_A > WIRE_B ? WIRE_A : WIRE_B)   /* SIG (2+SIG_MAX) e SIG_PK (4+pk) dividem o buffer */

static int kem_ok(int k) {
    if (k >= 0 && k <= 2) return 1;
#ifdef HAVE_ECC
    if (k == 3) return 1;
#endif
    return 0;
}
static int sig_ok_img(int s) {
#if defined(HAVE_MLDSA)
    return s >= 0 && s <= 2;
#elif defined(HAVE_FALCON)
    return s == 3 || s == 4;
#else
    return s == 5 || s == 6;
#endif
}

static int kem_keygen(int k, uint8_t *pk, uint8_t *sk) {
    switch (k) {
    case 0: return PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair(pk, sk);
    case 1: return PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(pk, sk);
    case 2: return PQCLEAN_MLKEM1024_CLEAN_crypto_kem_keypair(pk, sk);
#ifdef HAVE_ECC
    case 3: return ecdh_p256_keygen(pk, sk);
#endif
    }
    return -1;
}
static int kem_dec(int k, uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    switch (k) {
    case 0: return PQCLEAN_MLKEM512_CLEAN_crypto_kem_dec(ss, ct, sk);
    case 1: return PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(ss, ct, sk);
    case 2: return PQCLEAN_MLKEM1024_CLEAN_crypto_kem_dec(ss, ct, sk);
#ifdef HAVE_ECC
    case 3: return ecdh_p256_dec(ss, ct, sk);
#endif
    }
    return -1;
}
static int sig_keygen(int s, uint8_t *pk, uint8_t *sk) {
    switch (s) {
#ifdef HAVE_MLDSA
    case 0: return PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair(pk, sk);
    case 1: return PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair(pk, sk);
    case 2: return PQCLEAN_MLDSA87_CLEAN_crypto_sign_keypair(pk, sk);
#endif
#ifdef HAVE_FALCON
    case 3: return PQCLEAN_FALCON512_CLEAN_crypto_sign_keypair(pk, sk);
    case 4: return PQCLEAN_FALCON1024_CLEAN_crypto_sign_keypair(pk, sk);
#endif
#ifdef HAVE_ECC
    case 5: return ecdsa_keygen(0, pk, sk);
    case 6: return ecdsa_keygen(1, pk, sk);
#endif
    }
    return -1;
}
/* assina m (= PK do KEM) com contexto vazio; out = assinatura crua (sem o prefixo de tamanho) */
static int sig_sign(int s, uint8_t *out, size_t *olen, const uint8_t *m, size_t ml, const uint8_t *sk) {
    switch (s) {
#ifdef HAVE_MLDSA
    case 0: return PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature_ctx(out, olen, m, ml, NULL, 0, sk);
    case 1: return PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature_ctx(out, olen, m, ml, NULL, 0, sk);
    case 2: return PQCLEAN_MLDSA87_CLEAN_crypto_sign_signature_ctx(out, olen, m, ml, NULL, 0, sk);
#endif
#ifdef HAVE_FALCON
    case 3: return PQCLEAN_FALCON512_CLEAN_crypto_sign_signature(out, olen, m, ml, sk);
    case 4: return PQCLEAN_FALCON1024_CLEAN_crypto_sign_signature(out, olen, m, ml, sk);
#endif
#ifdef HAVE_ECC
    case 5: return ecdsa_sign(0, out, olen, m, ml, sk);
    case 6: return ecdsa_sign(1, out, olen, m, ml, sk);
#endif
    }
    return -1;
}

/* ------------------------------------------------------------------ IDs e buffers */
#define ID_PK 0x100
#define ID_CT 0x101
#define ID_SIG 0x102
#define ID_ABORT 0x103
#define ID_SIGPK 0x104
#define ID_REPORT 0x105
#define ID_E2REP 0x106
#define ID_START 0x107

/* Economia de RAM (o sign do ML-DSA-87 usa ~121 KB de pilha): wbuf serve a (a) SIG_PK (a chave pública da
 * assinatura é gerada direto em wbuf+2, não há sig_pk separado), (b) assinatura (wire) e (c) CT recebido
 * (ct_buf = wbuf: o CT só chega depois que a assinatura inteira já foi copiada para a FIFO de TX). */
#define WBUF_BYTES ((WBUF_FR * 64) > (NF(KEM_CT_MAX) * 64) ? (WBUF_FR * 64) : (NF(KEM_CT_MAX) * 64))
static uint8_t kem_pk[KEM_PK_MAX], kem_sk[KEM_SK_MAX], sig_sk[SIG_SK_MAX], wbuf[WBUF_BYTES];
#define ct_buf wbuf
static uint8_t g_rep1[64];                 /* último REPORT type 2 da ECU1 visto (g_rep1_valid) */
static int g_rep1_valid;
volatile uint32_t g_diag[4];               /* etapa, frames rx, tentativa, PSR */
static int g_filter_ok = 1;                /* 0 se frame 0x100..0x107 chegou pela FIFO1 (filtro de hardware não casou) */

/* ------------------------------------------------------------------ relógio e cronômetro */
static void clock_init(void) {
    RCC_CR |= (1u << 16);                                       /* HSEON */
    while (!(RCC_CR & (1u << 17))) {}
    FLASH_ACR = (FLASH_ACR & ~7u) | 2u | (1u << 8) | (1u << 9); /* 2 WS para 64 MHz (faixa 1) */
    while ((FLASH_ACR & 7u) != 2u) {}
    /* SRC = HSE (3), M = 1, N = 20 (VCO 320 MHz), Q = 4 (80 MHz, FDCAN), R = 5 (64 MHz, SYSCLK) */
    RCC_PLLCFGR = 3u | (0u << 4) | (20u << 8) | (1u << 24) | (3u << 25) | (1u << 28) | (4u << 29);
    RCC_CR |= (1u << 24);
    while (!(RCC_CR & (1u << 25))) {}
    RCC_CFGR = (RCC_CFGR & ~7u) | 2u;                           /* SW = PLLRCLK */
    while (((RCC_CFGR >> 3) & 7u) != 2u) {}
    RCC_CCIPR2 = (RCC_CCIPR2 & ~(3u << 8)) | (1u << 8);         /* FDCANSEL = PLLQ */
}
static void timer_init(void) {
    RCC_APBENR1 |= 1u;                                          /* TIM2EN */
    TIM2_PSC = 0; TIM2_ARR = 0xFFFFFFFFu; TIM2_EGR = 1u; TIM2_CR1 = 1u;
}
static inline uint32_t now(void) { return TIM2_CNT; }
static void wait_ticks(uint32_t t) { uint32_t a = now(); while ((uint32_t)(now() - a) < t) {} }
#define MS(x) ((uint32_t)((x) * (TICKS_HZ / 1000u)))

/* pico de uso da pilha (pintada em startup.c): bytes entre o menor endereço tocado e o topo */
extern uint32_t _ebss, _estack;
static uint32_t stack_hwm(void) {
    const uint32_t *p = &_ebss;
    while (p < &_estack && *p == 0xA5A5A5A5u) p++;
    return (uint32_t)((const uint8_t *)&_estack - (const uint8_t *)p);
}
static uint32_t stack_total(void) { return (uint32_t)((const uint8_t *)&_estack - (const uint8_t *)&_ebss); }

/* ------------------------------------------------------------------ RNG (DRBG SHAKE256; sem TRNG no G0B1) */
static uint8_t g_key[32];
static uint64_t g_ctr;
static void drbg_mix(uint32_t extra) {
    uint8_t in[48];
    memcpy(in, g_key, 32); memcpy(in + 32, &g_ctr, 8); memcpy(in + 40, &extra, 4);
    uint32_t t = now(); memcpy(in + 44, &t, 4);
    shake256(g_key, 32, in, 48);
}
static void drbg_init(void) {
    uint8_t in[32] = "E3-G0B1-DRBG";
    memcpy(in + 16, (const void *)UID_BASE, 12);
    uint32_t t = now(); memcpy(in + 28, &t, 4);
    shake256(g_key, 32, in, 32);
}
int randombytes(uint8_t *buf, size_t n) {
    uint8_t in[44];
    memcpy(in, g_key, 32); memcpy(in + 32, &g_ctr, 8);
    uint32_t t = now(); memcpy(in + 40, &t, 4);
    g_ctr++;
    shake256(buf, n, in, 44);
    drbg_mix(0x5A5A5A5Au);                                      /* avança a chave: retrocesso-resistente */
    return 0;
}
int PQCLEAN_randombytes(uint8_t *buf, size_t n) { return randombytes(buf, n); }

/* ------------------------------------------------------------------ LEDs e FDCAN */
#define LED_ON(n)  (GPIO_BSRR(GPIOA_BASE) = (1u << (16 + (n))))
#define LED_OFF(n) (GPIO_BSRR(GPIOA_BASE) = (1u << (n)))
static void gpio_init(void) {
    RCC_IOPENR |= 3u;                                           /* GPIOA, GPIOB */
    GPIO_BSRR(GPIOA_BASE) = 7u;                                 /* LEDs ativos em 0: apagados */
    GPIO_MODER(GPIOA_BASE) = (GPIO_MODER(GPIOA_BASE) & ~0x3Fu) | 0x15u;            /* PA0..2 saída */
    GPIO_MODER(GPIOB_BASE) = (GPIO_MODER(GPIOB_BASE) & ~(0xFu << 16)) | (0xAu << 16); /* PB8, PB9 AF */
    GPIO_OSPEEDR(GPIOB_BASE) |= (0xFu << 16);
    GPIO_AFRH(GPIOB_BASE) = (GPIO_AFRH(GPIOB_BASE) & ~0xFFu) | 0x33u;               /* AF3 = FDCAN1 */
    /* V1: sem buffer de RX nem pino de habilitação do transceptor (SIT1044T, STB em 0 por resistor) */
}
static void fdcan_init(void) {
    RCC_APBENR1 |= (1u << 12);                                  /* FDCANEN */
    FDCAN_CCCR |= 1u; while (!(FDCAN_CCCR & 1u)) {}
    FDCAN_CCCR |= 2u;
    FDCAN_CKDIV = 0;
    FDCAN_CCCR = (FDCAN_CCCR & ~(1u << 6)) | (1u << 8) | (1u << 9);   /* DAR = 0, FDOE, BRSE */
    FDCAN_NBTP = ((20u - 1) << 25) | (0u << 16) | ((59u - 1) << 8) | (20u - 1);   /* 1 Mbit/s, 75% */
#if DATA_MBPS == 2
    FDCAN_DBTP = (1u << 23) | ((29u - 1) << 8) | ((10u - 1) << 4) | (10u - 1);
    FDCAN_TDCR = (30u << 8);
#elif DATA_MBPS == 5
    FDCAN_DBTP = (1u << 23) | ((11u - 1) << 8) | ((4u - 1) << 4) | (4u - 1);
    FDCAN_TDCR = (12u << 8);
#else
#error DATA_MBPS
#endif
    for (uint32_t a = SRAMCAN_BASE; a < SRAMCAN_BASE + 0x350u; a += 4) REG(a) = 0;
    /* Filtro (faixa 0x100..0x107 -> FIFO0). Os demais frames std (tráfego de fundo do HCRL) vão para a FIFO1,
     * que o firmware esvazia por software: assim eles não ocupam a FIFO0 (3 posições) durante as operações
     * longas (keygen/sign/decaps) e o REPORT da ECU1 não se perde. Se o filtro de hardware não casar (a ECU1
     * já teve esse problema em 30/11), tudo cai na FIFO1, é lido do mesmo jeito, e g_filter_ok = 0 vai no ACK. */
    REG(SRAMCAN_FLS) = (0u << 30) | (1u << 27) | ((uint32_t)ID_PK << 16) | ID_START;
    FDCAN_RXGFC = (1u << 16) | (1u << 4) | (2u << 2) | 3u;     /* LSS=1; ANFS=FIFO1; ANFE=rejeita; remotos rejeitados */
    FDCAN_TXBC = 0;                                             /* TX em FIFO (como a ECU1) */
    FDCAN_CCCR &= ~1u; while (FDCAN_CCCR & 1u) {}
}
static void can_recover(void) {
    if ((FDCAN_PSR & (1u << 7)) && (FDCAN_CCCR & 1u)) FDCAN_CCCR &= ~1u;   /* bus-off: reinicia */
}
/* 0 ok; -1 se a FIFO de TX ficou cheia por > 500 ms (sem ECU1 para dar ACK): cancela os pendentes */
static int can_send(uint16_t id, const uint8_t *data, size_t len) {
    uint32_t t = now();
    while (FDCAN_TXFQS & (1u << 21)) {
        can_recover();
        if ((uint32_t)(now() - t) > MS(500)) { FDCAN_TXBCR = 7u; return -1; }
    }
    uint32_t pi = (FDCAN_TXFQS >> 16) & 3u, a = SRAMCAN_TFQ + pi * SRAMCAN_ELEM;
    REG(a) = (uint32_t)id << 18;
    REG(a + 4) = (15u << 16) | (1u << 21) | (1u << 20);        /* DLC 15 = 64 B, FDF, BRS */
    uint32_t w[16] = {0};
    memcpy(w, data, len > 64 ? 64 : len);
    for (int k = 0; k < 16; k++) REG(a + 8 + 4 * k) = w[k];
    FDCAN_TXBAR = 1u << pi;
    return 0;
}
static int can_send_msg(uint16_t id, const uint8_t *buf, size_t len) {
    int rc = 0;
    for (size_t off = 0; off < len; off += 64) if (can_send(id, buf + off, len - off)) rc = -1;
    return rc;
}
static int rd_fifo(uint16_t *id, uint8_t *data, int f) {
    uint32_t s = f ? FDCAN_RXF1S : FDCAN_RXF0S;
    if (!(s & 0xFu)) return 0;
    uint32_t gi = (s >> 8) & 3u, a = (f ? SRAMCAN_RF1 : SRAMCAN_RF0) + gi * SRAMCAN_ELEM;
    *id = (uint16_t)((REG(a) >> 18) & 0x7FFu);
    uint32_t w[16];
    for (int k = 0; k < 16; k++) w[k] = REG(a + 8 + 4 * k);
    memcpy(data, w, 64);
    if (f) FDCAN_RXF1A = gi; else FDCAN_RXF0A = gi;
    return 1;
}
/* 1 se leu um frame (FIFO0 primeiro) */
static int can_recv(uint16_t *id, uint8_t *data) {
    if (rd_fifo(id, data, 0)) { g_diag[1]++; return 1; }
    if (rd_fifo(id, data, 1)) {
        if (*id >= ID_PK && *id <= ID_START) g_filter_ok = 0;
        g_diag[1]++;
        return 1;
    }
    return 0;
}
static void can_drain(void) { uint16_t id; uint8_t fr[64]; while (can_recv(&id, fr)) {} }

/* ------------------------------------------------------------------ relatórios da ECU2 (0x106) */
static void put32(uint8_t *p, uint32_t v) { p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24; }
static uint32_t get32(const uint8_t *p) { return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24); }
static void e2report(uint8_t *r) {                                /* r[0..1] e campos próprios já preenchidos */
    put32(r + 27, TICKS_HZ); r[31] = 1;                           /* rng_fallback = 1 (DRBG por software) */
    can_send(ID_E2REP, r, 64);
}
static uint32_t ss_hash(const uint8_t *ss) {
    uint64_t s = 0;
    for (int k = 0; k < 8; k++) s = s * 31 + ss[k];
    return (uint32_t)(s & 0x7fffffffu);
}

/* ------------------------------------------------------------------ espera de frames */
/* espera READY (0x105 type 1) por até `to` ticks; 1 se veio */
static int wait_ready(uint32_t to) {
    uint32_t t = now(); uint16_t id; uint8_t fr[64];
    while ((uint32_t)(now() - t) < to) {
        can_recover();
        if (can_recv(&id, fr) && id == ID_REPORT && fr[0] == 1) return 1;
    }
    return 0;
}
/* recebe o CT (nf frames) ou ABORT. 0 ok, 1 ABORT, -1 timeout (sem frame por `to` ticks). *t_end = instante do último frame */
static int rx_ct(uint8_t *buf, int nf, uint32_t *t_end, uint32_t to) {
    int n = 0; uint32_t last = now(); uint16_t id; uint8_t fr[64];
    for (;;) {
        if (can_recv(&id, fr)) {
            uint32_t t = now();
            if (id == ID_CT && n < nf) {
                memcpy(buf + 64 * n, fr, 64); n++; last = *t_end = t;
                if (n == nf) return 0;
            } else if (id == ID_ABORT) { *t_end = t; return 1; }
            else if (id == ID_REPORT && fr[0] == 2) { memcpy(g_rep1, fr, 64); g_rep1_valid = 1; }
        } else {
            can_recover();
            if ((uint32_t)(now() - last) > to) { *t_end = now(); return -1; }
        }
    }
}
/* REPORT type 2 da ECU1 da tentativa `trial`: 1 se obtido (copiado em g_rep1) */
static int wait_rep1(uint32_t trial, uint32_t to) {
    uint32_t t = now(); uint16_t id; uint8_t fr[64];
    for (;;) {
        if (g_rep1_valid) {
            g_rep1_valid = 0;
            if (get32(g_rep1 + 2) == trial) return 1;                 /* velho (trial menor): descarta */
            if (get32(g_rep1 + 2) > trial) return 0;
        }
        if ((uint32_t)(now() - t) > to) return 0;
        can_recover();
        if (can_recv(&id, fr) && id == ID_REPORT && fr[0] == 2) { memcpy(g_rep1, fr, 64); g_rep1_valid = 1; }
    }
}

/* ------------------------------------------------------------------ execução */
static void run(int ki, int si, uint32_t trials, uint32_t tamper) {
    uint8_t r[64];
    const uint32_t pk_len = KEMI[ki].pk, ct_len = KEMI[ki].ct, sg_max = SIGI[si].sig, spk_len = SIGI[si].pk;
    const int ct_fr = NF(ct_len), sg_fr = NF(2 + sg_max);
    uint32_t done = 0;
#ifdef HAVE_ECC
    ecc_init();
#endif

    /* keygen da assinatura de longo prazo (fora de qualquer janela) */
    memset(r, 0, 64);
    uint32_t t0 = now();
    int rc = sig_keygen(si, wbuf + 2, sig_sk);
    uint32_t t1 = now();
    r[0] = 3; r[1] = rc ? 1 : 0; put32(r + 2, t1 - t0); put32(r + 32, stack_hwm());
    e2report(r);
    if (rc) { memset(r, 0, 64); r[0] = 9; r[1] = 2; e2report(r); return; }

    /* provisiona a ECU1 (SIG_PK) e espera READY, como remote_provision() do v4 */
    wbuf[0] = spk_len >> 8; wbuf[1] = spk_len;                  /* sig_pk já está em wbuf+2 */
    wbuf[2 + spk_len] = pk_len >> 8; wbuf[3 + spk_len] = pk_len;
    int ready = 0;
    for (int att = 0; att < 5 && !ready; att++) {
        can_drain();
        can_send_msg(ID_SIGPK, wbuf, 4 + spk_len);
        ready = wait_ready(MS(2000));
    }
    if (!ready) { memset(r, 0, 64); r[0] = 9; r[1] = 1; e2report(r); return; }
    wait_ticks(MS(5));

    for (uint32_t i = 0; i < trials; i++) {
        uint8_t ss[32] = {0};
        uint32_t k0, k1, s0, s1, tt0, tt1 = 0, d0 = 0, d1 = 0;
        g_diag[2] = i;
        drbg_mix(i);
        LED_ON(0);

        k0 = now();
        int rk = kem_keygen(ki, kem_pk, kem_sk);
        k1 = now();
        s0 = now();
        size_t sl = 0;
        int rs = sig_sign(si, wbuf + 2, &sl, kem_pk, pk_len, sig_sk);
        s1 = now();
        wbuf[0] = sl >> 8; wbuf[1] = sl;
        if (2 + sl < 2 + sg_max) memset(wbuf + 2 + sl, 0, sg_max - sl);
        if (tamper > 0 && (i % tamper) == 0 && sg_max > 0)
            wbuf[2 + (2 + sg_max - 2) / 2] ^= 0x01;                 /* igual ao v4: signature[2 + (wire-2)/2] ^= 1 */
        LED_OFF(0);

        can_drain();
        g_rep1_valid = 0;

        int st = (rk || rs) ? 1 : 0, txf = 0;
        tt0 = now();                                                /* t0: imediatamente antes do 1o frame da PK */
        if (can_send_msg(ID_PK, kem_pk, pk_len)) txf = 1;
        if (can_send_msg(ID_SIG, wbuf, 2 + sg_max)) txf = 1;
        int rr = txf ? -1 : rx_ct(ct_buf, ct_fr, &tt1, MS(2000));
        uint32_t hs, dec = 0, hash = 0; int match = 0;
        if (rr == 1) {                                              /* ABORT da ECU1 */
            st = 2; hs = tt1 - tt0;
        } else if (rr < 0) {                                        /* comunicação: sem decaps */
            st = 1; hs = tt1 - tt0;
        } else {
            d0 = now();
            int rd = kem_dec(ki, ss, ct_buf, kem_sk);
            d1 = now();
            if (rd) st = 1;
            hs = d1 - tt0; dec = d1 - d0;
            hash = ss_hash(ss);
        }
        (void)sg_fr;
        /* fora da janela: REPORT type 2 da ECU1 desta tentativa */
        int got = wait_rep1(i, MS(2000));
        if (st == 0) {
            if (!got || g_rep1[1] != 0) st = 1;
            else match = (get32(g_rep1 + 14) == hash);
        } else if (st == 2 && got && g_rep1[1] != 2) { /* ECU1 não abortou: inconsistência -> comunicação */ st = 1; }

        memset(r, 0, 64);
        r[0] = 2; r[1] = st; put32(r + 2, i);
        put32(r + 6, k1 - k0); put32(r + 10, s1 - s0); put32(r + 14, dec); put32(r + 18, hs);
        put32(r + 22, st == 0 ? hash : 0); r[26] = (st == 0 && match) ? 1 : 0;
        e2report(r);
        done++;
        wait_ticks(MS(2));
    }
    memset(r, 0, 64);
    r[0] = 9; r[1] = 0; put32(r + 2, done); put32(r + 32, stack_hwm());
    e2report(r);
}

int main(void) {
    g_diag[0] = 1; gpio_init(); clock_init(); timer_init();
    g_diag[0] = 2; drbg_init();
    g_diag[0] = 3; fdcan_init();
    g_diag[0] = 4; LED_ON(2);                                       /* vermelho = pronto */

    uint16_t id; uint8_t fr[64];
    for (;;) {
        can_recover();
        g_diag[3] = FDCAN_PSR;
        if (!can_recv(&id, fr) || id != ID_START) continue;
        int ki = fr[0], si = fr[1];
        uint32_t trials = ((uint32_t)fr[2] << 8) | fr[3], tamper = fr[4];
        drbg_mix(get32(fr));                                        /* jitter do instante do START */
        uint8_t r[64] = {0};
        r[0] = 0; r[1] = (kem_ok(ki) && sig_ok_img(si)) ? 0 : 1;
        r[2] = SET_ID; r[3] = g_filter_ok;
        put32(r + 32, stack_hwm()); put32(r + 36, stack_total());
        e2report(r);
        if (r[1]) continue;
        LED_ON(1);
        run(ki, si, trials, tamper);
        LED_OFF(1);
    }
}
