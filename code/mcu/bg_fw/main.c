/* main.c — gerador de tráfego de fundo (HCRL periódico) no WeAct USB2CANFDV1 (STM32G0B1), 01/12/2026.
 *
 * Papel: 3º nó INDEPENDENTE do barramento CAN FD da E1 (substitui o firmware SLCAN de fábrica, que gera
 * error frames ao receber frames FD com payload aleatório — notas/diario.md, 30/11).
 * Transmite os 27 IDs do HCRL (normal_run_data) como CAN clássico (DLC do trace, 1 Mbit/s nominal), cada um
 * com o período e a fase medidos no trace (hcrl_table.h, gerado por gen_hcrl_table.py): ~1 952 frames/s.
 * O controlador fica em modo FD (FDOE/BRSE, taxa de dados DATA_MBPS) para receber corretamente os frames
 * FD das ECUs (ACK e checagem de erro), mas só TRANSMITE frames clássicos.
 * TX em modo fila (TFQM = 1): entre os pendentes, sai primeiro o de maior prioridade, como em um nó real.
 *
 * Controle pelo próprio barramento (para não disparar sozinho e atrapalhar outras medições):
 *   0x7F0 [cmd, escala%]  cmd 1 = iniciar, 0 = parar; escala% (padrão 100 = tempo real; 200 = 2x a taxa)
 *   0x7F1 [rodando, escala%, tx(4 B LE), erros_tx(2 B)]  resposta a cada comando (frame clássico)
 * Ao ligar: PARADO. LEDs (ativos em 0): PA2 vermelho = pronto; PA1 azul = transmitindo; PA0 verde = comando recebido.
 *
 * Esquemático WeActStudio.USB2CANV1 v1.0: FDCAN1 em PB8 (RX) / PB9 (TX), sem buffer nem pino de habilitação;
 * transceptor SIT1044T/3 (STB em 0 por resistor); HSE 16 MHz. Relógio: PLL 16 MHz x15 = 240 MHz;
 * R/4 = 60 MHz (SYSCLK), Q/3 = 80 MHz (FDCAN) — mesma árvore do board do Zephyr (usb2canfdv1).
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "g0b1.h"
#include "hcrl_table.h"

#ifndef DATA_MBPS
#define DATA_MBPS 5
#endif
#define TICK_US 100u                     /* base de tempo: SysTick a cada 100 µs */

static void clock_init(void) {
    RCC_CR |= (1u << 16);                                       /* HSEON */
    while (!(RCC_CR & (1u << 17))) {}
    FLASH_ACR = (FLASH_ACR & ~7u) | 2u | (1u << 8) | (1u << 9); /* 2 WS para 60 MHz */
    while ((FLASH_ACR & 7u) != 2u) {}
    /* SRC = HSE (3), M = 1 (0), N = 15, Q = 3 (2) en, R = 4 (3) en */
    RCC_PLLCFGR = 3u | (0u << 4) | (15u << 8) | (1u << 24) | (2u << 25) | (1u << 28) | (3u << 29);
    RCC_CR |= (1u << 24);
    while (!(RCC_CR & (1u << 25))) {}
    RCC_CFGR = (RCC_CFGR & ~7u) | 2u;                           /* SW = PLLRCLK */
    while (((RCC_CFGR >> 3) & 7u) != 2u) {}
    RCC_CCIPR2 = (RCC_CCIPR2 & ~(3u << 8)) | (1u << 8);         /* FDCANSEL = PLLQ (80 MHz) */
    SYST_RVR = 60u * TICK_US - 1u; SYST_CVR = 0; SYST_CSR = 5u; /* clock do núcleo, sem interrupção */
}

#define LED_ON(n)  (GPIO_BSRR(GPIOA_BASE) = (1u << (16 + (n))))
#define LED_OFF(n) (GPIO_BSRR(GPIOA_BASE) = (1u << (n)))
static void gpio_init(void) {
    RCC_IOPENR |= 3u;                                           /* GPIOA, GPIOB */
    GPIO_BSRR(GPIOA_BASE) = 7u;
    GPIO_MODER(GPIOA_BASE) = (GPIO_MODER(GPIOA_BASE) & ~0x3Fu) | 0x15u;            /* PA0..2 saída */
    GPIO_MODER(GPIOB_BASE) = (GPIO_MODER(GPIOB_BASE) & ~(0xFu << 16)) | (0xAu << 16); /* PB8, PB9 AF */
    GPIO_OSPEEDR(GPIOB_BASE) |= (0xFu << 16);
    GPIO_AFRH(GPIOB_BASE) = (GPIO_AFRH(GPIOB_BASE) & ~0xFFu) | 0x33u;               /* AF3 = FDCAN1 */
}

static void fdcan_init(void) {
    RCC_APBENR1 |= (1u << 12);                                  /* FDCANEN */
    FDCAN_CCCR |= 1u; while (!(FDCAN_CCCR & 1u)) {}
    FDCAN_CCCR |= 2u;
    FDCAN_CKDIV = 0;
    FDCAN_CCCR = (FDCAN_CCCR & ~(1u << 6)) | (1u << 8) | (1u << 9);   /* FDOE, BRSE; retransmissão ligada */
    FDCAN_NBTP = ((20u - 1) << 25) | (0u << 16) | ((59u - 1) << 8) | (20u - 1);   /* 1 Mbit/s, 75% (= E2) */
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
    /* sem filtros: std vai para a FIFO0 (separação em software, como na E2), FIFO0 em sobrescrita */
    FDCAN_RXGFC = (1u << 9) | (0u << 4) | (2u << 2) | 3u;
    FDCAN_TXBC = (1u << 24);                                    /* TX em modo fila (prioridade por ID) */
    FDCAN_CCCR &= ~1u; while (FDCAN_CCCR & 1u) {}
}

static uint32_t g_tx, g_txfull;
/* frame clássico; 0 se a fila de TX está cheia */
static int can_send_classic(uint16_t id, uint8_t dlc, const uint8_t *d) {
    if (FDCAN_TXFQS & (1u << 21)) return 0;
    uint32_t pi = (FDCAN_TXFQS >> 16) & 3u, a = SRAMCAN_TFQ + pi * SRAMCAN_ELEM;
    uint32_t w[2] = {0, 0};
    memcpy(w, d, dlc);
    REG(a) = (uint32_t)id << 18;
    REG(a + 4) = (uint32_t)dlc << 16;                           /* FDF = 0, BRS = 0 */
    REG(a + 8) = w[0]; REG(a + 12) = w[1];
    FDCAN_TXBAR = 1u << pi;
    return 1;
}

int main(void) {
    clock_init();
    gpio_init();
    fdcan_init();
    LED_ON(2);                                                  /* vermelho: pronto */

    uint32_t now = 0;                                           /* em unidades de TICK_US */
    uint32_t due[HCRL_N], per[HCRL_N];
    uint8_t smp[HCRL_N], pend[HCRL_N];
    int running = 0; uint32_t scale = 100;

    for (;;) {
        if (SYST_CSR & (1u << 16)) now++;                       /* COUNTFLAG: passou 100 µs */
        if ((FDCAN_PSR & (1u << 7)) && (FDCAN_CCCR & 1u)) FDCAN_CCCR &= ~1u;   /* bus-off: reinicia */

        while (FDCAN_RXF0S & 0xFu) {                            /* drena a FIFO; só age no 0x7F0 */
            uint32_t gi = (FDCAN_RXF0S >> 8) & 3u, a = SRAMCAN_RF0 + gi * SRAMCAN_ELEM;
            uint16_t id = (uint16_t)((REG(a) >> 18) & 0x7FFu);
            uint32_t w0 = REG(a + 8);
            FDCAN_RXF0A = gi;
            if (id == 0x7F0) {
                LED_ON(0);
                uint8_t cmd = w0 & 0xFF, sc = (w0 >> 8) & 0xFF;
                scale = sc ? sc : 100;
                if (cmd == 1 && !running) {
                    for (int i = 0; i < HCRL_N; i++) {
                        per[i] = (HCRL[i].period_us * 100u / scale + TICK_US / 2) / TICK_US;
                        if (!per[i]) per[i] = 1;
                        due[i] = now + (HCRL[i].phase_us * 100u / scale) / TICK_US;
                        smp[i] = 0; pend[i] = 0;
                    }
                    running = 1; g_tx = 0; g_txfull = 0; LED_ON(1);
                } else if (cmd == 0) { running = 0; LED_OFF(1); }
                uint8_t r[8] = {(uint8_t)running, (uint8_t)scale,
                                (uint8_t)g_tx, (uint8_t)(g_tx >> 8), (uint8_t)(g_tx >> 16), (uint8_t)(g_tx >> 24),
                                (uint8_t)FDCAN_ECR, (uint8_t)(FDCAN_ECR >> 8)};
                while (!can_send_classic(0x7F1, 8, r)) {}
                LED_OFF(0);
            }
        }

        if (running) {
            for (int i = 0; i < HCRL_N; i++) {
                if (!pend[i] && (int32_t)(now - due[i]) >= 0) { pend[i] = 1; due[i] += per[i]; }
                if (pend[i]) {
                    if (can_send_classic(HCRL[i].id, HCRL[i].dlc, HCRL[i].data[smp[i]])) {
                        pend[i] = 0; smp[i] = (smp[i] + 1) % HCRL_NSAMP; g_tx++;
                    } else { g_txfull++; break; }               /* fila cheia: tenta no próximo laço */
                }
            }
        }
    }
}
