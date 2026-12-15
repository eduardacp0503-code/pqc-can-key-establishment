/* g431.h — definições mínimas de registradores do STM32G431 usados pelo firmware ECU1 (E2).
 * Escritas à mão (sem CMSIS/HAL) a partir do RM0440 de memória: TODO endereço e campo aqui está
 * [VERIFICAR contra o RM0440 rev. atual] antes de confiar num resultado. Se algo não funcionar na
 * placa, este é o primeiro lugar a conferir. 30/11/2026. */
#ifndef G431_H
#define G431_H
#include <stdint.h>

#define REG(a) (*(volatile uint32_t *)(a))

/* ---- RCC (0x40021000) ---- */
#define RCC_BASE        0x40021000u
#define RCC_CR          REG(RCC_BASE + 0x00)   /* HSEON b16, HSERDY b17, PLLON b24, PLLRDY b25 */
#define RCC_CFGR        REG(RCC_BASE + 0x08)   /* SW[1:0], SWS[3:2], HPRE[7:4] */
#define RCC_PLLCFGR     REG(RCC_BASE + 0x0C)
#define RCC_AHB2ENR     REG(RCC_BASE + 0x4C)   /* GPIOBEN b1, RNGEN b26 */
#define RCC_APB1ENR1    REG(RCC_BASE + 0x58)   /* FDCANEN b25, PWREN b28 */
#define RCC_CCIPR       REG(RCC_BASE + 0x88)   /* FDCANSEL[25:24]: 00 HSE, 01 PLLQ, 10 PCLK1; CLK48SEL[27:26]: 00 HSI48 */
#define RCC_CRRCR       REG(RCC_BASE + 0x98)   /* HSI48ON b0, HSI48RDY b1 */

/* ---- FLASH (0x40022000) ---- */
#define FLASH_ACR       REG(0x40022000u)       /* LATENCY[3:0], PRFTEN b8, ICEN b9, DCEN b10 */

/* ---- PWR (0x40007000) ---- */
#define PWR_CR5         REG(0x40007000u + 0x80) /* R1MODE b8: 0 = boost (range 1, > 150 MHz) */

/* ---- GPIOB (0x48000400) ---- */
#define GPIOB_BASE      0x48000400u
#define GPIOB_MODER     REG(GPIOB_BASE + 0x00)
#define GPIOB_OSPEEDR   REG(GPIOB_BASE + 0x08)
#define GPIOB_PUPDR     REG(GPIOB_BASE + 0x0C)
#define GPIOB_AFRH      REG(GPIOB_BASE + 0x24)
#define GPIOB_BSRR      REG(GPIOB_BASE + 0x18)
/* ---- GPIOA (0x48000000): LEDs do V2 (esquemático WeAct USB2CANFDV2 v1.0), ativos em nível baixo:
 *      PA0 = RXD (verde), PA1 = TXD (azul), PA2 = READY (vermelho) ---- */
#define GPIOA_BASE      0x48000000u
#define GPIOA_MODER     REG(GPIOA_BASE + 0x00)
#define GPIOA_BSRR      REG(GPIOA_BASE + 0x18)

/* ---- RNG (0x50060800) ---- */
#define RNG_CR          REG(0x50060800u + 0x00) /* RNGEN b2 */
#define RNG_SR          REG(0x50060800u + 0x04) /* DRDY b0, CECS b1, SECS b2, CEIS b5, SEIS b6 */
#define RNG_DR          REG(0x50060800u + 0x08)

/* ---- FDCAN1 (0x40006400) e RAM de mensagens (0x4000A400) ---- */
#define FDCAN1_BASE     0x40006400u
#define FDCAN_DBTP      REG(FDCAN1_BASE + 0x0C)  /* TDC b23, DBRP[20:16], DTSEG1[12:8], DTSEG2[7:4], DSJW[3:0] (-1) */
#define FDCAN_TEST      REG(FDCAN1_BASE + 0x10)
#define FDCAN_CCCR      REG(FDCAN1_BASE + 0x18)  /* INIT b0, CCE b1, DAR b6, FDOE b8, BRSE b9 */
#define FDCAN_NBTP      REG(FDCAN1_BASE + 0x1C)  /* NSJW[31:25], NBRP[24:16], NTSEG1[15:8], NTSEG2[6:0] (-1) */
#define FDCAN_ECR       REG(FDCAN1_BASE + 0x40)
#define FDCAN_PSR       REG(FDCAN1_BASE + 0x44)  /* LEC[2:0], BO b7 */
#define FDCAN_TDCR      REG(FDCAN1_BASE + 0x48)  /* TDCO[14:8], TDCF[6:0] */
#define FDCAN_IR        REG(FDCAN1_BASE + 0x50)
#define FDCAN_RXGFC     REG(FDCAN1_BASE + 0x80)  /* LSE[27:24], LSS[20:16], F0OM b9, F1OM b8, ANFS[5:4], ANFE[3:2], RRFS b1, RRFE b0 */
#define FDCAN_RXF0S     REG(FDCAN1_BASE + 0x90)  /* F0FL[3:0], F0GI[9:8], F0F b24, RF0L b25 */
#define FDCAN_RXF0A     REG(FDCAN1_BASE + 0x94)
#define FDCAN_TXBC      REG(FDCAN1_BASE + 0xC0)  /* TFQM b24 (0 = FIFO) */
#define FDCAN_TXFQS     REG(FDCAN1_BASE + 0xC4)  /* TFFL[2:0], TFGI[9:8], TFQPI[17:16], TFQF b21 */
#define FDCAN_TXBAR     REG(FDCAN1_BASE + 0xCC)
#define FDCAN_CKDIV     REG(0x40006500u)          /* FDCAN_CONFIG: PDIV[3:0], 0 = /1 */

#define SRAMCAN_BASE    0x4000A400u
#define SRAMCAN_FLS     (SRAMCAN_BASE + 0x000)   /* 28 filtros std, 1 palavra cada */
#define SRAMCAN_RF0     (SRAMCAN_BASE + 0x0B0)   /* RX FIFO0: 3 elementos x 18 palavras */
#define SRAMCAN_TFQ     (SRAMCAN_BASE + 0x278)   /* TX buffers: 3 elementos x 18 palavras */
#define SRAMCAN_ELEM    72u                      /* 2 palavras de cabeçalho + 64 bytes */

/* ---- Núcleo ---- */
#define SCB_CPACR       REG(0xE000ED88u)
#define DEMCR           REG(0xE000EDFCu)          /* TRCENA b24 */
#define DWT_CTRL        REG(0xE0001000u)          /* CYCCNTENA b0 */
#define DWT_CYCCNT      REG(0xE0001004u)

#endif
