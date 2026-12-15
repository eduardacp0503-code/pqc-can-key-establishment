/* g0b1.h — registradores do STM32G0B1 usados pelo gerador de tráfego (bg_fw), 01/12/2026.
 * Endereços e campos conferidos no CMSIS oficial da ST (cmsis_device_g0, stm32g0b1xx.h, branch master)
 * e, para o AF do FDCAN1 em PB8/PB9 (AF3), no pinctrl do Zephyr (hal_stm32). Campos do FDCAN e da RAM de
 * mensagens: os mesmos do G4 (mesmo IP M_CAN da ST), já validados na E2. */
#ifndef G0B1_H
#define G0B1_H
#include <stdint.h>
#define REG(a) (*(volatile uint32_t *)(a))

#define RCC_BASE        0x40021000u                /* AHBPERIPH_BASE + 0x1000 */
#define RCC_CR          REG(RCC_BASE + 0x00)       /* HSEON 16, HSERDY 17, PLLON 24, PLLRDY 25 */
#define RCC_CFGR        REG(RCC_BASE + 0x08)       /* SW[2:0], SWS[5:3], HPRE[11:8], PPRE[14:12] */
#define RCC_PLLCFGR     REG(RCC_BASE + 0x0C)       /* SRC[1:0] M-1[6:4] N[14:8] QEN 24 Q-1[27:25] REN 28 R-1[31:29] */
#define RCC_IOPENR      REG(RCC_BASE + 0x34)       /* GPIOAEN 0, GPIOBEN 1 */
#define RCC_APBENR1     REG(RCC_BASE + 0x3C)       /* FDCANEN 12 */
#define RCC_CCIPR2      REG(RCC_BASE + 0x58)       /* FDCANSEL[9:8]: 01 = PLLQ */
#define FLASH_ACR       REG(0x40022000u)           /* LATENCY[2:0], PRFTEN 8, ICEN 9 */

#define GPIOA_BASE      0x50000000u
#define GPIOB_BASE      0x50000400u
#define GPIO_MODER(b)   REG((b) + 0x00)
#define GPIO_OSPEEDR(b) REG((b) + 0x08)
#define GPIO_BSRR(b)    REG((b) + 0x18)
#define GPIO_AFRH(b)    REG((b) + 0x24)

#define FDCAN1_BASE     0x40006400u
#define FDCAN_DBTP      REG(FDCAN1_BASE + 0x0C)
#define FDCAN_CCCR      REG(FDCAN1_BASE + 0x18)
#define FDCAN_NBTP      REG(FDCAN1_BASE + 0x1C)
#define FDCAN_ECR       REG(FDCAN1_BASE + 0x40)
#define FDCAN_PSR       REG(FDCAN1_BASE + 0x44)
#define FDCAN_TDCR      REG(FDCAN1_BASE + 0x48)
#define FDCAN_RXGFC     REG(FDCAN1_BASE + 0x80)
#define FDCAN_RXF0S     REG(FDCAN1_BASE + 0x90)
#define FDCAN_RXF0A     REG(FDCAN1_BASE + 0x94)
#define FDCAN_TXBC      REG(FDCAN1_BASE + 0xC0)
#define FDCAN_TXFQS     REG(FDCAN1_BASE + 0xC4)
#define FDCAN_TXBAR     REG(FDCAN1_BASE + 0xCC)
#define FDCAN_CKDIV     REG(0x40006500u)
#define SRAMCAN_BASE    0x4000B400u                /* G0B1 (no G4 é 0x4000A400) */
#define SRAMCAN_RF0     (SRAMCAN_BASE + 0x0B0)
#define SRAMCAN_TFQ     (SRAMCAN_BASE + 0x278)
#define SRAMCAN_ELEM    72u

#define SYST_CSR        REG(0xE000E010u)           /* ENABLE 0, CLKSOURCE 2, COUNTFLAG 16 */
#define SYST_RVR        REG(0xE000E014u)
#define SYST_CVR        REG(0xE000E018u)
#endif
