/* g0b1.h — registradores do STM32G0B1 usados pela ECU2 (E3), 06/12/2026.
 * Base: bg_fw/g0b1.h (conferido no CMSIS da ST, stm32g0b1xx.h) + TIM2, TXBCR, FIFO1 e UID.
 * Endereços conferidos no CMSIS oficial (cmsis_device_g0, master): TIM2_BASE = 0x40000000,
 * UID_BASE = 0x1FFF7590, RCC_BASE = 0x40021000, FDCAN1 = 0x40006400, FDCAN_CONFIG = 0x40006500,
 * SRAMCAN = 0x4000B400. Offsets do TIM2 (CR1 0x00, EGR 0x14, CNT 0x24, PSC 0x28, ARR 0x2C): padrão ST
 * [VERIFICAR no RM0444]. Campos do FDCAN/RAM de mensagens: os mesmos do G4 (IP M_CAN), já validados na E2. */
#ifndef G0B1_H
#define G0B1_H
#include <stdint.h>
#define REG(a) (*(volatile uint32_t *)(a))

#define RCC_BASE        0x40021000u
#define RCC_CR          REG(RCC_BASE + 0x00)       /* HSEON 16, HSERDY 17, PLLON 24, PLLRDY 25 */
#define RCC_CFGR        REG(RCC_BASE + 0x08)       /* SW[2:0], SWS[5:3], HPRE[11:8], PPRE[14:12] */
#define RCC_PLLCFGR     REG(RCC_BASE + 0x0C)       /* SRC[1:0] M-1[6:4] N[14:8] QEN 24 Q-1[27:25] REN 28 R-1[31:29] */
#define RCC_IOPENR      REG(RCC_BASE + 0x34)       /* GPIOAEN 0, GPIOBEN 1 */
#define RCC_APBENR1     REG(RCC_BASE + 0x3C)       /* TIM2EN 0, FDCANEN 12 */
#define RCC_CCIPR2      REG(RCC_BASE + 0x58)       /* FDCANSEL[9:8]: 01 = PLLQ */
#define FLASH_ACR       REG(0x40022000u)           /* LATENCY[2:0], PRFTEN 8, ICEN 9 */

#define GPIOA_BASE      0x50000000u
#define GPIOB_BASE      0x50000400u
#define GPIO_MODER(b)   REG((b) + 0x00)
#define GPIO_OSPEEDR(b) REG((b) + 0x08)
#define GPIO_BSRR(b)    REG((b) + 0x18)
#define GPIO_AFRH(b)    REG((b) + 0x24)

#define TIM2_BASE       0x40000000u
#define TIM2_CR1        REG(TIM2_BASE + 0x00)      /* CEN 0 */
#define TIM2_EGR        REG(TIM2_BASE + 0x14)      /* UG 0 */
#define TIM2_CNT        REG(TIM2_BASE + 0x24)
#define TIM2_PSC        REG(TIM2_BASE + 0x28)
#define TIM2_ARR        REG(TIM2_BASE + 0x2C)

#define UID_BASE        0x1FFF7590u                /* 96 bits */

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
#define FDCAN_RXF1S     REG(FDCAN1_BASE + 0x98)
#define FDCAN_RXF1A     REG(FDCAN1_BASE + 0x9C)
#define FDCAN_TXBC      REG(FDCAN1_BASE + 0xC0)
#define FDCAN_TXFQS     REG(FDCAN1_BASE + 0xC4)
#define FDCAN_TXBAR     REG(FDCAN1_BASE + 0xCC)
#define FDCAN_TXBCR     REG(FDCAN1_BASE + 0xD0)
#define FDCAN_CKDIV     REG(0x40006500u)
#define SRAMCAN_BASE    0x4000B400u                /* G0B1 (no G4 é 0x4000A400) */
#define SRAMCAN_FLS     (SRAMCAN_BASE + 0x000)     /* filtros std (28 x 4 B) */
#define SRAMCAN_RF0     (SRAMCAN_BASE + 0x0B0)
#define SRAMCAN_RF1     (SRAMCAN_BASE + 0x188)
#define SRAMCAN_TFQ     (SRAMCAN_BASE + 0x278)
#define SRAMCAN_ELEM    72u
#endif
