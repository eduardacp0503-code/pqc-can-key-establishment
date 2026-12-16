/* startup.c — vetor de interrupções mínimo e Reset_Handler para o STM32G431 (ECU1, E2). */
#include <stdint.h>
#include "g431.h"

extern uint32_t _sccm, _eccm, _siccm, _sidata, _sdata, _edata, _sbss, _ebss, _estack;
int main(void);

void Reset_Handler(void) {
    SCB_CPACR |= (0xFu << 20);                    /* FPU (CP10/CP11) antes de qualquer código C */
    __asm volatile ("dsb; isb");
    { uint32_t *cs = &_siccm, *cd = &_sccm; while (cd < &_eccm) *cd++ = *cs++; }   /* build_fast: codigo na CCM */
    uint32_t *s = &_sidata, *d = &_sdata;
    while (d < &_edata) *d++ = *s++;
    for (d = &_sbss; d < &_ebss; ) *d++ = 0;
    main();
    for (;;) {}
}

void Default_Handler(void) { for (;;) {} }

__attribute__((section(".isr_vector"), used))
void (*const g_vectors[16])(void) = {
    (void (*)(void))(&_estack),
    Reset_Handler,
    Default_Handler,   /* NMI */
    Default_Handler,   /* HardFault */
    Default_Handler,   /* MemManage */
    Default_Handler,   /* BusFault */
    Default_Handler,   /* UsageFault */
    0, 0, 0, 0,
    Default_Handler,   /* SVC */
    Default_Handler,   /* DebugMon */
    0,
    Default_Handler,   /* PendSV */
    Default_Handler,   /* SysTick */
};
