/* startup.c — vetor mínimo e Reset_Handler para o STM32G0B1 (Cortex-M0+, sem FPU), ECU2 da E3.
 * Base: bg_fw/startup.c. Acrescenta a pintura da pilha (0xA5A5A5A5) para medir o pico de uso
 * (função stack_hwm_bytes em main.c). */
#include <stdint.h>
extern uint32_t _sidata, _sdata, _edata, _sbss, _ebss, _estack;
int main(void);
void Reset_Handler(void) {
    uint32_t *s = &_sidata, *d = &_sdata;
    while (d < &_edata) *d++ = *s++;
    for (d = &_sbss; d < &_ebss; ) *d++ = 0;
    uint32_t sp; __asm volatile ("mov %0, sp" : "=r"(sp));
    for (d = &_ebss; (uint32_t)d < sp - 256u; ) *d++ = 0xA5A5A5A5u;   /* pilha pintada */
    main();
    for (;;) {}
}
void Default_Handler(void) { for (;;) {} }
__attribute__((section(".isr_vector"), used))
void (*const g_vectors[16])(void) = {
    (void (*)(void))(&_estack), Reset_Handler, Default_Handler, Default_Handler,
    0, 0, 0, 0, 0, 0, 0, Default_Handler, 0, 0, Default_Handler, Default_Handler,
};
