/* g431.ld — STM32G431CB: 128 KB flash, SRAM1+SRAM2 em 0x20000000, CCM SRAM em 0x10000000 (pilha).
 * Tamanhos SRAM1 16 KB + SRAM2 6 KB e CCM 10 KB [VERIFICAR no datasheet do G431CB]. */
MEMORY
{
  FLASH (rx)  : ORIGIN = 0x08000000, LENGTH = 128K
  RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 22K
  CCM   (rwx) : ORIGIN = 0x10000000, LENGTH = 10K
}
_estack = ORIGIN(CCM) + LENGTH(CCM);

SECTIONS
{
  .isr_vector : { KEEP(*(.isr_vector)) } > FLASH
  .text : { *(.text*) *(.rodata*) . = ALIGN(4); } > FLASH
  .ARM.exidx : { *(.ARM.exidx*) } > FLASH
  _sidata = LOADADDR(.data);
  .data : { _sdata = .; *(.data*) . = ALIGN(4); _edata = .; } > RAM AT > FLASH
  .bss (NOLOAD) : { _sbss = .; *(.bss*) *(COMMON) . = ALIGN(4); _ebss = .; } > RAM
  /* guarda: falha no link se a pilha reservada não couber na CCM */
  .stack_guard (NOLOAD) : { . = . + 8K; } > CCM
}
