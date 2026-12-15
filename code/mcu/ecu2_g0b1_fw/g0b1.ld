/* g0b1.ld — STM32G0B1CB (WeAct USB2CANFD V1): 128 KB de flash, 144 KB de RAM em 0x20000000.
 * A pilha ocupa TODA a RAM que sobra depois de .data/.bss (cresce do topo para baixo): os caminhos de
 * assinatura do ML-DSA-87 e do Falcon-1024 colocam dezenas de KB de temporários na pilha.
 * ASSERT: o link falha se a pilha restante for menor que __min_stack (definido pelo build.ps1 com --defsym).
 * RAM contígua de 144 KB [VERIFICAR no RM0444/datasheet: 128 KB com paridade + 16 KB sem]. */
MEMORY
{
  FLASH (rx)  : ORIGIN = 0x08000000, LENGTH = 128K
  RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 144K
}
_estack = ORIGIN(RAM) + LENGTH(RAM);
PROVIDE(__min_stack = 0x1000);
SECTIONS
{
  .isr_vector : { KEEP(*(.isr_vector)) } > FLASH
  .text : { *(.text*) *(.rodata*) . = ALIGN(4); } > FLASH
  .ARM.exidx : { *(.ARM.exidx*) } > FLASH
  _sidata = LOADADDR(.data);
  .data : { _sdata = .; *(.data*) . = ALIGN(4); _edata = .; } > RAM AT > FLASH
  .bss (NOLOAD) : { _sbss = .; *(.bss*) *(COMMON) . = ALIGN(8); _ebss = .; } > RAM
  ASSERT((_estack - _ebss) >= __min_stack, "pilha restante menor que __min_stack: RAM insuficiente")
}
