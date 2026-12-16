/* gerado por build_fast.ps1 -- ecu1_fast_m4fspeed_dsaf44_O3_ccmkeccakf1600_k512.768.1024-d44-f512.1024_d5M */
MEMORY { FLASH (rx) : ORIGIN = 0x08000000, LENGTH = 128K
         RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 22K
         CCM (rwx) : ORIGIN = 0x10000000, LENGTH = 10K }
_estack = ORIGIN(RAM) + LENGTH(RAM);
SECTIONS
{
  .isr_vector : { KEEP(*(.isr_vector)) } > FLASH
  .ccmcode : ALIGN(4) { _sccm = .; *(.ccmtext .ccmtext.*)
    
    . = ALIGN(4); _eccm = .; } > CCM AT > FLASH
  _siccm = LOADADDR(.ccmcode);
  .text : { *(.text*) *(.rodata*) . = ALIGN(4); } > FLASH
  .ARM.exidx : { *(.ARM.exidx*) } > FLASH
  _sidata = LOADADDR(.data);
  .data : { _sdata = .; *(.data*) . = ALIGN(4); _edata = .; } > RAM AT > FLASH
  .bss (NOLOAD) : { _sbss = .; *(.bss*) *(COMMON) . = ALIGN(4); _ebss = .; } > RAM
  .stack_guard (NOLOAD) : { . = . + 12K; } > RAM
}