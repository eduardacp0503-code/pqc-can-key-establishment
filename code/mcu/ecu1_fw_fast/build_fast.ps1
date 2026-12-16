# build_fast.ps1 -- variante "rapida" do firmware ECU1 (E2) para o STM32G431. 15/12/2026.
# NAO altera ..\ecu1_fw (firmware medido): le main.c, startup.c, ecc_*.c, g431.h, sizes_check.c de la, gera
# copias derivadas em build_fast\gen\ e escreve tudo em build_fast\ (pasta propria).
# Diferencas em relacao a ..\ecu1_fw\build.ps1 (que continua sendo a referencia do E2 medido):
#   -DsaFast 44          niveis de ML-DSA compilados como m4f (pqm4 "speed"; a medida original usou m4fstack em todos). Os demais
#        niveis ficam m4fstack: o verify m4f precisa de pilha de 8,9 / 9,9 / 12,1 KB (ML-DSA-44/65/87, benchmarks.md) e o 87 nao cabe no G431.
#        Com algum nivel m4f a pilha vai para a SRAM1/2 (-StackKB, padrao 12) em vez da CCM (10 KB, so 8 KB de folga).
#   -Kem  m4fspeed|m4fstack  ML-KEM: padrao m4fspeed (a medida original usou m4fstack)
#   -Opt  O3|O2          padrao O3 (a medida original usou -O2)
#   -Kems/-Dsas/-Falcons escolhem quais esquemas entram na imagem (os demais viram stubs que devolvem -1),
#        para caber nos 128 KB e deixar RAM/CCM para a pilha do m4f. Nome da imagem leva o subconjunto.
#   -CcmFiles nomes (sem extensao) de arquivos .S/.s a executar da CCM SRAM (0 wait state), copiados na inicializacao;
#             ex.: keccakf1600 (8096 B; o hash e ~75% dos ciclos de ML-KEM-512 e ~77% do verify ML-DSA-44 m4f, pqm4 benchmarks.md).
#             Com codigo na CCM a pilha vai para a SRAM1/2 (-StackKB, padrao 10). So cabe com -SlimRam (padrao).
#   -NoSlim   mantem os buffers estaticos do main.c original (dimensionados para ML-DSA-87); sem isso, os buffers
#             (sigw, sig_pk, ecc_heap/spk_buf) sao reduzidos ao maior esquema de assinatura da imagem. So com -Ecc uecc.
#   -CcmWhole lista de objetos de esquema inteiros a executar da CCM (ex.: falcon512_verify,mlkem512_enc), so se couber.
#   -NoCache  desliga prefetch/ICACHE/DCACHE (ablacao do efeito da ART; o padrao da medida original e ligado).
#   -Ecc uecc|mbed       padrao uecc (como o E2 medido com micro-ecc, nivel 4)
#   -CcmLenK  so para experimentos de tamanho (padrao 10 = o real do G431CB; maior que 10 NAO roda no chip)
# Saida: build_fast\ecu1_fast_<kem>_<dsa>_<opt>[_ccm][_nocache]_<kems>-<dsas>-<falcons>_d<Data>M.{elf,hex,bin,map}
param([int]$Data = 5,
      [int[]]$DsaFast = @(44),
      [ValidateSet('m4fspeed','m4fstack')][string]$Kem = 'm4fspeed',
      [ValidateSet('O3','O2','Os')][string]$Opt = 'O3',
      [int[]]$Kems = @(512,768,1024), [int[]]$Dsas = @(44), [int[]]$Falcons = @(512),
      [string[]]$CcmFiles = @(), [switch]$NoSlim, [string[]]$CcmWhole = @(), [int]$StackKB = 0, [switch]$StackRam, [int]$CcmLenK = 10, [switch]$NoCache, [switch]$NoEcc,
      [ValidateSet('mbed','uecc')][string]$Ecc = 'uecc')
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$orig = Join-Path $here '..\ecu1_fw' | Resolve-Path
$pq = Join-Path $here '..\third_party\pqm4' | Resolve-Path
$tc = Get-ChildItem "$env:LOCALAPPDATA\pqc-tools" -Directory | Where-Object Name -like 'arm-gnu-toolchain*' | Select-Object -First 1
$env:Path = "$($tc.FullName)\bin;$env:Path"
$cpu = '-mcpu=cortex-m4', '-mthumb', '-mfloat-abi=hard', '-mfpu=fpv4-sp-d16'
$cf = $cpu + "-$Opt", '-ffunction-sections', '-fdata-sections', '-Wall', '-Wno-unused-function'
$out = Join-Path $here 'build_fast'; $gen = Join-Path $out 'gen'
New-Item -ItemType Directory -Force $out, $gen | Out-Null

function Compile($src, $obj, $extra) {
    $e = & arm-none-eabi-gcc @cf @extra -c $src -o $obj 2>&1
    if ($LASTEXITCODE) { $e | Select-Object -First 8; throw "falhou: $src" }
}
$ccmObjs = 0
function Build-Scheme($dir, $api, $newname, $chkdefs, $o) {
    $objs = @()
    foreach ($f in Get-ChildItem $dir -File | Where-Object { $_.Extension -in '.c', '.S', '.s' }) {
        $ob = "$o\$newname`_$($f.BaseName)$($f.Extension.Substring(1)).o"
        Compile $f.FullName $ob ("-I$dir", "-I$pq\common", "-I$pq\mupq\common")
        if ($CcmFiles -contains $f.BaseName -and $f.Extension -in '.S', '.s') {          # assembly -> secao .ccmtext (vai para a CCM)
            & arm-none-eabi-objcopy --rename-section .text=.ccmtext $ob; if ($LASTEXITCODE) { throw "objcopy: $ob" }
        }
        $objs += $ob
    }
    Compile "$orig\sizes_check.c" "$o\chk_$newname.o" ($chkdefs + "-I$dir")
    $part = "$o\$newname.part.o"
    & arm-none-eabi-ld -r @objs -o $part; if ($LASTEXITCODE) { throw "ld -r falhou: $newname" }
    & arm-none-eabi-objcopy --redefine-sym "$api=$newname" --keep-global-symbol=$newname $part
    if ($LASTEXITCODE) { throw "objcopy falhou: $newname" }
    return $part
}

$dsaTag = if ($DsaFast) { 'dsaf' + (($DsaFast | ? { $Dsas -contains $_ }) -join '.') } else { 'dsastack' }
$tag = "${Kem}_${dsaTag}_${Opt}"; if ($CcmFiles) { $tag += '_ccm' + ($CcmFiles -join '+') }; if ($CcmWhole) { $tag += '_ccmw' }; if ($NoCache) { $tag += '_nocache' }
if ($Ecc -eq 'mbed') { $tag += '_mbed' }; if ($NoEcc) { $tag += '_noecc' }
$tag += "_k$($Kems -join '.')-d$($Dsas -join '.')-f$($Falcons -join '.')"
$name = "ecu1_fast_${tag}_d${Data}M"
$o = Join-Path $out "obj_$name"; New-Item -ItemType Directory -Force $o | Out-Null
$mdefs = @("-DDATA_MBPS=$Data")

# ---- fontes derivadas (o original nao e tocado) ----
$m = [IO.File]::ReadAllText("$orig\main.c", [Text.Encoding]::UTF8)
$acr = 'FLASH_ACR = (FLASH_ACR & ~0xFu) | 4u | (1u << 8) | (1u << 9) | (1u << 10);'
if (-not $m.Contains($acr)) { throw 'main.c mudou: linha FLASH_ACR nao encontrada' }
$bits = if ($NoCache) { '0u' } else { '(1u << 8) | (1u << 9) | (1u << 10)' }
$m = $m.Replace($acr, "FLASH_ACR = (FLASH_ACR & ~0xFu) | 4u | $bits;   /* build_fast */")
$ec = [IO.File]::ReadAllText("$orig\ecc_uecc.c", [Text.Encoding]::UTF8)
$pkm = @{44=1312;65=1952;87=2592}; $sgm = @{44=2420;65=3309;87=4627}
$pkmax = (@($Dsas | % { $pkm[$_] }) + @($Falcons | % { @{512=897;1024=1793}[$_] }) + @(97)) | Measure-Object -Maximum | % Maximum
$sgmax = (@($Dsas | % { $sgm[$_] }) + @($Falcons | % { @{512=752;1024=1462}[$_] }) + @(104)) | Measure-Object -Maximum | % Maximum
$heap = [int]([math]::Ceiling((4 + $pkmax + 2) / 64) * 64) + 64
$slim = (-not $NoSlim) -and ($Ecc -eq 'uecc' -or $NoEcc)
if ($slim) {
    foreach ($r in @(@('#define DSA_PK_MAX 2592', "#define DSA_PK_MAX $pkmax"), @('#define SIG_WIRE_MAX (2 + 4627)', "#define SIG_WIRE_MAX (2 + $sgmax)"), @('<= 8704, "spk_buf', "<= $heap, `"spk_buf"))) {
        if (-not $m.Contains($r[0])) { throw "main.c mudou: $($r[0])" }; $m = $m.Replace($r[0], $r[1]) }
    if (-not $ec.Contains('ecc_heap[8704]')) { throw 'ecc_uecc.c mudou' }
    $ec = $ec.Replace('ecc_heap[8704]', "ecc_heap[$heap]")
}
[IO.File]::WriteAllText("$gen\main_fast.c", ($m -join "`n"), (New-Object Text.UTF8Encoding $false))
[IO.File]::WriteAllText("$gen\ecc_uecc_fast.c", ($ec -join "`n"), (New-Object Text.UTF8Encoding $false))
$s = [IO.File]::ReadAllText("$orig\startup.c", [Text.Encoding]::UTF8)
$s = $s.Replace('extern uint32_t _sidata,', 'extern uint32_t _sccm, _eccm, _siccm, _sidata,')
$s = $s.Replace('    uint32_t *s = &_sidata, *d = &_sdata;', "    { uint32_t *cs = &_siccm, *cd = &_sccm; while (cd < &_eccm) *cd++ = *cs++; }   /* build_fast: codigo na CCM */`r`n    uint32_t *s = &_sidata, *d = &_sdata;")
[IO.File]::WriteAllText("$gen\startup_fast.c", ($s -join "`n"), (New-Object Text.UTF8Encoding $false))

$objs = @()
foreach ($f in 'main_fast.c', 'startup_fast.c') { $ob = "$o\$($f -replace '\.c$','.o')"; Compile "$gen\$f" $ob ($mdefs + "-I$orig"); $objs += $ob }
foreach ($f in "$pq\mupq\common\fips202.c", "$pq\common\keccakf1600.S") {
    $ob = "$o\common_$([IO.Path]::GetFileName($f) -replace '\.','_').o"; Compile $f $ob ("-I$pq\common", "-I$pq\mupq\common")
    if ($CcmFiles -contains 'keccakf1600' -and $f.EndsWith('.S')) { & arm-none-eabi-objcopy --rename-section .text=.ccmtext $ob }
    $objs += $ob }
$stub = @("/* stubs gerados: esquemas fora desta imagem */", '#include <stddef.h>', '#include <stdint.h>')
foreach ($k in 512, 768, 1024) {
    if ($Kems -contains $k) { $kk = @{512=2;768=3;1024=4}[$k]
        $objs += Build-Scheme "$pq\crypto_kem\ml-kem-$k\$Kem" 'crypto_kem_enc' "mlkem${k}_enc" @("-DCHECK_KEM", "-DKEM_K=$kk") $o }
    else { $stub += "int mlkem${k}_enc(unsigned char *a, unsigned char *b, const unsigned char *c) { (void)a; (void)b; (void)c; return -1; }" } }
foreach ($d in 44, 65, 87) {
    if ($Dsas -contains $d) { $objs += Build-Scheme "$pq\crypto_sign\ml-dsa-$d\$(if ($DsaFast -contains $d) { 'm4f' } else { 'm4fstack' })" 'crypto_sign_verify_ctx' "mldsa${d}_verify" @("-DCHECK_DSA", "-DDSA=$d") $o }
    else { $stub += "int mldsa${d}_verify(const uint8_t *a, size_t b, const uint8_t *c, size_t d, const uint8_t *e, size_t f, const uint8_t *g) { (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g; return -1; }" } }
foreach ($f in 512, 1024) {
    if ($Falcons -contains $f) { $objs += Build-Scheme "$pq\mupq\pqclean\crypto_sign\falcon-$f\clean" "PQCLEAN_FALCON${f}_CLEAN_crypto_sign_verify" "falcon${f}_verify" @("-DCHECK_FALCON", "-DFALCON=$f") $o }
    else { $stub += "int falcon${f}_verify(const uint8_t *a, size_t b, const uint8_t *c, size_t d, const uint8_t *e) { (void)a;(void)b;(void)c;(void)d;(void)e; return -1; }" } }
# ECC (mbedTLS: so o que o ecc_mcu.c/ecc_uecc.c usa; uecc: micro-ecc nivel 4) -- como no build.ps1 original
$mb = Join-Path $here '..\third_party\mbedtls' | Resolve-Path
$mbinc = @("-I$orig\mbedtls_cfg", "-I$mb\include", "-I$mb\library")
if ($NoEcc) {
    $stub += 'void ecc_init(void) {}'
    $stub += 'int ecdh_p256_enc(unsigned char *a, unsigned char *b, const unsigned char *c) { (void)a;(void)b;(void)c; return -1; }'
    $stub += 'int ecdsa_p256_vrfy(const uint8_t *a, size_t b, const uint8_t *c, size_t d, const uint8_t *e, size_t f, const uint8_t *g) { (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g; return -1; }'
    $stub += 'int ecdsa_p384_vrfy(const uint8_t *a, size_t b, const uint8_t *c, size_t d, const uint8_t *e, size_t f, const uint8_t *g) { (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g; return -1; }'
    $stub += "unsigned char ecc_heap[$(if ($slim) { $heap } else { 8704 })] __attribute__((aligned(8)));"
} else {
    foreach ($f in 'bignum.c', 'bignum_core.c', 'ecp.c', 'ecp_curves.c', 'ecdsa.c', 'ecdh.c', 'asn1parse.c', 'asn1write.c',
                   'sha256.c', 'sha512.c', 'platform.c', 'platform_util.c', 'memory_buffer_alloc.c', 'constant_time.c') {
        $ob = "$o\mbed_$($f -replace '\.c$','.o')"; Compile "$mb\library\$f" $ob $mbinc; $objs += $ob }
    if ($Ecc -eq 'uecc') {
        $ue = Join-Path $here '..\third_party\micro-ecc' | Resolve-Path
        $uedefs = @("-I$ue", '-DuECC_SUPPORTS_secp160r1=0', '-DuECC_SUPPORTS_secp192r1=0', '-DuECC_SUPPORTS_secp224r1=0',
                    '-DuECC_SUPPORTS_secp256k1=0', '-DuECC_SUPPORTS_secp384r1=1', '-DuECC_OPTIMIZATION_LEVEL=4')
        $ob = "$o\uECC.o"; Compile "$ue\uECC.c" $ob $uedefs; $objs += $ob
        $ob = "$o\ecc_uecc.o"; Compile "$gen\ecc_uecc_fast.c" $ob ($mbinc + $uedefs); $objs += $ob
    } else { $ob = "$o\ecc_mcu.o"; Compile "$orig\ecc_mcu.c" $ob $mbinc; $objs += $ob }
}
[IO.File]::WriteAllText("$gen\stubs_$name.c", ($stub -join "`n"), (New-Object Text.UTF8Encoding $false))
$ob = "$o\stubs.o"; Compile "$gen\stubs_$name.c" $ob @(); $objs += $ob

# ---- linker script gerado ----
$pats = ($CcmWhole | ForEach-Object { "*$_.part.o(.text .text.* .rodata .rodata.*)" }) -join "`r`n    "
$ramStack = $StackRam -or $CcmFiles -or $CcmWhole -or ($DsaFast | ? { $Dsas -contains $_ })
$stackReg = if ($ramStack) { 'RAM' } else { 'CCM' }
if ($StackKB -eq 0) { $StackKB = if ($ramStack) { 12 } else { 10 } }
$ld = @"
/* gerado por build_fast.ps1 -- $name */
MEMORY { FLASH (rx) : ORIGIN = 0x08000000, LENGTH = 128K
         RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 22K
         CCM (rwx) : ORIGIN = 0x10000000, LENGTH = ${CcmLenK}K }
_estack = ORIGIN($stackReg) + LENGTH($stackReg);
SECTIONS
{
  .isr_vector : { KEEP(*(.isr_vector)) } > FLASH
  .ccmcode : ALIGN(4) { _sccm = .; *(.ccmtext .ccmtext.*)
    $pats
    . = ALIGN(4); _eccm = .; } > CCM AT > FLASH
  _siccm = LOADADDR(.ccmcode);
  .text : { *(.text*) *(.rodata*) . = ALIGN(4); } > FLASH
  .ARM.exidx : { *(.ARM.exidx*) } > FLASH
  _sidata = LOADADDR(.data);
  .data : { _sdata = .; *(.data*) . = ALIGN(4); _edata = .; } > RAM AT > FLASH
  .bss (NOLOAD) : { _sbss = .; *(.bss*) *(COMMON) . = ALIGN(4); _ebss = .; } > RAM
  .stack_guard (NOLOAD) : { . = . + ${StackKB}K; } > $stackReg
}
"@
[IO.File]::WriteAllText("$gen\g431_$name.ld", ($ld -join "`n"), (New-Object Text.UTF8Encoding $false))
$elf = "$out\$name.elf"
$e = & arm-none-eabi-gcc @cpu -nostartfiles -T "$gen\g431_$name.ld" --specs=nano.specs --specs=nosys.specs `
    "-Wl,--gc-sections,-Map=$out\$name.map" @objs -o $elf 2>&1
if ($LASTEXITCODE) { $e | Where-Object { $_ -match 'error|overflow|undefined|multiple|will not fit' } | Select-Object -First 12; throw "link falhou: $name" }
& arm-none-eabi-objcopy -O ihex $elf "$out\$name.hex"
& arm-none-eabi-objcopy -O binary $elf "$out\$name.bin"
$sz = (& arm-none-eabi-size -A $elf)
$g = { param($n) ($sz | Where-Object { $_ -match "^$n\s" } | ForEach-Object { [int](($_ -split '\s+')[1]) } | Measure-Object -Sum).Sum }
$text = & $g '.text'; $ccm = & $g '.ccmcode'; $dat = & $g '.data'; $bss = & $g '.bss'; $arm = & $g '.ARM.exidx'
"{0}`n  flash = .text {1} + ccmcode {2} + .data {3} + exidx {4} = {5} B de 131072   RAM(.data+.bss) {6} B de 22528   CCM(codigo) {7} B de 10240   pilha reservada {8} KB em {9}" -f `
    $name, $text, $ccm, $dat, $arm, ($text + $ccm + $dat + $arm), ($dat + $bss), $ccm, $StackKB, $stackReg
Remove-Item $o -Recurse -Force
