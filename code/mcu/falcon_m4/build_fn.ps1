# build_fn.ps1 -- firmware com o Falcon-512 do pqm4 (FN-DSA provisional, assembly Cortex-M4) para a ECU1 (E2) e bench. 21/12/2026.
# SO COMPILA E LINKA (nao grava nada na placa). Segue o fluxo de ..\ecu1_fw_fast\build_fast.ps1 (mesmo toolchain
# arm-none-eabi-gcc 13.3.1 em %LOCALAPPDATA%\pqc-tools, mesmos flags -mcpu=cortex-m4 -mfpu=fpv4-sp-d16 -O3, mesma
# arquitetura de esquemas ligados com `ld -r` + `objcopy --keep-global-symbol`, mesmo linker script gerado, mesmo
# clock_init/FLASH_ACR de ..\ecu1_fw\main.c). NAO altera nada fora desta pasta; le ..\ecu1_fw e ..\third_party\pqm4.
#
# -Image  F1   handshake completo (ECU1 de verdade): igual a I2 (ML-KEM m4fspeed 512/768/1024, ML-DSA-44 m4f, Falcon-1024
#              PQClean, ECDH/ECDSA micro-ecc, tudo -O3, cache ligada, keccakf1600 do pqm4 na CCM) EXCETO que o
#              falcon512_verify agora e o FN-DSA do pqm4 em modo Falcon original (fndsa_orig_verify.c). A ECU2 (Variscite)
#              nao muda: continua assinando Falcon-512 do liboqs. A janela cronometrada e o protocolo sao os mesmos.
#         B1   microbenchmark (bench_main.c): verify PQClean (controle = o Falcon do I2) e FN-DSA(modo original) nos MESMOS
#              vetores, mesma configuracao de I2 (keccakf1600 do pqm4 na CCM; o keccak proprio do FN-DSA fica na flash).
#         B2   idem, mas o keccak do FN-DSA (sha3_cm4.s) vai para a CCM e o do pqm4 fica na flash (limite superior do FN-DSA).
# -Data   5|2  Mbit/s de dados do FDCAN (o E2 rapido usou 5)
# -Opt    O3|O2|Os (padrao O3, como I2)
# Saida: falcon_m4\build_fn\<nome>.{elf,hex,bin,map} e uma linha de tamanhos (arm-none-eabi-size).
param([ValidateSet('F1','B1','B2')][string]$Image = 'F1', [int]$Data = 5, [ValidateSet('O3','O2','Os')][string]$Opt = 'O3')
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$orig = Join-Path $here '..\ecu1_fw' | Resolve-Path
$pq = Join-Path $here '..\third_party\pqm4' | Resolve-Path
$fnd = "$pq\crypto_sign\fndsa_provisional-512\m4f"
$tc = Get-ChildItem "$env:LOCALAPPDATA\pqc-tools" -Directory | Where-Object Name -like 'arm-gnu-toolchain*' | Select-Object -First 1
$env:Path = "$($tc.FullName)\bin;$env:Path"
$cpu = '-mcpu=cortex-m4', '-mthumb', '-mfloat-abi=hard', '-mfpu=fpv4-sp-d16'
$cf = $cpu + "-$Opt", '-ffunction-sections', '-fdata-sections', '-Wall', '-Wno-unused-function'
$out = Join-Path $here 'build_fn'; $gen = Join-Path $out 'gen'
New-Item -ItemType Directory -Force $out, $gen | Out-Null
$bench = $Image -ne 'F1'
$fnCcm = $Image -eq 'B2'                      # keccak do FN-DSA na CCM
$pqCcm = $Image -ne 'B2'                      # keccakf1600 do pqm4 na CCM (como em I2)
$name = "ecu1_fn_${Image}_${Opt}_d${Data}M"
$o = Join-Path $out "obj_$name"; New-Item -ItemType Directory -Force $o | Out-Null

function Compile($src, $obj, $extra) {
    $e = & arm-none-eabi-gcc @cf @extra -c $src -o $obj 2>&1
    if ($LASTEXITCODE) { $e | Select-Object -First 12; throw "falhou: $src" }
}
function Link-Part($objs, $api, $newname) {
    $part = "$o\$newname.part.o"
    & arm-none-eabi-ld -r @objs -o $part; if ($LASTEXITCODE) { throw "ld -r falhou: $newname" }
    & arm-none-eabi-objcopy --redefine-sym "$api=$newname" --keep-global-symbol=$newname $part
    if ($LASTEXITCODE) { throw "objcopy falhou: $newname" }
    return $part
}
# esquema inteiro de uma pasta do pqm4/PQClean (como Build-Scheme do build_fast.ps1)
function Build-Scheme($dir, $api, $newname, $chkdefs) {
    $objs = @()
    foreach ($f in Get-ChildItem $dir -File | Where-Object { $_.Extension -in '.c', '.S', '.s' }) {
        $ob = "$o\$newname`_$($f.BaseName)$($f.Extension.Substring(1)).o"
        Compile $f.FullName $ob ("-I$dir", "-I$pq\common", "-I$pq\mupq\common"); $objs += $ob
    }
    Compile "$orig\sizes_check.c" "$o\chk_$newname.o" ($chkdefs + "-I$dir")
    return (Link-Part $objs $api $newname)
}
# FN-DSA m4f: so os arquivos que o verify precisa + o wrapper em modo Falcon original (kgen/sign nao entram)
function Build-FnDsa($newname) {
    $objs = @()
    foreach ($f in 'codec.c', 'codec_cm4.s', 'mq.c', 'mq_cm4.s', 'sha3.c', 'sha3_cm4.s', 'util.c') {
        $b = [IO.Path]::GetFileNameWithoutExtension($f); $x = [IO.Path]::GetExtension($f).Substring(1)
        $ob = "$o\fn_$b$x.o"; Compile "$fnd\$f" $ob @("-I$fnd")
        if ($fnCcm -and $f -eq 'sha3_cm4.s') { & arm-none-eabi-objcopy --rename-section .text=.ccmtext $ob; if ($LASTEXITCODE) { throw 'objcopy ccm' } }
        $objs += $ob
    }
    $ob = "$o\fn_orig_verify.o"; Compile "$here\fndsa_orig_verify.c" $ob @("-I$fnd"); $objs += $ob
    return (Link-Part $objs 'fndsa_orig_falcon512_verify' $newname)
}

$objs = @()
# ---- startup com copia da CCM (igual ao startup_fast.c do build_fast) ----
$s = [IO.File]::ReadAllText("$orig\startup.c", [Text.Encoding]::UTF8)
$s = $s.Replace('extern uint32_t _sidata,', 'extern uint32_t _sccm, _eccm, _siccm, _sidata,')
$s = $s.Replace('    uint32_t *s = &_sidata, *d = &_sdata;', "    { uint32_t *cs = &_siccm, *cd = &_sccm; while (cd < &_eccm) *cd++ = *cs++; }   /* codigo na CCM */`r`n    uint32_t *s = &_sidata, *d = &_sdata;")
if (-not $s.Contains('_siccm')) { throw 'startup.c mudou' }
[IO.File]::WriteAllText("$gen\startup_fn.c", ($s -join "`n"), (New-Object Text.UTF8Encoding $false))
$ob = "$o\startup_fn.o"; Compile "$gen\startup_fn.c" $ob @("-I$orig"); $objs += $ob

# ---- fips202 + keccak do pqm4 (usados pelo ML-KEM/ML-DSA/Falcon PQClean) ----
foreach ($f in "$pq\mupq\common\fips202.c", "$pq\common\keccakf1600.S") {
    $ob = "$o\common_$([IO.Path]::GetFileName($f) -replace '\.','_').o"; Compile $f $ob ("-I$pq\common", "-I$pq\mupq\common")
    if ($pqCcm -and $f.EndsWith('.S')) { & arm-none-eabi-objcopy --rename-section .text=.ccmtext $ob; if ($LASTEXITCODE) { throw 'objcopy ccm' } }
    $objs += $ob }

if ($bench) {
    $ob = "$o\bench_main.o"; Compile "$here\bench_main.c" $ob @("-I$orig", "-I$here", "-DDATA_MBPS=$Data", "-DBENCH_ID=$(if ($Image -eq 'B1') { 1 } else { 2 })"); $objs += $ob
    $objs += Build-Scheme "$pq\mupq\pqclean\crypto_sign\falcon-512\clean" 'PQCLEAN_FALCON512_CLEAN_crypto_sign_verify' 'pqclean512_verify' @('-DCHECK_FALCON', '-DFALCON=512')
    $objs += Build-FnDsa 'fnorig512_verify'
    $stack = 12
} else {
    # ---- F1: derivado de ..\ecu1_fw\main.c exatamente como o build_fast.ps1 faz para I2 ----
    $m = [IO.File]::ReadAllText("$orig\main.c", [Text.Encoding]::UTF8)
    $acr = 'FLASH_ACR = (FLASH_ACR & ~0xFu) | 4u | (1u << 8) | (1u << 9) | (1u << 10);'
    if (-not $m.Contains($acr)) { throw 'main.c mudou: linha FLASH_ACR nao encontrada' }
    $ec = [IO.File]::ReadAllText("$orig\ecc_uecc.c", [Text.Encoding]::UTF8)
    $pkmax = 1793; $sgmax = 2420                       # = maior pk/assinatura de {ML-DSA-44, Falcon-512, Falcon-1024, ECDSA}, como I2
    $heap = [int]([math]::Ceiling((4 + $pkmax + 2) / 64) * 64) + 64
    foreach ($r in @(@('#define DSA_PK_MAX 2592', "#define DSA_PK_MAX $pkmax"), @('#define SIG_WIRE_MAX (2 + 4627)', "#define SIG_WIRE_MAX (2 + $sgmax)"), @('<= 8704, "spk_buf', "<= $heap, `"spk_buf"))) {
        if (-not $m.Contains($r[0])) { throw "main.c mudou: $($r[0])" }; $m = $m.Replace($r[0], $r[1]) }
    if (-not $ec.Contains('ecc_heap[8704]')) { throw 'ecc_uecc.c mudou' }
    $ec = $ec.Replace('ecc_heap[8704]', "ecc_heap[$heap]")
    [IO.File]::WriteAllText("$gen\main_fn.c", ($m -join "`n"), (New-Object Text.UTF8Encoding $false))
    [IO.File]::WriteAllText("$gen\ecc_uecc_fn.c", ($ec -join "`n"), (New-Object Text.UTF8Encoding $false))
    $ob = "$o\main_fn.o"; Compile "$gen\main_fn.c" $ob @("-DDATA_MBPS=$Data", "-I$orig"); $objs += $ob
    foreach ($k in 512, 768, 1024) { $kk = @{512=2;768=3;1024=4}[$k]
        $objs += Build-Scheme "$pq\crypto_kem\ml-kem-$k\m4fspeed" 'crypto_kem_enc' "mlkem${k}_enc" @('-DCHECK_KEM', "-DKEM_K=$kk") }
    $objs += Build-Scheme "$pq\crypto_sign\ml-dsa-44\m4f" 'crypto_sign_verify_ctx' 'mldsa44_verify' @('-DCHECK_DSA', '-DDSA=44')
    $stub = @('#include <stddef.h>', '#include <stdint.h>')
    foreach ($d in 65, 87) { $stub += "int mldsa${d}_verify(const uint8_t *a, size_t b, const uint8_t *c, size_t d, const uint8_t *e, size_t f, const uint8_t *g) { (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g; return -1; }" }
    $objs += Build-FnDsa 'falcon512_verify'            # <- a unica diferenca de F1 para I2
    $objs += Build-Scheme "$pq\mupq\pqclean\crypto_sign\falcon-1024\clean" 'PQCLEAN_FALCON1024_CLEAN_crypto_sign_verify' 'falcon1024_verify' @('-DCHECK_FALCON', '-DFALCON=1024')
    $mb = Join-Path $here '..\third_party\mbedtls' | Resolve-Path
    $mbinc = @("-I$orig\mbedtls_cfg", "-I$mb\include", "-I$mb\library")
    foreach ($f in 'bignum.c', 'bignum_core.c', 'ecp.c', 'ecp_curves.c', 'ecdsa.c', 'ecdh.c', 'asn1parse.c', 'asn1write.c',
                   'sha256.c', 'sha512.c', 'platform.c', 'platform_util.c', 'memory_buffer_alloc.c', 'constant_time.c') {
        $ob = "$o\mbed_$($f -replace '\.c$','.o')"; Compile "$mb\library\$f" $ob $mbinc; $objs += $ob }
    $ue = Join-Path $here '..\third_party\micro-ecc' | Resolve-Path
    $uedefs = @("-I$ue", '-DuECC_SUPPORTS_secp160r1=0', '-DuECC_SUPPORTS_secp192r1=0', '-DuECC_SUPPORTS_secp224r1=0',
                '-DuECC_SUPPORTS_secp256k1=0', '-DuECC_SUPPORTS_secp384r1=1', '-DuECC_OPTIMIZATION_LEVEL=4')
    $ob = "$o\uECC.o"; Compile "$ue\uECC.c" $ob $uedefs; $objs += $ob
    $ob = "$o\ecc_uecc.o"; Compile "$gen\ecc_uecc_fn.c" $ob ($mbinc + $uedefs); $objs += $ob
    [IO.File]::WriteAllText("$gen\stubs_$name.c", ($stub -join "`n"), (New-Object Text.UTF8Encoding $false))
    $ob = "$o\stubs.o"; Compile "$gen\stubs_$name.c" $ob @(); $objs += $ob
    $stack = 12
}

# ---- linker script (igual ao do build_fast.ps1 com codigo na CCM: pilha na SRAM1/2) ----
$ld = @"
/* gerado por build_fn.ps1 -- $name */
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
  .stack_guard (NOLOAD) : { . = . + ${stack}K; } > RAM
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
"{0}`n  flash = .text {1} + ccmcode {2} + .data {3} + exidx {4} = {5} B de 131072   RAM(.data+.bss) {6} B de 22528   CCM(codigo) {7} B de 10240   pilha reservada {8} KB em RAM" -f `
    $name, $text, $ccm, $dat, $arm, ($text + $ccm + $dat + $arm), ($dat + $bss), $ccm, $stack
$sha = (Get-FileHash "$out\$name.hex" -Algorithm SHA256).Hash.Substring(0, 16)
"  SHA-256(hex) primeiros 16: $sha   arquivo: $out\$name.hex"
Remove-Item $o -Recurse -Force
