# build.ps1 — compila o firmware ECU2 (E3) para o STM32G0B1 do WeAct USB2CANFD V1 (Cortex-M0+).
# Uso: .\build.ps1 -Set mldsa|falcon|ecc [-Data 2|5] [-Opt O2|Os]    (-Set all = as tres imagens)
#   mldsa : ML-KEM-512/768/1024 + ML-DSA-44/65/87
#   falcon: ML-KEM-512/768/1024 + Falcon-512/1024
#   ecc   : ML-KEM-512/768/1024 + ECDH-P256 + ECDSA-P256/P384 (mbedTLS, config minimo em mbedtls_cfg\)
# Os esquemas do PQClean ja tem simbolos prefixados por esquema (PQCLEAN_MLDSA44_CLEAN_...), entao sao
# ligados direto, sem o ld -r da ECU1. Keccak: mupq\common\fips202.c + keccakf1600.c (C, nao o assembly M4).
# Saida: build\ecu2_g0b1_<set>.{elf,hex,bin,map}; .su (-fstack-usage) em build\su_<set>\.
param([ValidateSet('mldsa','falcon','ecc','all')][string]$Set = 'mldsa', [int]$Data = 5, [string]$Opt = '',
      [ValidateSet('mbed','uecc')][string]$Ecc = 'mbed', [switch]$V2)   # -V2 (14/12/2026): main_v2.c + ..\..\pqcan_v2.c, saida <nome>[_<Opt>]_v2   # -Ecc uecc (14/12): ECDSA/ECDH com micro-ecc v2.1, como a ECU1
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$pq = Join-Path $here '..\third_party\pqm4' | Resolve-Path
$pc = "$pq\mupq\pqclean"
$tc = Get-ChildItem "$env:LOCALAPPDATA\pqc-tools" -Directory | Where-Object Name -like 'arm-gnu-toolchain*' | Select-Object -First 1
$env:Path = "$($tc.FullName)\bin;$env:Path"
$cpu = '-mcpu=cortex-m0plus', '-mthumb'
$script:optGiven = $PSBoundParameters.ContainsKey('Opt')
$cf0 = '-ffunction-sections', '-fdata-sections', '-Wall', '-Wno-unused-function', '-fstack-usage'
$out = Join-Path $here 'build'; New-Item -ItemType Directory -Force $out | Out-Null
$min_stack = @{ mldsa = 0x1D000; falcon = 0x17000; ecc = 0x2000 }   # pilha minima exigida no link (ver README)

function Build-One([string]$set) {
    $name = "ecu2_g0b1_$set"; if ($set -eq 'ecc' -and $Ecc -eq 'uecc') { $name += "_uecc" }
    if ($V2) { if ($Opt) { $name += "_$Opt" }; $name += "_v2" }
    # O2 por padrao (como a ECU1); o Falcon (fpr emulado + keygen) so cabe nos 128 KB com Os
    $optset = if ($Opt) { $Opt } elseif ($set -eq 'falcon') { 'Os' } else { 'O2' }
    $cf = $cpu + "-$optset" + $cf0
    $o = Join-Path $out "obj_$set"; if (Test-Path $o) { Remove-Item $o -Recurse -Force }; New-Item -ItemType Directory -Force $o | Out-Null
    $inc = "-I$pq\mupq\common"
    $defs = @("-DDATA_MBPS=$Data", ("-DHAVE_" + $set.ToUpper()))
    $script:objs = @()
    function Cc($src, $extra) {
        $ob = "$o\" + ([IO.Path]::GetFileNameWithoutExtension($src)) + "_" + ($script:objs.Count) + ".o"
        $e = & arm-none-eabi-gcc @cf @extra -c $src -o $ob 2>&1
        if ($LASTEXITCODE) { $e | Select-Object -First 8; throw "falhou: $src" }
        if ($e) { $e | ForEach-Object { "  aviso: $_" } | Select-Object -First 6 }
        $script:objs += $ob
    }
    $mainc = if ($V2) { 'main_v2.c' } else { 'main.c' }
    $v2inc = Join-Path $here '..\..' | Resolve-Path
    foreach ($f in $mainc, 'startup.c') { Cc "$here\$f" (@($inc, "-I$v2inc") + $defs) }
    if ($V2) { Cc "$v2inc\pqcan_v2.c" @("-I$v2inc") }
    foreach ($f in "$pq\mupq\common\fips202.c", "$pq\mupq\common\keccakf1600.c") { Cc $f @($inc) }
    function Scheme($dir) { foreach ($f in Get-ChildItem $dir -Filter *.c) { Cc $f.FullName (@("-I$dir") + $inc) } }
    foreach ($n in 512, 768, 1024) { Scheme "$pc\crypto_kem\ml-kem-$n\clean" }
    if ($set -eq 'mldsa')  { foreach ($n in 44, 65, 87) { Scheme "$pc\crypto_sign\ml-dsa-$n\clean" } }
    if ($set -eq 'falcon') { foreach ($n in 512, 1024) { Scheme "$pc\crypto_sign\falcon-$n\clean" } }
    if ($set -eq 'ecc') {
        $mb = Join-Path $here '..\third_party\mbedtls' | Resolve-Path
        $mbinc = @("-I$here\mbedtls_cfg", "-I$mb\include", "-I$mb\library")
        foreach ($f in 'bignum.c', 'bignum_core.c', 'ecp.c', 'ecp_curves.c', 'ecdsa.c', 'ecdh.c', 'asn1parse.c', 'asn1write.c',
                       'sha256.c', 'sha512.c', 'platform.c', 'platform_util.c', 'memory_buffer_alloc.c', 'constant_time.c') {
            Cc "$mb\library\$f" $mbinc }
        if ($Ecc -eq 'uecc') {
            $ue = Join-Path $here '..\third_party\micro-ecc' | Resolve-Path
            $uedefs = @("-I$ue", '-DuECC_SUPPORTS_secp160r1=0', '-DuECC_SUPPORTS_secp192r1=0', '-DuECC_SUPPORTS_secp224r1=0',
                        '-DuECC_SUPPORTS_secp256k1=0', '-DuECC_SUPPORTS_secp384r1=1', '-DuECC_OPTIMIZATION_LEVEL=4')
            Cc "$ue\uECC.c" $uedefs
            Cc "$here\ecc_uecc.c" ($mbinc + $uedefs)
        } else { Cc "$here\ecc_mcu.c" $mbinc }
    }
    $elf = "$out\$name.elf"
    $e = & arm-none-eabi-gcc @cpu -nostartfiles -T "$here\g0b1.ld" --specs=nano.specs --specs=nosys.specs `
        "-Wl,--gc-sections,-Map=$out\$name.map,--defsym=__min_stack=$($min_stack[$set])" @($script:objs) -o $elf 2>&1
    if ($LASTEXITCODE) { $e | Where-Object { $_ -match 'error|overflow|undefined|multiple|pilha' } | Select-Object -First 10; throw "link falhou: $name" }
    & arm-none-eabi-objcopy -O ihex $elf "$out\$name.hex"
    & arm-none-eabi-objcopy -O binary $elf "$out\$name.bin"
    $sz = (& arm-none-eabi-size $elf | Select-Object -Last 1) -split '\s+' | Where-Object { $_ }
    $flash = [int]$sz[0] + [int]$sz[1]; $ram = [int]$sz[1] + [int]$sz[2]
    $stk = 147456 - $ram
    "{0,-18} flash {1,7} B de 131072 ({2:N1}%)   ram(.data+.bss) {3,7} B   pilha disponivel {4,7} B (minimo exigido {5})" -f `
        $name, $flash, (100.0 * $flash / 131072), $ram, $stk, $min_stack[$set]
    # estimativa de pilha por funcao (.su): maiores quadros
    $su = "$out\su_$set"; New-Item -ItemType Directory -Force $su | Out-Null
    Get-ChildItem $o -Filter *.su -ErrorAction SilentlyContinue | Move-Item -Destination $su -Force
    Get-ChildItem $o -Filter *.su -ErrorAction SilentlyContinue | Out-Null
    Remove-Item $o -Recurse -Force
}

if ($Set -eq 'all') { foreach ($s in 'mldsa', 'falcon', 'ecc') { Build-One $s } } else { Build-One $Set }
