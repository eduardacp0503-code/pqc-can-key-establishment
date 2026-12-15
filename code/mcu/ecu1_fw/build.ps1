# build.ps1 — compila o firmware ECU1 (E2) para o STM32G431 do WeAct V2.
# Uma imagem por taxa de dados, com as combinações ML-KEM-512/768/1024 x {ML-DSA-44/65/87, Falcon-512/1024 (06/12)}.
# Cada esquema do pqm4 é ligado à parte (ld -r) e tem os símbolos globais escondidos, exceto a API,
# que é renomeada (crypto_kem_enc -> mlkem<N>_enc; crypto_sign_verify_ctx -> mldsa<N>_verify);
# assim os seis esquemas convivem na mesma imagem sem conflito de nomes.
# Uso: .\build.ps1 [-Data 2|5] [-All]   (-All = as duas taxas)
# Saída: build\ecu1_multi_d<Data>M.{elf,hex,bin,map}
# -V2 (14/12/2026): main_v2.c + ..\..\pqcan_v2.c (protocolo v2, pqcan.py); saída com sufixo _v2. Sem -V2, nada muda.
param([int]$Data = 5, [switch]$All, [switch]$Slow, [ValidateSet('mbed','uecc')][string]$Ecc = 'mbed', [switch]$V2)   # -Ecc uecc: micro-ecc v2.1 (06/12)   # -Slow: verify/encaps a 20 MHz, 0 WS (06/12)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$pq = Join-Path $here '..\third_party\pqm4' | Resolve-Path
$tc = Get-ChildItem "$env:LOCALAPPDATA\pqc-tools" -Directory | Where-Object Name -like 'arm-gnu-toolchain*' | Select-Object -First 1
$env:Path = "$($tc.FullName)\bin;$env:Path"
$cpu = '-mcpu=cortex-m4', '-mthumb', '-mfloat-abi=hard', '-mfpu=fpv4-sp-d16'
$cf = $cpu + '-O2', '-ffunction-sections', '-fdata-sections', '-Wall', '-Wno-unused-function'
$out = Join-Path $here 'build'; New-Item -ItemType Directory -Force $out | Out-Null

function Compile($src, $obj, $extra) {
    $e = & arm-none-eabi-gcc @cf @extra -c $src -o $obj 2>&1
    if ($LASTEXITCODE) { $e | Select-Object -First 5; throw "falhou: $src" }
}

# esquema -> objeto único com só a API renomeada visível
function Build-Scheme($dir, $api, $newname, $chkdefs, $o) {
    $objs = @()
    foreach ($f in Get-ChildItem $dir -File | Where-Object { $_.Extension -in '.c', '.S', '.s' }) {
        $ob = "$o\$newname`_$($f.BaseName).o"
        Compile $f.FullName $ob ("-I$dir", "-I$pq\common", "-I$pq\mupq\common"); $objs += $ob
    }
    Compile "$here\sizes_check.c" "$o\chk_$newname.o" ($chkdefs + "-I$dir")
    $part = "$o\$newname.part.o"
    & arm-none-eabi-ld -r @objs -o $part; if ($LASTEXITCODE) { throw "ld -r falhou: $newname" }
    & arm-none-eabi-objcopy --redefine-sym "$api=$newname" --keep-global-symbol=$newname $part
    if ($LASTEXITCODE) { throw "objcopy falhou: $newname" }
    return $part
}

function Build-Multi([int]$R) {
    $name = "ecu1_multi_d${R}M"; if ($Slow) { $name += "_slow20" }; if ($Ecc -eq 'uecc') { $name += "_uecc" }; if ($V2) { $name += "_v2" }
    $mdefs = @("-DDATA_MBPS=$R"); if ($Slow) { $mdefs += "-DSLOW_CRYPTO_20MHZ" }
    $o = Join-Path $out "obj_$name"; New-Item -ItemType Directory -Force $o | Out-Null
    $objs = @()
    $mainc = if ($V2) { 'main_v2.c' } else { 'main.c' }
    $v2inc = Join-Path $here '..\..' | Resolve-Path
    foreach ($f in $mainc, 'startup.c') {
        $ob = "$o\$($f -replace '\.c$','.o')"; Compile "$here\$f" $ob ($mdefs + "-I$v2inc"); $objs += $ob }
    if ($V2) { $ob = "$o\pqcan_v2.o"; Compile "$v2inc\pqcan_v2.c" $ob @("-I$v2inc"); $objs += $ob }
    foreach ($f in "$pq\mupq\common\fips202.c", "$pq\common\keccakf1600.S") {
        $ob = "$o\common_$([IO.Path]::GetFileName($f) -replace '\.','_').o"; Compile $f $ob ("-I$pq\common", "-I$pq\mupq\common"); $objs += $ob }
    foreach ($k in @(@(512, 2), @(768, 3), @(1024, 4))) {
        $objs += Build-Scheme "$pq\crypto_kem\ml-kem-$($k[0])\m4fstack" 'crypto_kem_enc' "mlkem$($k[0])_enc" @("-DCHECK_KEM", "-DKEM_K=$($k[1])") $o }
    foreach ($d in 44, 65, 87) {
        $objs += Build-Scheme "$pq\crypto_sign\ml-dsa-$d\m4fstack" 'crypto_sign_verify_ctx' "mldsa${d}_verify" @("-DCHECK_DSA", "-DDSA=$d") $o }
    # 06/12: Falcon-512/1024 do PQClean (clean), o mesmo código do liboqs na Variscite (E1)
    foreach ($f in 512, 1024) {
        $objs += Build-Scheme "$pq\mupq\pqclean\crypto_sign\falcon-$f\clean" "PQCLEAN_FALCON${f}_CLEAN_crypto_sign_verify" "falcon${f}_verify" @("-DCHECK_FALCON", "-DFALCON=$f") $o }
    # 06/12: mbedTLS 3.6.8 (só ECP/ECDSA/ECDH/SHA-2; config mínimo em mbedtls_cfg\) + ecc_mcu.c
    $mb = Join-Path $here '..\third_party\mbedtls' | Resolve-Path
    $mbinc = @("-I$here\mbedtls_cfg", "-I$mb\include", "-I$mb\library")
    foreach ($f in 'bignum.c', 'bignum_core.c', 'ecp.c', 'ecp_curves.c', 'ecdsa.c', 'ecdh.c', 'asn1parse.c', 'asn1write.c',
                   'sha256.c', 'sha512.c', 'platform.c', 'platform_util.c', 'memory_buffer_alloc.c', 'constant_time.c') {
        $ob = "$o\mbed_$($f -replace '\.c$','.o')"; Compile "$mb\library\$f" $ob $mbinc; $objs += $ob }
    if ($Ecc -eq 'uecc') {
        $ue = Join-Path $here '..\third_party\micro-ecc' | Resolve-Path
        $uedefs = @("-I$ue", '-DuECC_SUPPORTS_secp160r1=0', '-DuECC_SUPPORTS_secp192r1=0', '-DuECC_SUPPORTS_secp224r1=0',
                    '-DuECC_SUPPORTS_secp256k1=0', '-DuECC_SUPPORTS_secp384r1=1', '-DuECC_OPTIMIZATION_LEVEL=4')
        $ob = "$o\uECC.o"; Compile "$ue\uECC.c" $ob $uedefs; $objs += $ob
        $ob = "$o\ecc_uecc.o"; Compile "$here\ecc_uecc.c" $ob ($mbinc + $uedefs); $objs += $ob
    } else { $ob = "$o\ecc_mcu.o"; Compile "$here\ecc_mcu.c" $ob $mbinc; $objs += $ob }
    $elf = "$out\$name.elf"
    $e = & arm-none-eabi-gcc @cpu -nostartfiles -T "$here\g431.ld" --specs=nano.specs --specs=nosys.specs `
        "-Wl,--gc-sections,-Map=$out\$name.map" @objs -o $elf 2>&1
    if ($LASTEXITCODE) { $e | Where-Object { $_ -match 'error|overflow|undefined|multiple' } | Select-Object -First 8; throw "link falhou: $name" }
    & arm-none-eabi-objcopy -O ihex $elf "$out\$name.hex"
    & arm-none-eabi-objcopy -O binary $elf "$out\$name.bin"
    $sz = (& arm-none-eabi-size $elf | Select-Object -Last 1) -split '\s+' | Where-Object { $_ }
    # o 'size' conta a reserva de pilha de 8 KB na CCM (.stack_guard) como bss: descontada aqui
    "{0,-22} flash {1,6} B de 128 KB   ram(.data+.bss) {2,6} B de 22 KB   pilha 8 KB na CCM" -f $name, ([int]$sz[0] + [int]$sz[1]), ([int]$sz[1] + [int]$sz[2] - 8192)
    Remove-Item $o -Recurse -Force
}

if ($All) { foreach ($R in 2, 5) { Build-Multi $R } } else { Build-Multi $Data }
