# build.ps1 — compila o gerador de tráfego de fundo (WeAct V1, STM32G0B1). Uso: .\build.ps1 [-Data 2|5] [-All]
param([int]$Data = 5, [switch]$All)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$tc = Get-ChildItem "$env:LOCALAPPDATA\pqc-tools" -Directory | Where-Object Name -like 'arm-gnu-toolchain*' | Select-Object -First 1
$env:Path = "$($tc.FullName)\bin;$env:Path"
$out = Join-Path $here 'build'; New-Item -ItemType Directory -Force $out | Out-Null
$cf = '-mcpu=cortex-m0plus', '-mthumb', '-Os', '-ffunction-sections', '-fdata-sections', '-Wall'
function One([int]$R) {
    $name = "bg_hcrl_v1_d${R}M"
    $e = & arm-none-eabi-gcc @cf "-DDATA_MBPS=$R" -nostartfiles -T "$here\g0b1.ld" --specs=nano.specs --specs=nosys.specs `
        "-Wl,--gc-sections,-Map=$out\$name.map" "$here\main.c" "$here\startup.c" -o "$out\$name.elf" 2>&1
    if ($LASTEXITCODE) { $e | Select-Object -First 10; throw "falhou: $name" }
    & arm-none-eabi-objcopy -O ihex "$out\$name.elf" "$out\$name.hex"
    $sz = (& arm-none-eabi-size "$out\$name.elf" | Select-Object -Last 1) -split '\s+' | Where-Object { $_ }
    "{0,-20} flash {1,6} B   ram {2,6} B" -f $name, ([int]$sz[0] + [int]$sz[1]), ([int]$sz[1] + [int]$sz[2])
}
if ($All) { One 2; One 5 } else { One $Data }
