# la3_campanha.ps1 - analisador logico: handshakes COM e SEM trafego de fundo HCRL (V1, bg_fw), 06/12/2026.
# Objetivo: separar, no fio, o atraso de barramento (frames do fundo intercalados no handshake) do atraso de host.
# Ligacao: CH1 (D1) no CANH, GND no CANL. Barramento 1/5 Mbit/s ja configurado (bus.sh 5000000).
# Uso: powershell -File la3_campanha.ps1 -OutDir <pasta> [-Trials 200] [-CaptureMs 10000]
param([string]$OutDir, [int]$Trials = 200, [string]$Port = 'COM12', [int]$CaptureMs = 10000,
      [string[]]$Only = @(), [string]$Dump = 'la3.csv', [string]$Rate = '24m')   # -Only 'on:ML-KEM-512:ML-DSA-65' refaz só essas
$ErrorActionPreference = 'Continue'
$sigrok = 'C:\Program Files\sigrok\sigrok-cli\sigrok-cli.exe'
New-Item -ItemType Directory -Force $OutDir | Out-Null
$COMBOS = @(@('ML-KEM-512','ECDSA-P384'), @('ML-KEM-1024','Falcon-1024'), @('ML-KEM-512','ML-DSA-65'), @('ML-KEM-768','ECDSA-P384'))

function Send-Board([string]$cmd, [int]$waitS) {
    $p = New-Object System.IO.Ports.SerialPort $Port,115200,None,8,One
    $p.Open(); Start-Sleep -Milliseconds 150; $p.ReadExisting() | Out-Null
    $p.Write("$cmd`n"); $sb = New-Object System.Text.StringBuilder
    $end = (Get-Date).AddSeconds($waitS)
    while ((Get-Date) -lt $end) { Start-Sleep -Milliseconds 200; [void]$sb.Append($p.ReadExisting())
        if ($sb.ToString() -match 'LA_READY rc=\d') { break } }
    $p.Close(); $sb.ToString()
}

Send-Board "cansend can0 7F0#0064; /root/pqc-handshake/isolate.sh > /dev/null 2>&1; echo LA_''READY rc=0" 15 | Out-Null
foreach ($bg in 'off', 'on') {
    foreach ($c in $COMBOS) {
        $kem = $c[0]; $sig = $c[1]
        if ($Only.Count -and -not ($Only -contains "${bg}:${kem}:${sig}")) { continue }
        $tag = "la3_bg${bg}_fd_1_5"
        $name = "${tag}__${kem}__${sig}"
        $vcd = Join-Path $OutDir "$name.vcd"
        for ($try = 1; $try -le 5; $try++) {   # o clone fx2lafw às vezes aborta a captura em ~1,5 s: repete
            if ($bg -eq 'on') { Send-Board "cansend can0 7F0#0164; echo LA_''READY rc=0" 5 | Out-Null }
            $job = Start-Job { & $using:sigrok --driver fx2lafw --config samplerate=$using:Rate --time $using:CaptureMs --channels D1 -O vcd -o $using:vcd 2>&1 }
            Start-Sleep -Milliseconds 800
            $o = Send-Board ("cd /root/pqc-handshake; ./handshake_matrix_v3 $kem $sig $Trials --iface-ecu1 can0 --iface-ecu2 can1 " +
                             "--warmup all --cpu-ecu1 0 --cpu-ecu2 1 --dump /root/fase1/$Dump --tag $tag > /dev/null 2>&1; echo LA_''READY rc=`$?") 30
            Wait-Job $job -Timeout 90 | Out-Null; Remove-Job $job -Force
            if ($bg -eq 'on') { Send-Board "cansend can0 7F0#0064; echo LA_''READY rc=0" 5 | Out-Null }
            $full = Select-String -Path $vcd -Pattern 'FRAME-END' -SimpleMatch -Quiet
            if ($full) { break }
            "  tentativa $try de $name truncada, repetindo"
        }
        $rc = if ($o -match 'LA_READY rc=(\d+)') { $Matches[1] } else { 'timeout' }
        "$(Get-Date -Format HH:mm:ss) $name rc=$rc $((Get-Item $vcd -ErrorAction SilentlyContinue).Length) B"
    }
}
Send-Board "/root/pqc-handshake/isolate.sh --restore > /dev/null 2>&1; /root/cnt.sh; echo LA_''READY rc=0" 15
"LA3 CAMPANHA DONE $(Get-Date -Format s)"
