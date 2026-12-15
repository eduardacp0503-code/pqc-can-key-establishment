# la3c_campanha.ps1 - igual a la3_campanha.ps1, mas em BLOCOS curtos (06/12/2026).
# Motivo: o analisador (clone fx2lafw) passou a parar sozinho após ~32,6 M amostras (~1,36 s a 24 MHz):
# "Device only sent 32657408 samples". 20 handshakes cabem inteiros nessa janela (verificado: 1540/1540 frames).
# Cada condição = Chunks capturas de Trials handshakes. Grava .sr (nativo) e converte para .vcd depois.
# Uso: & la3c_campanha.ps1 -OutDir <pasta> [-Trials 20] [-Chunks 10]
param([string]$OutDir, [int]$Trials = 20, [int]$Chunks = 10, [string]$Port = 'COM12', [string]$Dump = 'la3c.csv')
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
    if ($bg -eq 'on') { Send-Board "cansend can0 7F0#0164; echo LA_''READY rc=0" 5 | Out-Null }
    foreach ($c in $COMBOS) {
        $kem = $c[0]; $sig = $c[1]; $tag = "la3_bg${bg}_fd_1_5"
        for ($k = 1; $k -le $Chunks; $k++) {
            $name = "{0}__{1}__{2}__c{3:D2}" -f $tag, $kem, $sig, $k
            $sr = Join-Path $OutDir "$name.sr"
            $job = Start-Job { & $using:sigrok --driver fx2lafw --config samplerate=24m --time 3000 --channels D1 -o $using:sr 2>&1 }
            Start-Sleep -Milliseconds 800
            $o = Send-Board ("cd /root/pqc-handshake; ./handshake_matrix_v3 $kem $sig $Trials --iface-ecu1 can0 --iface-ecu2 can1 " +
                             "--warmup all --cpu-ecu1 0 --cpu-ecu2 1 --dump /root/fase1/$Dump --tag $tag > /dev/null 2>&1; echo LA_''READY rc=`$?") 15
            Wait-Job $job -Timeout 30 | Out-Null; Remove-Job $job -Force
            & $sigrok -i $sr -O vcd -o ($sr -replace '\.sr$', '.vcd') 2>&1 | Out-Null
            $rc = if ($o -match 'LA_READY rc=(\d+)') { $Matches[1] } else { 'timeout' }
            "$(Get-Date -Format HH:mm:ss) $name rc=$rc"
        }
    }
    if ($bg -eq 'on') { Send-Board "cansend can0 7F0#0064; echo LA_''READY rc=0" 5 | Out-Null }
}
Send-Board "/root/pqc-handshake/isolate.sh --restore > /dev/null 2>&1; /root/cnt.sh; echo LA_''READY rc=0" 15
"LA3C CAMPANHA DONE $(Get-Date -Format s)"
