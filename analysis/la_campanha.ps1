# la_campanha.ps1 - captura no analisador logico (sigrok-cli, fx2lafw 24 MHz, canal D1 = CANH-CANL)
# cada combinacao do handshake_matrix_v3 rodando no barramento fisico (Variscite via console COM12).
# 30/11/2026. Uso: powershell -File la_campanha.ps1 -OutDir <pasta> [-Trials 20] [-Rates 2000000,5000000]
param([string]$OutDir, [int]$Trials = 20, [int[]]$Rates = @(2000000, 5000000), [string]$Port = 'COM12',
      [int]$CaptureMs = 6000)
$ErrorActionPreference = 'Continue'
$sigrok = 'C:\Program Files\sigrok\sigrok-cli\sigrok-cli.exe'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
New-Item -ItemType Directory -Force $OutDir | Out-Null
$KEMS = 'ML-KEM-512','ML-KEM-768','ML-KEM-1024','ECDH-P256'
$SIGS = 'ECDSA-P256','ECDSA-P384','ECDSA-P521','Falcon-512','Falcon-1024','ML-DSA-44','ML-DSA-65','ML-DSA-87'

function Send-Board([string]$cmd, [int]$waitS) {
    $p = New-Object System.IO.Ports.SerialPort $Port,115200,None,8,One
    $p.Open(); Start-Sleep -Milliseconds 150; $p.ReadExisting() | Out-Null
    $p.Write("$cmd`n"); $sb = New-Object System.Text.StringBuilder
    $end = (Get-Date).AddSeconds($waitS)
    while ((Get-Date) -lt $end) { Start-Sleep -Milliseconds 200; [void]$sb.Append($p.ReadExisting())
        if ($sb.ToString() -match 'LA_READY rc=\d') { break } }
    $p.Close(); $sb.ToString()
}

foreach ($rate in $Rates) {
    $tag = "la2_fd_1_$($rate / 1000000)"
    Send-Board "/root/bus.sh $rate; echo LA_''READY rc=0" 5 | Out-Null
    foreach ($kem in $KEMS) { foreach ($sig in $SIGS) {
        $name = "${tag}__${kem}__${sig}"
        $vcd = Join-Path $OutDir "$name.vcd"
        $job = Start-Job { & $using:sigrok --driver fx2lafw --config samplerate=24m --time $using:CaptureMs --channels D1 -O vcd -o $using:vcd 2>&1 }
        Start-Sleep -Milliseconds 800
        $o = Send-Board ("cd /root/pqc-handshake; ./handshake_matrix_v3 $kem $sig $Trials --iface-ecu1 can0 --iface-ecu2 can1 " +
                         "--warmup all --cpu-ecu1 0 --cpu-ecu2 1 --dump /root/fase1/la2.csv --tag $tag > /dev/null 2>&1; echo LA_''READY rc=`$?") 15
        Wait-Job $job -Timeout 60 | Out-Null; Remove-Job $job -Force
        $rc = if ($o -match 'LA_READY rc=(\d+)') { $Matches[1] } else { 'timeout' }
        $f = & python (Join-Path $here 'la_frames.py') $vcd --ch D1 --data ($rate / 1000000) --csv (Join-Path $OutDir "$name.frames.csv")
        "$(Get-Date -Format HH:mm:ss) $name rc=$rc $(($f | Select-Object -Index 0) -replace '^.*: ','')"
        & python -c "import gzip,shutil,sys,os; shutil.copyfileobj(open(sys.argv[1],'rb'), gzip.open(sys.argv[1]+'.gz','wb')); os.remove(sys.argv[1])" $vcd
    } }
}
"LA CAMPANHA DONE $(Get-Date -Format s)"

