#!/bin/bash
# sweep_e1_fisico.sh — campanha E1: handshake_matrix_v3 sobre barramento CAN FD FÍSICO.
#
# Hardware: 2x WeAct USB2CANFDV2 (Candlelight 2.5 / gs_usb) na Variscite, can0 = ECU1, can1 = ECU2,
# barramento de 3 fios (H/L/G), terminação 120 ohm ON nas duas pontas.
# Mesmas opções do pass C (steady_fd) da campanha 2, para comparar com vcan0.
#
# Uso (em /root/pqc-handshake, como root):
#   ./isolate.sh apply   (opcional, igual à campanha 2)
#   nohup ./sweep_e1_fisico.sh [trials=500] > e1.out 2>&1 &
#   RATES="5000000" ./sweep_e1_fisico.sh 500   # só 1/5
#
# Saída: /root/fase1/e1_trials.csv (coluna tag = e1_fd_1_<dbitrate em Mbit/s>), e1_<tag>.log, e1_env.txt
#
# txqueuelen 1000 é obrigatório: com o padrão (10) do gs_usb, a rajada de frames da assinatura
# estoura a fila (ENOBUFS) e o handshake aborta (observado em 29/11/2026: 2 de 12 frames de SIG enviados).

set -o pipefail
TRIALS="${1:-500}"
RATES="${RATES:-2000000 5000000}"
NOMINAL=1000000
OUT=/root/fase1
CSV="$OUT/e1_trials.csv"
BIN=/root/pqc-handshake/handshake_matrix_v3
OPTS="--warmup all --cpu-ecu1 0 --cpu-ecu2 1"

KEMS=("ML-KEM-512" "ML-KEM-768" "ML-KEM-1024" "ECDH-P256")
SIGS=("ECDSA-P256" "ECDSA-P384" "ECDSA-P521" \
      "Falcon-512" "Falcon-1024" \
      "ML-DSA-44" "ML-DSA-65" "ML-DSA-87")

mkdir -p "$OUT"

setup_bus() {
    local db="$1"
    for i in can0 can1; do
        ip link set "$i" down
        ip link set "$i" type can bitrate "$NOMINAL" dbitrate "$db" fd on restart-ms 100
        ip link set "$i" txqueuelen 1000
        ip link set "$i" up
    done
}

{
    echo "date: $(date -Is)"; uname -a
    lsusb | grep -i 1d50
    cat /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor 2>/dev/null | sort | uniq -c
    echo "trials=$TRIALS rates=$RATES nominal=$NOMINAL opts=$OPTS"
} > "$OUT/e1_env.txt"

for db in $RATES; do
    tag="e1_fd_1_$((db / 1000000))"
    log="$OUT/e1_${tag}.log"
    # re-rodar uma taxa substitui suas linhas no CSV
    if [ -f "$CSV" ]; then grep -v "^${tag}," "$CSV" > "$CSV.tmp" && mv "$CSV.tmp" "$CSV"; fi
    setup_bus "$db"
    ip -details link show can0 >> "$OUT/e1_env.txt"
    : > "$log"
    for kem in "${KEMS[@]}"; do
        for sig in "${SIGS[@]}"; do
            echo "### $tag $kem $sig" | tee -a "$log"
            $BIN "$kem" "$sig" "$TRIALS" --iface-ecu1 can0 --iface-ecu2 can1 $OPTS \
                --dump "$CSV" --tag "$tag" >> "$log" 2>&1 \
                || echo "FAILED: $tag $kem $sig" | tee -a "$log"
            grep -E '^Status' "$log" | tail -1
        done
    done
    echo "== $tag estatísticas dos adaptadores" >> "$log"
    ip -s -d link show can0 >> "$log"; ip -s -d link show can1 >> "$log"
done
echo "E1 DONE $(date -Is)"
