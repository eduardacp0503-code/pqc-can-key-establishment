#!/bin/bash
# sweep_e2_mcu.sh — E2: ECU1 no STM32G431 (WeAct V2, firmware code/e2_mcu/ecu1_fw, imagem ecu1_multi_d<R>M),
# ECU2 na Variscite (handshake_matrix_v4 --remote-ecu1). 30/11/2026.
# A taxa de dados do MCU é fixada na imagem gravada: rodar com a imagem correspondente a DBITRATE.
# Uso: nohup ./sweep_e2_mcu.sh [trials=500] [dbitrate=5000000] [iface=can1] > e2.out 2>&1 &
# Saída: /root/fase1/e2_trials.csv (tag e2_mcu_fd_1_<R>), e2_<tag>.log
set -o pipefail
TRIALS="${1:-500}"; DB="${2:-5000000}"; IF="${3:-can1}"
TAG="e2_mcu_fd_1_$((DB / 1000000))"
OUT=/root/fase1; CSV="$OUT/e2_trials.csv"; BIN=/root/pqc-handshake/handshake_matrix_v4
ip link set "$IF" down
ip link set "$IF" type can bitrate 1000000 dbitrate "$DB" fd on restart-ms 100
ip link set "$IF" txqueuelen 1000
ip link set "$IF" up
if [ -f "$CSV" ]; then grep -v "^${TAG}," "$CSV" > "$CSV.tmp" && mv "$CSV.tmp" "$CSV"; fi
log="$OUT/e2_${TAG}.log"; : > "$log"
echo "date: $(date -Is) tag=$TAG trials=$TRIALS iface=$IF" >> "$log"
for k in ML-KEM-512 ML-KEM-768 ML-KEM-1024; do
  for s in ML-DSA-44 ML-DSA-65 ML-DSA-87; do
    echo "### $TAG $k $s" | tee -a "$log"
    $BIN "$k" "$s" "$TRIALS" --remote-ecu1 --iface-ecu2 "$IF" --warmup all --cpu-ecu2 1 \
        --dump "$CSV" --tag "$TAG" >> "$log" 2>&1 || echo "FAILED: $TAG $k $s" | tee -a "$log"
    grep -E '^Status' "$log" | tail -1
  done
done
ip -s -d link show "$IF" >> "$log"
echo "E2 DONE $(date -Is)"
