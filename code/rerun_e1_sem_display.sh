#!/bin/bash
# rerun_e1_sem_display.sh — refaz as 16 primeiras rodadas da E1 (tag e1_fd_1_2, ML-KEM-512 e ML-KEM-768 x 8 SIGs),
# que rodaram com o can_display.service (painel antigo, boot) ativo no núcleo 1 (~0,5% CPU).
# O serviço foi parado e desativado em 29/11/2026. As linhas antigas são movidas para e1_trials_com_display.csv
# (não apagadas) e substituídas no e1_trials.csv.
set -o pipefail
OUT=/root/fase1
CSV="$OUT/e1_trials.csv"
BIN=/root/pqc-handshake/handshake_matrix_v3
OPTS="--warmup all --cpu-ecu1 0 --cpu-ecu2 1"
TRIALS="${1:-500}"
TAG=e1_fd_1_2
SIGS=("ECDSA-P256" "ECDSA-P384" "ECDSA-P521" "Falcon-512" "Falcon-1024" "ML-DSA-44" "ML-DSA-65" "ML-DSA-87")

pgrep -f can_display && { echo "can_display rodando — abortando"; exit 1; }

for i in can0 can1; do
    ip link set "$i" down
    ip link set "$i" type can bitrate 1000000 dbitrate 2000000 fd on restart-ms 100
    ip link set "$i" txqueuelen 1000
    ip link set "$i" up
done

head -1 "$CSV" > "$OUT/e1_trials_com_display.csv"
grep -E "^${TAG},ML-KEM-(512|768)," "$CSV" >> "$OUT/e1_trials_com_display.csv"
grep -vE "^${TAG},ML-KEM-(512|768)," "$CSV" > "$CSV.tmp" && mv "$CSV.tmp" "$CSV"

log="$OUT/e1_${TAG}_rerun.log"; : > "$log"
for kem in ML-KEM-512 ML-KEM-768; do
    for sig in "${SIGS[@]}"; do
        echo "### $TAG $kem $sig (rerun)" | tee -a "$log"
        $BIN "$kem" "$sig" "$TRIALS" --iface-ecu1 can0 --iface-ecu2 can1 $OPTS \
            --dump "$CSV" --tag "$TAG" >> "$log" 2>&1 || echo "FAILED: $TAG $kem $sig" | tee -a "$log"
        grep -E '^Status' "$log" | tail -1
    done
done
echo "RERUN DONE $(date -Is)"
