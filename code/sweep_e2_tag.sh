#!/bin/bash
# sweep_e2_tag.sh — igual a sweep_e2_mcu.sh, mas com TAG livre e SEM apagar linhas antigas do CSV (06/12/2026).
# Uso: ./sweep_e2_tag.sh <trials> <dbitrate> <iface> <tag> [bg=0|1]
#   SIGS="..." (env, 06/12): lista de assinaturas; padrão ML-DSA-44/65/87. Ex.: SIGS="Falcon-512 Falcon-1024".
#   KEMS="..." (env): idem para os KEMs.
#   bg=1: liga o gerador HCRL do V1 (7F0#0164) depois de subir a interface e desliga no fim (7F0#0064).
set -o pipefail
TRIALS="${1:-500}"; DB="${2:-5000000}"; IF="${3:-can0}"; TAG="${4:?tag}"; BG="${5:-0}"
OUT=/root/fase1; CSV="$OUT/e2_trials.csv"; BIN=/root/pqc-handshake/handshake_matrix_v4
ip link set "$IF" down
ip link set "$IF" type can bitrate 1000000 dbitrate "$DB" fd on restart-ms 100
ip link set "$IF" txqueuelen 1000
ip link set "$IF" up
log="$OUT/e2_${TAG}.log"; : > "$log"
echo "date: $(date -Is) tag=$TAG trials=$TRIALS iface=$IF bg=$BG" >> "$log"
if [ "$BG" = 1 ]; then cansend "$IF" 7F0#0164; echo "bg start $(date -Is)" >> "$log"; fi
for k in ${KEMS:-ML-KEM-512 ML-KEM-768 ML-KEM-1024}; do
  for s in ${SIGS:-ML-DSA-44 ML-DSA-65 ML-DSA-87}; do
    echo "### $TAG $k $s" | tee -a "$log"
    $BIN "$k" "$s" "$TRIALS" --remote-ecu1 --iface-ecu2 "$IF" --warmup all --cpu-ecu2 1 \
        --dump "$CSV" --tag "$TAG" >> "$log" 2>&1 || echo "FAILED: $TAG $k $s" | tee -a "$log"
    grep -E '^Status' "$log" | tail -1
  done
done
if [ "$BG" = 1 ]; then cansend "$IF" 7F0#0064; echo "bg stop $(date -Is)" >> "$log"; fi
ip -s -d link show "$IF" >> "$log"
echo "E2 DONE $(date -Is)" | tee -a "$log"
