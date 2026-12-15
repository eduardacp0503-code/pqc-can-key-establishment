#!/bin/bash
# sweep_e1_decisivas.sh — E1, combinações decisivas com >= 10^4 handshakes (critério da proposta:
# IC do p99 abaixo de 14 ms a 1/5 Mbit/s). 30/11/2026.
#
# Combinações: p99 de E1 a 1/5 entre ~12,6 e ~15,4 ms (±10% do limiar), de
# results/e1_fisico/e1_fechamento.txt (analysis/e1_fechamento.py).
#
# Uso (na Variscite, como root, em /root/pqc-handshake):
#   nohup ./sweep_e1_decisivas.sh [trials=10000] [tag=e1d_fd_1_5] [dbitrate=5000000] > e1d.out 2>&1 &
#   Com tráfego de fundo (bg_traffic_slcan.py rodando no PC): tag=e1d_bg_fd_1_5
# Saída: /root/fase1/e1d_trials.csv (uma linha por handshake), e1d_<tag>.log
set -o pipefail
TRIALS="${1:-10000}"
TAG="${2:-e1d_fd_1_5}"
DB="${3:-5000000}"
OUT=/root/fase1
CSV="$OUT/e1d_trials.csv"
BIN=/root/pqc-handshake/handshake_matrix_v3
OPTS="--warmup all --cpu-ecu1 0 --cpu-ecu2 1"
COMBOS=(
  "ML-KEM-512 ECDSA-P384"
  "ML-KEM-768 ML-DSA-44"
  "ML-KEM-1024 Falcon-1024"
  "ML-KEM-512 ML-DSA-65"
  "ML-KEM-768 ECDSA-P384"
  "ECDH-P256 ML-DSA-87"
  "ML-KEM-768 ML-DSA-65"
)
for i in can0 can1; do
    ip link set "$i" down
    ip link set "$i" type can bitrate 1000000 dbitrate "$DB" fd on restart-ms 100
    ip link set "$i" txqueuelen 1000
    ip link set "$i" up
done
pgrep -f can_display && { echo "can_display rodando — abortando"; exit 1; }
if [ -f "$CSV" ]; then grep -v "^${TAG}_b" "$CSV" > "$CSV.tmp" && mv "$CSV.tmp" "$CSV"; fi
log="$OUT/e1d_${TAG}.log"; : > "$log"
{ echo "date: $(date -Is) tag=$TAG trials=$TRIALS dbitrate=$DB"; ip -s -d link show can0; } >> "$log"
# handshake_matrix_v3 limita a MAX_TRIALS = 1000 por execução (acima disso corta em silêncio):
# rodar em blocos de 1000 com o MESMO binário da E1; o bloco vai na tag (<tag>_bNN) e a coluna
# trial reinicia em cada bloco.
BLOCK=1000
NB=$(( (TRIALS + BLOCK - 1) / BLOCK ))
for c in "${COMBOS[@]}"; do
    set -- $c
    for b in $(seq -w 1 "$NB"); do
        echo "### ${TAG}_b$b $1 $2" | tee -a "$log"
        $BIN "$1" "$2" "$BLOCK" --iface-ecu1 can0 --iface-ecu2 can1 $OPTS \
            --dump "$CSV" --tag "${TAG}_b$b" >> "$log" 2>&1 || echo "FAILED: ${TAG}_b$b $1 $2" | tee -a "$log"
        grep -E '^Status' "$log" | tail -1
    done
done
{ echo "== estatísticas dos adaptadores"; ip -s -d link show can0; ip -s -d link show can1; } >> "$log"
echo "E1D DONE $(date -Is)"
