#!/bin/bash
# run_e1_lowprio.sh — E1 com tráfego de fundo HCRL (V1, bg_fw) e o handshake em PRIORIDADE BAIXA. 21/12/2026.
# Motivo: nas decisivas de 06/12 o handshake usava 0x100–0x103,
# que vencem 24 dos 27 IDs do HCRL. Aqui: mesmo binário-fonte (handshake_matrix_v3.c) compilado com
# -DHS_ID_BASE=0x6A0 (0x6A0–0x6A3: todos os IDs HCRL, máx. 0x690, vencem a arbitragem), intercalado em blocos
# com o binário de 0x100 (controle de prioridade alta), no MESMO fundo e na mesma sessão.
# Desenho: por combinação, 4 blocos de 1000 por condição, em ordem ABBA (hi lo lo hi hi lo lo hi).
# Uso (na Variscite, root, em /root/pqc-handshake; V1 no barramento com bg_fw parado; can0+can1 = 2 Candlelight):
#   nohup ./run_e1_lowprio.sh [tag=e1lp] [dbitrate=5000000] > /root/fase1/e1lp.out 2>&1 &
TAG=${1:-e1lp}; DB=${2:-5000000}
OUT=/root/fase1; CSV="$OUT/e1lp_trials.csv"; LOG="$OUT/e1lp_${TAG}.log"; : > "$LOG"
cd /root/pqc-handshake || exit 1
HI=/root/pqc-handshake/handshake_matrix_v3
LO=/root/pqc-handshake/handshake_matrix_v3_lp
[ -x "$HI" ] && [ -x "$LO" ] || { echo "falta binário" | tee -a "$LOG"; exit 1; }
OPTS="--warmup all --cpu-ecu1 0 --cpu-ecu2 1"
COMBOS=(
  "ML-KEM-512 ECDSA-P384"
  "ML-KEM-768 ML-DSA-44"
  "ML-KEM-768 ECDSA-P384"
)
ORDER=(hi lo lo hi hi lo lo hi)
for i in can0 can1; do
    ip link set "$i" down
    ip link set "$i" type can bitrate 1000000 dbitrate "$DB" fd on restart-ms 100
    ip link set "$i" txqueuelen 1000
    ip link set "$i" up
done
pgrep -f can_display && { echo "can_display rodando — abortando" | tee -a "$LOG"; exit 1; }
./isolate.sh >> "$LOG" 2>&1
{ echo "date: $(date -Is) tag=$TAG dbitrate=$DB"; ip -s -d link show can0; ip -s -d link show can1; } >> "$LOG"
candump -t a can1,7F1:7FF > "$OUT/bg_7f1_${TAG}.log" &
CD=$!
sleep 1
cansend can0 7F0#0164; echo "bg start $(date -Is)" >> "$LOG"
sleep 2
for c in "${COMBOS[@]}"; do
    set -- $c
    nh=0; nl=0
    for cond in "${ORDER[@]}"; do
        if [ "$cond" = hi ]; then nh=$((nh+1)); b=$(printf %02d $nh); BIN=$HI; else nl=$((nl+1)); b=$(printf %02d $nl); BIN=$LO; fi
        t="${TAG}_${cond}_b$b"
        echo "### $t $1 $2" | tee -a "$LOG"
        $BIN "$1" "$2" 1000 --iface-ecu1 can0 --iface-ecu2 can1 $OPTS \
            --dump "$CSV" --tag "$t" >> "$LOG" 2>&1 || echo "FAILED: $t $1 $2" | tee -a "$LOG"
        grep -E '^Status' "$LOG" | tail -1
    done
done
cansend can0 7F0#0064; echo "bg stop $(date -Is)" >> "$LOG"
sleep 0.5; kill $CD
cat "$OUT/bg_7f1_${TAG}.log" >> "$LOG"
{ echo "== estatísticas dos adaptadores"; ip -s -d link show can0; ip -s -d link show can1; } >> "$LOG"
./isolate.sh --restore >> "$LOG" 2>&1
echo "E1LP DONE $(date -Is)" | tee -a "$LOG"
