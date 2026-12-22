#!/bin/bash
# run_e1_load_recheck.sh — reteste da anomalia a 2x do fundo, 21/12/2026.
# Em 06/12, a 2x do fundo HCRL, ML-KEM-768 + ECDSA-P384 subiu +2,8 ms na MEDIANA (14,41 -> 17,18 ms) e +3,7 no p99,
# contra +1,1 ms de ML-KEM-512 + ECDSA-P384 e ~0 de ML-KEM-768 + ML-DSA-44. Aqui: mesma sessão, fundo 1x e 2x
# alternados em blocos de 1000 na ordem ABBA (1x 2x 2x 1x 1x 2x 2x 1x), handshake em prioridade alta (binário original),
# três combinações. Antes de cada bloco o fundo é PARADO e reiniciado com a escala (7F0#0064, 7F0#01<escala>):
# o bg_fw ignora a escala nova se já estiver rodando (1ª tentativa, tag e1lr, ficou toda a 1x).
# Uso (Variscite, root, /root/pqc-handshake; V1 com bg_fw no barramento):
#   nohup ./run_e1_load_recheck.sh [tag=e1lr] > /root/fase1/e1lr.out 2>&1 &
TAG=${1:-e1lr}; DB=5000000
OUT=/root/fase1; CSV="$OUT/e1lr_trials.csv"; LOG="$OUT/e1lr_${TAG}.log"; : > "$LOG"
cd /root/pqc-handshake || exit 1
BIN=/root/pqc-handshake/handshake_matrix_v3
OPTS="--warmup all --cpu-ecu1 0 --cpu-ecu2 1"
COMBOS=(
  "ML-KEM-768 ECDSA-P384"
  "ML-KEM-512 ECDSA-P384"
  "ML-KEM-768 ML-DSA-44"
)
ORDER=(1x 2x 2x 1x 1x 2x 2x 1x)
for i in can0 can1; do
    ip link set "$i" down
    ip link set "$i" type can bitrate 1000000 dbitrate "$DB" fd on restart-ms 100
    ip link set "$i" txqueuelen 1000
    ip link set "$i" up
done
pgrep -f can_display && { echo "can_display rodando — abortando" | tee -a "$LOG"; exit 1; }
./isolate.sh >> "$LOG" 2>&1
{ echo "date: $(date -Is) tag=$TAG"; ip -s -d link show can0; ip -s -d link show can1; } >> "$LOG"
candump -t a can1,7F1:7FF > "$OUT/bg_7f1_${TAG}.log" &
CD=$!
sleep 1
for c in "${COMBOS[@]}"; do
    set -- $c
    n1=0; n2=0
    for cond in "${ORDER[@]}"; do
        cansend can0 7F0#0064; sleep 0.3   # o bg_fw só aplica a escala ao (re)iniciar parado
        if [ "$cond" = 1x ]; then n1=$((n1+1)); b=$(printf %02d $n1); cansend can0 7F0#0164; else n2=$((n2+1)); b=$(printf %02d $n2); cansend can0 7F0#01C8; fi
        sleep 2
        t="${TAG}_${cond}_b$b"
        echo "### $t $1 $2 $(date -Is)" | tee -a "$LOG"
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
echo "E1LR DONE $(date -Is)" | tee -a "$LOG"
