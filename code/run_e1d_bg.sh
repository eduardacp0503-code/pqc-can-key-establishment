#!/bin/bash
# run_e1d_bg.sh — E1 decisivas COM tráfego de fundo HCRL do V1 (bg_fw), 06/12/2026.
# Uso: ./run_e1d_bg.sh [trials=10000] [tag=e1d_bg_fd_1_5] [dbitrate=5000000]
# O V1 (3º nó, firmware bg_hcrl_v1_d5M) começa parado; é ligado logo depois que o sweep sobe
# as interfaces e desligado no fim. A resposta 0x7F1 (tx total, ECR) é guardada no log.
TRIALS=${1:-10000}; TAG=${2:-e1d_bg_fd_1_5}; DB=${3:-5000000}
OUT=/root/fase1; LOG="$OUT/bg_ctrl_${TAG}.log"; : > "$LOG"
cd /root/pqc-handshake || exit 1
./isolate.sh >> "$LOG" 2>&1
candump -t a can1,7F1:7FF > "$OUT/bg_7f1_${TAG}.log" &
CD=$!
./sweep_e1_decisivas.sh "$TRIALS" "$TAG" "$DB" > "$OUT/console_${TAG}.log" 2>&1 &
SW=$!
sleep 3                                  # o sweep reconfigura can0/can1 antes do 1º handshake
cansend can0 7F0#0164; echo "bg start $(date -Is)" >> "$LOG"
wait $SW
cansend can0 7F0#0064; echo "bg stop $(date -Is)" >> "$LOG"
sleep 0.5; kill $CD
cat "$OUT/bg_7f1_${TAG}.log" >> "$LOG"
/root/cnt.sh >> "$LOG"
./isolate.sh --restore >> "$LOG" 2>&1
echo "E1D_BG_''DONE" >> "$LOG"
