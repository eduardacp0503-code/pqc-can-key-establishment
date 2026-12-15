#!/bin/bash
# run_e1d_load.sh - E1 decisivas com o fundo HCRL (bg_fw) em escala variável, 14/12/2026.
# Uso: ./run_e1d_load.sh <trials> <escala%: 0 = sem fundo> <tag>
TRIALS=${1:-10000}; SC=${2:-200}; TAG=${3:-e1d_bg${SC}_fd_1_5}; DB=5000000
OUT=/root/fase1; LOG="$OUT/bg_ctrl_${TAG}.log"; : > "$LOG"
cd /root/pqc-handshake || exit 1
./isolate.sh >> "$LOG" 2>&1
./sweep_e1_decisivas.sh "$TRIALS" "$TAG" "$DB" > "$OUT/console_${TAG}.log" 2>&1 &
SW=$!
sleep 3
candump -t a can1,7F1:7FF > "$OUT/bg_7f1_${TAG}.log" &
CD=$!
if [ "$SC" -gt 0 ]; then
  cansend can0 7F0#01$(printf '%02X' "$SC"); echo "bg start scale=$SC $(date -Is)" >> "$LOG"
else
  cansend can0 7F0#0064; echo "controle sem fundo (consulta 7F0#0064) $(date -Is)" >> "$LOG"
fi
wait $SW
cansend can0 7F0#0064; echo "bg stop $(date -Is)" >> "$LOG"
sleep 0.5; kill $CD
cat "$OUT/bg_7f1_${TAG}.log" >> "$LOG"
./isolate.sh --restore >> "$LOG" 2>&1
echo "E1D_LOAD_DONE $TAG $(date -Is)" >> "$LOG"
