#!/bin/bash
# run_e2_pareado.sh — E2 (ECU1 G431, firmware ecu1_multi_d5M_uecc) com fundo HCRL do V1 (bg_fw, 100%),
# desenho pareado e intercalado, 14/12/2026: para cada combinação, blocos ctl/bg/ctl/bg de N handshakes.
# Uso: ./run_e2_pareado.sh [N=250]   Saída: /root/fase1/e2p_trials.csv, e2p.log, e2p_7f1.log; marca E2P_DONE.
cd /root/pqc-handshake || exit 1
N=${1:-250}; OUT=/root/fase1; CSV=$OUT/e2p_trials.csv; LOG=$OUT/e2p.log; IF=can0
BIN=/root/pqc-handshake/handshake_matrix_v4
ip link set $IF down; ip link set $IF type can bitrate 1000000 dbitrate 5000000 fd on restart-ms 100
ip link set $IF txqueuelen 1000; ip link set $IF up
: > $LOG; echo "start $(date -Is) N=$N" >> $LOG
candump -t a $IF,7F1:7FF > $OUT/e2p_7f1.log &
CD=$!
./isolate.sh >> $LOG 2>&1
cansend $IF 7F0#0064; sleep 1          # garante fundo desligado (e registra a resposta)
COMBOS=""
for k in ML-KEM-512 ML-KEM-768 ML-KEM-1024; do for s in Falcon-512 Falcon-1024 ML-DSA-44 ML-DSA-65 ML-DSA-87 ECDSA-P256 ECDSA-P384; do COMBOS="$COMBOS $k:$s"; done; done
COMBOS="$COMBOS ECDH-P256:ECDSA-P256 ECDH-P256:ECDSA-P384"
for c in $COMBOS; do
  k=${c%%:*}; s=${c##*:}
  for b in 1 2 3 4; do
    if [ $((b % 2)) = 0 ]; then t=bg; cansend $IF 7F0#0164; else t=ctl; cansend $IF 7F0#0064; fi
    sleep 1
    echo "### $k $s b$b $t $(date +%T)" >> $LOG
    $BIN "$k" "$s" "$N" --remote-ecu1 --iface-ecu2 $IF --warmup all --cpu-ecu2 1 \
        --dump "$CSV" --tag "e2p_${t}_b$b" >> $LOG 2>&1 || echo "FAILED: $k $s b$b" >> $LOG
    grep -E '^Status' $LOG | tail -1 | sed "s/^/$k $s b$b $t: /"
  done
  cansend $IF 7F0#0064
done
sleep 1; kill $CD
ip -s -d link show $IF >> $LOG
./isolate.sh --restore >> $LOG 2>&1
echo "E2P_DONE $(date -Is)" | tee -a $LOG
