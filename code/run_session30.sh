#!/bin/bash
# run_session30.sh — fase de dados AES-GCM (Fig. amort): 30 repetições de cada N (pedido do Hessel, part2.tex:24), 14/12/2026.
# Mesmos binários e mesmo vcan0 da execução única original (results/session_output.txt). Ordem intercalada:
# em cada repetição, FD e XL, aes-only e mlkem-aes, N = 100, 1000, 10000. CPU isolada como nas campanhas (isolate.sh).
cd /root/pqc-handshake || exit 1
R=${1:-30}; OUT=/root/fase1/session30.txt
MTU0=$(cat /sys/class/net/vcan0/mtu)
ip link set vcan0 down; ip link set vcan0 mtu 2060; ip link set vcan0 up
./isolate.sh > /root/fase1/session30_isolate.log 2>&1
: > $OUT; echo "start $(date -Is) R=$R mtu0=$MTU0" >> $OUT
for r in $(seq 1 $R); do
  for bin in handshake_session handshake_session_xl; do
    for m in aes-only mlkem-aes; do
      for n in 100 1000 10000; do
        echo "### rep=$r bin=$bin mode=$m n=$n" >> $OUT
        ./$bin $m $n >> $OUT 2>&1 || echo "FAILED rc=$?" >> $OUT
      done
    done
  done
done
./isolate.sh --restore >> /root/fase1/session30_isolate.log 2>&1
ip link set vcan0 down; ip link set vcan0 mtu $MTU0; ip link set vcan0 up
echo "SESSION30_DONE $(date -Is)" | tee -a $OUT
