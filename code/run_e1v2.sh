#!/bin/bash
# run_e1v2.sh - E1 v2 (par Linux, can0 <-> can1, 1/5 Mbit/s, barramento ocioso), 14/12/2026
cd /root/pqc-v2 || exit 1
OUT=/root/fase1/e1v2; mkdir -p $OUT; rm -f $OUT/done.txt
for i in can0 can1; do ip link set $i txqueuelen 1000; done
/root/pqc-handshake/isolate.sh > $OUT/isolate.log 2>&1
./handshake_v2 ML-KEM-768 ML-DSA-44 100 --iface-ecu1 can0 --iface-ecu2 can1 --cpu-ecu1 2 --cpu-ecu2 3 --tamper 10 --tamper-kc 7 --dump $OUT/e1v2_tamper.csv --tag e1v2_tamper > $OUT/e1v2_tamper.out 2>&1
for k in ML-KEM-512 ML-KEM-768 ML-KEM-1024; do for s in ML-DSA-44 ML-DSA-65 ML-DSA-87 Falcon-512 Falcon-1024 ECDSA-P256 ECDSA-P384; do
  ./handshake_v2 $k $s 1000 --iface-ecu1 can0 --iface-ecu2 can1 --cpu-ecu1 2 --cpu-ecu2 3 --dump $OUT/e1v2.csv --tag e1v2_${k}_${s} > $OUT/e1v2_${k}_${s}.out 2>&1
done; done
/root/pqc-handshake/isolate.sh --restore >> $OUT/isolate.log 2>&1
ip -s -d link show can0 > $OUT/can_stats.txt; ip -s -d link show can1 >> $OUT/can_stats.txt
echo E1V2_DONE $(date -Is) > $OUT/done.txt