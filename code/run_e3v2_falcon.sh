#!/bin/bash
# run_e3v2_falcon.sh - E3 v2, imagem ECU2 falcon_Os_v2, 14/12/2026
cd /root/pqc-v2 || exit 1
OUT=/root/fase1/e3v2; rm -f $OUT/done.txt
for k in ML-KEM-512 ML-KEM-768 ML-KEM-1024; do for s in Falcon-512 Falcon-1024; do
  ./e3_ctl_v2 $k $s 100 --iface can0 --dump $OUT/e3v2_falcon.csv --tag e3v2_${k}_${s} > $OUT/e3v2_${k}_${s}.out 2>&1
  sleep 2
done; done
echo E3V2_DONE $(date -Is) > $OUT/done.txt