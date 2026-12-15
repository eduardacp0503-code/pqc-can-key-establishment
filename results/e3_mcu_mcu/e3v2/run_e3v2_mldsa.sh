#!/bin/bash
# run_e3v2_mldsa.sh - E3 v2, imagem ECU2 mldsa_Os_v2, 14/12/2026
cd /root/pqc-v2 || exit 1
OUT=/root/fase1/e3v2; mkdir -p $OUT
./e3_ctl_v2 ML-KEM-768 ML-DSA-44 30 --iface can0 --tamper 10 --tamper-kc 7 --dump $OUT/e3v2_tamper.csv --tag e3v2_tamper > $OUT/e3v2_tamper.out 2>&1
for k in ML-KEM-512 ML-KEM-768 ML-KEM-1024; do for s in ML-DSA-44 ML-DSA-65 ML-DSA-87; do
  ./e3_ctl_v2 $k $s 100 --iface can0 --dump $OUT/e3v2_mldsa.csv --tag e3v2_${k}_${s} > $OUT/e3v2_${k}_${s}.out 2>&1
  sleep 2
done; done
echo E3V2_DONE $(date -Is) > $OUT/done.txt