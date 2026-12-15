#!/bin/bash
# run_e3v2_ecc.sh - E3 v2, imagem ECU2 ecc_uecc_Os_v2, 14/12/2026
cd /root/pqc-v2 || exit 1
OUT=/root/fase1/e3v2; rm -f $OUT/done.txt
for k in ECDH-P256 ML-KEM-512 ML-KEM-768 ML-KEM-1024; do for s in ECDSA-P256 ECDSA-P384; do
  ./e3_ctl_v2 $k $s 100 --iface can0 --dump $OUT/e3v2_ecc.csv --tag e3v2_${k}_${s} > $OUT/e3v2_${k}_${s}.out 2>&1
  sleep 2
done; done
echo E3V2_DONE $(date -Is) > $OUT/done.txt