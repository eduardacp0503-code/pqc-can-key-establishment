#!/bin/bash
# sweep_e3.sh - E3 (ECU1 G431 + ECU2 G0B1), imagem do V1 passada em $2. Uso: ./sweep_e3.sh N IMG
cd /root/pqc-handshake || exit 1
N=${1:-100}; IMG=${2:-mldsa}; OUT=results/e3_mcu_mcu/${3:-.}; mkdir -p $OUT
case $IMG in
  mldsa)  SIGS="ML-DSA-44 ML-DSA-65 ML-DSA-87"; KEMS="ML-KEM-512 ML-KEM-768 ML-KEM-1024";;
  falcon) SIGS="Falcon-512 Falcon-1024";        KEMS="ML-KEM-512 ML-KEM-768 ML-KEM-1024";;
  ecc)    SIGS="ECDSA-P256 ECDSA-P384";         KEMS="ML-KEM-512 ML-KEM-768 ML-KEM-1024 ECDH-P256";;
esac
for k in $KEMS; do for s in $SIGS; do
  echo "== $k $s $(date +%T)"
  ./e3_ctl $k $s $N --iface can0 --tag e3_fd_1_5${3:+_$3} --dump $OUT/e3_${k}_${s}.csv --timeout 120 > $OUT/e3_${k}_${s}.log 2>&1
  grep -E '^Status|^Handshake total' $OUT/e3_${k}_${s}.log
done; done
echo SWEEP_DONE $(date +%T)