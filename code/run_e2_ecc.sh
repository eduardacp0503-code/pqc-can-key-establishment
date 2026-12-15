#!/bin/bash
# run_e2_ecc.sh — E2 com ECDSA/ECDH no MCU (mbedTLS 3.6.8), 06/12/2026.
# (a) {ML-KEM-512/768/1024, ECDH-P256} x {ECDSA-P256, ECDSA-P384}; (b) ECDH-P256 x {ML-DSA-44/65/87, Falcon-512/1024};
# cada uma sem e com fundo, 500/combinação. Marca /root/fase1/ecc_done.
cd /root/pqc-handshake || exit 1
rm -f /root/fase1/ecc_done /root/fase1/console_e2_tamper.log
./isolate.sh
for bg in 0 1; do
  t=$([ $bg = 1 ] && echo bg || echo ctl)
  KEMS="ML-KEM-512 ML-KEM-768 ML-KEM-1024 ECDH-P256" SIGS="ECDSA-P256 ECDSA-P384" \
    ./sweep_e2_tag.sh 500 5000000 can0 e2ec_${t}_fd_1_5 $bg > /root/fase1/console_e2ec_a_${t}.log 2>&1
  KEMS="ECDH-P256" SIGS="ML-DSA-44 ML-DSA-65 ML-DSA-87 Falcon-512 Falcon-1024" \
    ./sweep_e2_tag.sh 500 5000000 can0 e2ec2_${t}_fd_1_5 $bg > /root/fase1/console_e2ec_b_${t}.log 2>&1
done
# teste do caminho de aborto no MCU: assinatura adulterada em 1 de cada 2 tentativas (espera 10 abort_verify de 20)
for c in "ML-KEM-512 ML-DSA-44" "ML-KEM-512 Falcon-512" "ML-KEM-512 Falcon-1024" "ML-KEM-512 ECDSA-P256" "ML-KEM-512 ECDSA-P384"; do
  echo "### tamper $c" >> /root/fase1/console_e2_tamper.log
  ./handshake_matrix_v4 $c 20 --remote-ecu1 --iface-ecu2 can0 --warmup all --cpu-ecu2 1 --tamper 2 2>&1 | grep -E '^Status' >> /root/fase1/console_e2_tamper.log
done
./isolate.sh --restore
touch /root/fase1/ecc_done
