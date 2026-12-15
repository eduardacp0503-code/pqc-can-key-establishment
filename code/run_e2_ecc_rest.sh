#!/bin/bash
# run_e2_ecc_rest.sh — continuação do run_e2_ecc.sh (06/12/2026), com a rodada COM FUNDO reduzida a 200/combinação
# (decisão da Eduarda). Espera o sweep em andamento (e2ec_ctl, parte a) terminar e roda o resto.
cd /root/pqc-handshake || exit 1
while pgrep -f sweep_e2_tag.sh > /dev/null; do sleep 5; done
KEMS="ECDH-P256" SIGS="ML-DSA-44 ML-DSA-65 ML-DSA-87 Falcon-512 Falcon-1024" \
  ./sweep_e2_tag.sh 500 5000000 can0 e2ec2_ctl_fd_1_5 0 > /root/fase1/console_e2ec_b_ctl.log 2>&1
KEMS="ML-KEM-512 ML-KEM-768 ML-KEM-1024 ECDH-P256" SIGS="ECDSA-P256 ECDSA-P384" \
  ./sweep_e2_tag.sh 200 5000000 can0 e2ec_bg_fd_1_5 1 > /root/fase1/console_e2ec_a_bg.log 2>&1
KEMS="ECDH-P256" SIGS="ML-DSA-44 ML-DSA-65 ML-DSA-87 Falcon-512 Falcon-1024" \
  ./sweep_e2_tag.sh 200 5000000 can0 e2ec2_bg_fd_1_5 1 > /root/fase1/console_e2ec_b_bg.log 2>&1
rm -f /root/fase1/console_e2_tamper.log
for c in "ML-KEM-512 ML-DSA-44" "ML-KEM-512 Falcon-512" "ML-KEM-512 Falcon-1024" "ML-KEM-512 ECDSA-P256" "ML-KEM-512 ECDSA-P384"; do
  echo "### tamper $c" >> /root/fase1/console_e2_tamper.log
  ./handshake_matrix_v4 $c 20 --remote-ecu1 --iface-ecu2 can0 --warmup all --cpu-ecu2 1 --tamper 2 2>&1 | grep -E '^Status' >> /root/fase1/console_e2_tamper.log
done
./isolate.sh --restore
touch /root/fase1/ecc_done
