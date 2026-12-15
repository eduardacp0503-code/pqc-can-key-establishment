#!/bin/bash
# run_e2_uecc.sh — E2 com micro-ecc v2.1 no MCU (firmware ecu1_multi_d5M_uecc), 06/12/2026. Só sem fundo.
# Mesmas combinações do run_e2_ecc.sh, 500/combinação, tags e2uc_* ; teste de adulteração. Marca /root/fase1/uecc_done.
cd /root/pqc-handshake || exit 1
rm -f /root/fase1/uecc_done /root/fase1/console_e2uc_tamper.log
./isolate.sh
KEMS="ML-KEM-512 ML-KEM-768 ML-KEM-1024 ECDH-P256" SIGS="ECDSA-P256 ECDSA-P384" \
  ./sweep_e2_tag.sh 500 5000000 can0 e2uc_ctl_fd_1_5 0 > /root/fase1/console_e2uc_a.log 2>&1
KEMS="ECDH-P256" SIGS="ML-DSA-44 ML-DSA-65 ML-DSA-87 Falcon-512 Falcon-1024" \
  ./sweep_e2_tag.sh 500 5000000 can0 e2uc2_ctl_fd_1_5 0 > /root/fase1/console_e2uc_b.log 2>&1
for c in "ML-KEM-512 ECDSA-P256" "ML-KEM-512 ECDSA-P384" "ECDH-P256 ECDSA-P256"; do
  echo "### tamper $c" >> /root/fase1/console_e2uc_tamper.log
  ./handshake_matrix_v4 $c 20 --remote-ecu1 --iface-ecu2 can0 --warmup all --cpu-ecu2 1 --tamper 2 2>&1 | grep -E '^Status' >> /root/fase1/console_e2uc_tamper.log
done
./isolate.sh --restore
touch /root/fase1/uecc_done
