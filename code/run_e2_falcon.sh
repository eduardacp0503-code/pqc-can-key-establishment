#!/bin/bash
# run_e2_falcon.sh — campanha E2 com Falcon no MCU (06/12/2026): ML-KEM x Falcon-512/1024, sem e com fundo,
# mais regressão ML-DSA (100/combinação) com o firmware novo. Marca /root/fase1/falcon_done no fim.
cd /root/pqc-handshake || exit 1
rm -f /root/fase1/falcon_done
./isolate.sh
export SIGS="Falcon-512 Falcon-1024"
./sweep_e2_tag.sh 500 5000000 can0 e2fn_ctl_fd_1_5 0 > /root/fase1/console_e2fn_ctl.log 2>&1
./sweep_e2_tag.sh 500 5000000 can0 e2fn_bg_fd_1_5 1 > /root/fase1/console_e2fn_bg.log 2>&1
unset SIGS
./sweep_e2_tag.sh 100 5000000 can0 e2_regr_falconfw_fd_1_5 0 > /root/fase1/console_e2_regr.log 2>&1
./isolate.sh --restore
touch /root/fase1/falcon_done
