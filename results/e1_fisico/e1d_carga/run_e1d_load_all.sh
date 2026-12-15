#!/bin/bash
cd /root/pqc-handshake
./run_e1d_load.sh 10000 0 e1d_ctl2_fd_1_5
./run_e1d_load.sh 10000 200 e1d_bg200_fd_1_5
./run_e1d_load.sh 10000 250 e1d_bg250_fd_1_5
echo ALL_LOAD_DONE $(date -Is)