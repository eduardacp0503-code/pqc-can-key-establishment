#!/bin/bash
# Algorithm sweep over CAN XL (no noise, 20 trials each)
# Compara ML-KEM, HQC, BIKE no canal CAN XL (2048 B payload)
#
# Requer: vcan0 com MTU 2060
#   sudo ip link set vcan0 down
#   sudo ip link set vcan0 mtu 2060
#   sudo ip link set vcan0 up

TRIALS=20
for alg in ML-KEM-512 ML-KEM-768 ML-KEM-1024 HQC-128 HQC-192 HQC-256 BIKE-L1; do
    ./handshake_xl "$alg" 0 $TRIALS
done