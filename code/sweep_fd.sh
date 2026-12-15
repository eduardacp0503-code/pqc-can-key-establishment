#!/bin/bash
# Sweep ML-KEM over CAN FD (MTU 64) — mirrors sweep_xl.sh for symmetry
# Output format compatible with analysis/parse_results.py
TRIALS=20
for alg in ML-KEM-512 ML-KEM-768 ML-KEM-1024 \
           HQC-128 HQC-192 HQC-256 \
           BIKE-L1; do
    ./handshake "$alg" 0 $TRIALS
done