#!/bin/bash
# Sweep PQC + classical signatures (NIST-standardized + ECDSA baseline)
TRIALS=20
for alg in ML-DSA-44 ML-DSA-65 ML-DSA-87 \
           Falcon-512 Falcon-1024 \
           ECDSA-P256; do
    ./sig_bench "$alg" $TRIALS
    echo "---"
done