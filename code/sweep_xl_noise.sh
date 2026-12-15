#!/bin/bash
# Noise sweep over CAN XL (ML-KEM-768, 20 trials per noise rate)
# Caracteriza robustez do handshake CAN XL sob carga concorrente
#
# Requer: vcan0 com MTU 2060

TRIALS=20
for rate in 0 100 1000 5000 20000 50000 100000; do
    ./handshake_xl ML-KEM-768 $rate $TRIALS
done