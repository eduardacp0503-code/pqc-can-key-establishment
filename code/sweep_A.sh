#!/bin/bash
# sweep_A.sh — Sweep com filtro em USER SPACE (sem kernel filter)
# Modela contencao realista no barramento: ECUs leem todos os frames e
# descartam ruido em codigo C. Mais proximo do comportamento de CAN fisico.

TRIALS=20
for rate in 0 100 1000 5000 20000 50000 100000; do
    ./handshake ML-KEM-768 $rate $TRIALS 1
done