#!/bin/bash
# sweep.sh — Sweep do handshake ML-KEM-768 sob diferentes cargas de ruido
# (kernel filter — sockets de ECU1/ECU2 usam CAN_RAW_FILTER pra isolar trafego)
#
# Output: 7 cenarios de carga × 20 trials cada.
# Usado pra caracterizar o handshake sob carga concorrente isolada.

TRIALS=20
for rate in 0 100 1000 5000 20000 50000 100000; do
    ./handshake ML-KEM-768 $rate $TRIALS
done