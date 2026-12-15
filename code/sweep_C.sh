#!/bin/bash
# sweep_C.sh — Comparacao de algoritmos PQC no mesmo hardware
# Sem ruido de fundo, baseline puro. Compara latencia e fragmentacao.
#
# Resultados-chave (Cortex-A53 @ 1.5 GHz, liboqs 0.15 reference impl):
#   ML-KEM-{512,768,1024}: handshake < 1 ms — todas viaveis pra automotivo
#   BIKE-L1: handshake 91 ms (decaps 85 ms, iterative decoder) — inviavel
#   HQC-128: handshake 363 ms — inviavel
#   HQC-192: handshake 1,07 s — catastrofico
#   HQC-256: handshake 1,98 s — catastrofico
#
# Conclusao: ML-KEM e a unica familia PQC viavel pra CAN FD automotivo
# em todos os niveis NIST de seguranca.

TRIALS=20
for alg in ML-KEM-512 ML-KEM-768 ML-KEM-1024 HQC-128 HQC-192 HQC-256 BIKE-L1; do
    ./handshake "$alg" 0 $TRIALS 0
done