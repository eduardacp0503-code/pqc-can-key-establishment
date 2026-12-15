#!/bin/bash
# sweep_hybrid_matrix.sh — full cross-matrix of viable KEMs vs every signature.
#
# KEMs (only those that pass ABS 5 ms on their own, from last week's sweep):
#     ML-KEM-512, ML-KEM-768, ML-KEM-1024, ECDH-P256
#
# SIGs (all available authenticators):
#     ECDSA-P256, ECDSA-P384, ECDSA-P521,
#     Falcon-512, Falcon-1024,
#     ML-DSA-44, ML-DSA-65, ML-DSA-87
#
# 4 KEMs × 8 SIGs = 32 combinations. Each pinned to CPU 0.
# Assumes isolate.sh has been applied.
#
# Usage:
#     ./sweep_hybrid_matrix.sh [trials]     # default 20
#
# Output:
#     results/hybrid_matrix.txt

set -e

TRIALS="${1:-20}"

[ -x ./handshake_matrix ] || { echo "missing ./handshake_matrix — build first"; exit 1; }

mkdir -p results
OUT="results/hybrid_matrix.txt"
> "$OUT"

TASKSET="taskset -c 0"

KEMS=("ML-KEM-512" "ML-KEM-768" "ML-KEM-1024" "ECDH-P256")
SIGS=("ECDSA-P256" "ECDSA-P384" "ECDSA-P521" \
      "Falcon-512" "Falcon-1024" \
      "ML-DSA-44" "ML-DSA-65" "ML-DSA-87")

TOTAL=$(( ${#KEMS[@]} * ${#SIGS[@]} ))

{
    echo "========================================================="
    echo "= Hybrid handshake matrix — viable KEMs × every signature"
    echo "= $(date -Iseconds 2>/dev/null || date)"
    echo "= Trials per combo: $TRIALS   |   Total combos: $TOTAL"
    echo "========================================================="
} | tee -a "$OUT"

idx=0
for kem in "${KEMS[@]}"; do
    echo ""                                              | tee -a "$OUT"
    echo "### KEM: $kem"                                 | tee -a "$OUT"
    echo "### ---------------------------------------"   | tee -a "$OUT"

    for sig in "${SIGS[@]}"; do
        idx=$((idx+1))
        echo ""                                          | tee -a "$OUT"
        echo "----- [$idx/$TOTAL]  $kem  +  $sig -----"  | tee -a "$OUT"
        $TASKSET ./handshake_matrix "$kem" "$sig" "$TRIALS" 2>&1 | tee -a "$OUT"
    done
done

echo ""                              | tee -a "$OUT"
echo "Done. Results in $OUT"        | tee -a "$OUT"
