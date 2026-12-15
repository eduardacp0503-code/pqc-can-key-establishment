#!/bin/bash
# sweep_hybrid_aligned.sh — same-security-level hybrid handshakes.
#
# Pairs each PQC hybrid against the classical hybrid at the same NIST level:
#
#   Level 1  (~AES-128)  ML-KEM-512  + Falcon-512    vs  ECDH-P256 + ECDSA-P256
#   Level 3  (~AES-192)  ML-KEM-768  + ML-DSA-65     vs  ECDH-P384 + ECDSA-P384
#   Level 5  (~AES-256)  ML-KEM-1024 + ML-DSA-87     vs  ECDH-P521 + ECDSA-P521
#
# Each combo is pinned to CPU 0. Assumes isolate.sh has been applied.
#
# Usage:
#   ./sweep_hybrid_aligned.sh [trials]     # default 20
#
# Output:
#   results/hybrid_aligned.txt

set -e

TRIALS="${1:-20}"

[ -x ./handshake_hybrid ]           || { echo "missing ./handshake_hybrid";           exit 1; }
[ -x ./handshake_classical_hybrid ] || { echo "missing ./handshake_classical_hybrid"; exit 1; }

mkdir -p results
OUT="results/hybrid_aligned.txt"
> "$OUT"

TASKSET="taskset -c 0"

echo "=========================================================" | tee -a "$OUT"
echo "= Aligned hybrid handshake sweep — PQC vs Classical"      | tee -a "$OUT"
echo "= $(date -Iseconds 2>/dev/null || date)"                   | tee -a "$OUT"
echo "= Trials per combo: $TRIALS"                               | tee -a "$OUT"
echo "=========================================================" | tee -a "$OUT"

# Level, PQC KEM, PQC sig, ECDH curve
LEVELS=(
    "1:ML-KEM-512:Falcon-512:P-256"
    "3:ML-KEM-768:ML-DSA-65:P-384"
    "5:ML-KEM-1024:ML-DSA-87:P-521"
)

for entry in "${LEVELS[@]}"; do
    IFS=':' read -r level kem sig curve <<< "$entry"

    echo ""                                                          | tee -a "$OUT"
    echo "### Level $level"                                          | tee -a "$OUT"
    echo "### ---------------------------------------"               | tee -a "$OUT"

    echo ""                                                          | tee -a "$OUT"
    echo "----- PQC hybrid: $kem + $sig -----"                       | tee -a "$OUT"
    $TASKSET ./handshake_hybrid "$kem" "$sig" "$TRIALS"  2>&1 | tee -a "$OUT"

    echo ""                                                          | tee -a "$OUT"
    echo "----- Classical hybrid: ECDH-$curve + ECDSA-$curve -----"  | tee -a "$OUT"
    $TASKSET ./handshake_classical_hybrid "$curve" "$TRIALS" 2>&1 | tee -a "$OUT"
done

echo ""                                                              | tee -a "$OUT"
echo "Done. Results in $OUT"                                        | tee -a "$OUT"