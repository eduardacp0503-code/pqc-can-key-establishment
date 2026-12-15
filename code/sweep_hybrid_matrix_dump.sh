#!/bin/bash
# sweep_hybrid_matrix_dump.sh — same cross-matrix as sweep_hybrid_matrix.sh,
# but each combo also dumps its per-trial latencies to a single CSV.
#
# Output:
#     results/hybrid_matrix.txt            — human-readable log (as before)
#     results/hybrid_matrix_trials.csv     — one row per trial
#         columns: kem, sig, trial, hs_us, sign_us, verify_us, encaps_us, decaps_us
#
# 4 KEMs × 8 SIGs × 20 trials = 640 rows in the CSV (plus header).
#
# Usage:
#     ./sweep_hybrid_matrix_dump.sh [trials]     # default 20
#
# Isolation:
#     Assumes isolate.sh has been applied.

set -e

TRIALS="${1:-20}"

[ -x ./handshake_matrix ] || { echo "missing ./handshake_matrix — rebuild with the --dump-capable source"; exit 1; }

mkdir -p results
LOG="results/hybrid_matrix.txt"
DUMP="results/hybrid_matrix_trials.csv"
> "$LOG"
> "$DUMP"

TASKSET="taskset -c 0"

KEMS=("ML-KEM-512" "ML-KEM-768" "ML-KEM-1024" "ECDH-P256")
SIGS=("ECDSA-P256" "ECDSA-P384" "ECDSA-P521" \
      "Falcon-512" "Falcon-1024" \
      "ML-DSA-44" "ML-DSA-65" "ML-DSA-87")

TOTAL=$(( ${#KEMS[@]} * ${#SIGS[@]} ))

{
    echo "========================================================="
    echo "= Hybrid handshake matrix — per-trial dump enabled"
    echo "= $(date -Iseconds 2>/dev/null || date)"
    echo "= Trials per combo: $TRIALS   |   Total combos: $TOTAL"
    echo "= Aggregate log: $LOG"
    echo "= Per-trial CSV: $DUMP"
    echo "========================================================="
} | tee -a "$LOG"

idx=0
for kem in "${KEMS[@]}"; do
    echo ""                                              | tee -a "$LOG"
    echo "### KEM: $kem"                                 | tee -a "$LOG"
    echo "### ---------------------------------------"   | tee -a "$LOG"

    for sig in "${SIGS[@]}"; do
        idx=$((idx+1))
        echo ""                                          | tee -a "$LOG"
        echo "----- [$idx/$TOTAL]  $kem  +  $sig -----"  | tee -a "$LOG"
        $TASKSET ./handshake_matrix "$kem" "$sig" "$TRIALS" --dump "$DUMP" 2>&1 | tee -a "$LOG"
    done
done

echo ""                                          | tee -a "$LOG"
echo "Done."                                     | tee -a "$LOG"
echo "  Aggregate: $LOG"                         | tee -a "$LOG"
echo "  Per-trial: $DUMP  ($(wc -l < "$DUMP") lines incl. header)" | tee -a "$LOG"