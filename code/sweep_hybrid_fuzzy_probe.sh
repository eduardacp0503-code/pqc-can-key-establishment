#!/bin/bash
# sweep_hybrid_fuzzy_probe.sh
#
# Runs the 15 SAFE combos under HCRL Fuzzy background traffic and measures
# where the handshake hangs when adversarial frames collide with the
# handshake IDs.
#
# Usage:
#   ./sweep_hybrid_fuzzy_probe.sh <csv> <replayer_speed> <tag> [trials] [timeout_ms]
#
# Examples:
#   Scenario A — full Fuzzy trace, compressed 100x (91 min -> ~55 s)
#     ./sweep_hybrid_fuzzy_probe.sh datasets/hcrl/hcrl_fuzzy.csv 0.00001 A_realistic 20 100
#   Scenario B — only 694 collision frames, compressed 100x (~24 s)
#     ./sweep_hybrid_fuzzy_probe.sh datasets/hcrl/hcrl_fuzzy_collisions.csv 0.00001 B_worstcase 20 100
#   Baseline — real-time (91 min) — probably no hangs, kept for completeness
#     ./sweep_hybrid_fuzzy_probe.sh datasets/hcrl/hcrl_fuzzy.csv 0.001 baseline_realtime 20 100
#
# Output:
#   results/hybrid_fuzzy_probe_<tag>.txt          — human log
#   results/hybrid_fuzzy_probe_<tag>_trials.csv   — per-trial dump

set -e

CSV="${1:?Usage: $0 <csv> <replayer_speed> <tag> [trials] [timeout_ms]}"
SPEED="${2:?missing speed (e.g. 0.001 for real-time, 0.00001 for 100x faster)}"
TAG="${3:?missing tag (short label for output filenames)}"
TRIALS="${4:-20}"
TIMEOUT_MS="${5:-100}"

[ -f "$CSV" ]                             || { echo "CSV not found: $CSV"; exit 1; }
[ -x ./handshake_matrix_probe ]           || { echo "missing ./handshake_matrix_probe — build first"; exit 1; }
[ -x ./dataset_replayer ]                 || { echo "missing ./dataset_replayer"; exit 1; }

mkdir -p results
LOG="results/hybrid_fuzzy_probe_${TAG}.txt"
DUMP="results/hybrid_fuzzy_probe_${TAG}_trials.csv"
> "$LOG"
> "$DUMP"

TASKSET="taskset -c 0"

COMBOS=(
    "ML-KEM-512:Falcon-512"
    "ML-KEM-512:Falcon-1024"
    "ML-KEM-512:ML-DSA-44"
    "ML-KEM-512:ML-DSA-65"
    "ML-KEM-512:ECDSA-P256"
    "ML-KEM-768:Falcon-512"
    "ML-KEM-768:Falcon-1024"
    "ML-KEM-768:ML-DSA-44"
    "ML-KEM-768:ML-DSA-65"
    "ML-KEM-1024:Falcon-512"
    "ML-KEM-1024:Falcon-1024"
    "ML-KEM-1024:ML-DSA-44"
    "ECDH-P256:Falcon-512"
    "ECDH-P256:Falcon-1024"
    "ECDH-P256:ML-DSA-44"
)

REPLAYER_DURATION_MS=$(( TRIALS * (10 + TIMEOUT_MS * 3) + 5000 ))
[ "$REPLAYER_DURATION_MS" -gt 60000 ] && REPLAYER_DURATION_MS=60000

TOTAL=${#COMBOS[@]}

{
    echo "========================================================="
    echo "= Hybrid probe under HCRL Fuzzy attack [tag=$TAG]"
    echo "= $(date -Iseconds 2>/dev/null || date)"
    echo "= CSV:                  $CSV"
    echo "= Replayer speed:       $SPEED"
    echo "= Trials per combo:     $TRIALS"
    echo "= Timeout per recv:     $TIMEOUT_MS ms"
    echo "= Replayer duration:    $REPLAYER_DURATION_MS ms"
    echo "= Safe combos:          $TOTAL"
    echo "= Per-trial dump:       $DUMP"
    echo "========================================================="
} | tee -a "$LOG"

idx=0
for combo in "${COMBOS[@]}"; do
    IFS=":" read -r kem sig <<< "$combo"
    idx=$((idx+1))

    echo ""                                                        | tee -a "$LOG"
    echo "----- [$idx/$TOTAL]  $kem  +  $sig -----"                | tee -a "$LOG"

    ./dataset_replayer "$CSV" --loop \
        --duration_ms "$REPLAYER_DURATION_MS" --speed "$SPEED" \
        > /dev/null 2>&1 &
    REPLAYER_PID=$!

    sleep 0.2

    $TASKSET ./handshake_matrix_probe "$kem" "$sig" "$TRIALS" \
        --dump "$DUMP" --timeout_ms "$TIMEOUT_MS" 2>&1 | tee -a "$LOG"

    kill $REPLAYER_PID 2>/dev/null || true
    wait $REPLAYER_PID 2>/dev/null || true
done

echo ""                                                            | tee -a "$LOG"
echo "Done."                                                       | tee -a "$LOG"
echo "  Log:            $LOG"                                      | tee -a "$LOG"
echo "  Per-trial CSV:  $DUMP ($(wc -l < "$DUMP") lines incl. header)" | tee -a "$LOG"