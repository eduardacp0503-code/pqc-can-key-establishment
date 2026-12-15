#!/bin/bash
# sweep_hybrid_fuzzy_fulltrace.sh
#
# Runs the HCRL Fuzzy trace end-to-end at natural (real-time) replay speed
# while cycling the handshake through the 15 safe combos in rotation. The
# experiment as a whole covers the full duration of the trace once.
#
# Design:
#   - dataset_replayer plays hcrl_fuzzy.csv at --speed 0.001 (real-time) for
#     the full duration of the trace (~92 minutes)
#   - a shell loop rotates through the 15 safe combos, running a small batch
#     of handshake trials per combo per rotation, appending every trial to
#     one CSV
#   - the loop stops when the replayer process exits
#
# Both crypto and null (--null) modes are executed sequentially.
#
# Total wall-clock: ~184 min (~3 h) — 92 min per mode.
#
# Usage:
#   ./sweep_hybrid_fuzzy_fulltrace.sh [batch_size] [timeout_ms] [duration_ms]
#     batch_size    trials per combo per rotation (default 50)
#     timeout_ms    per-recv timeout (default 100)
#     duration_ms   replayer duration cap (default 5540000 = ~92 min)
#
# Output:
#   results/hybrid_fuzzy_fulltrace_crypto.txt
#   results/hybrid_fuzzy_fulltrace_crypto_trials.csv
#   results/hybrid_fuzzy_fulltrace_null.txt
#   results/hybrid_fuzzy_fulltrace_null_trials.csv

set -e

BATCH="${1:-50}"
TIMEOUT_MS="${2:-100}"
DURATION_MS="${3:-5540000}"
CSV="datasets/hcrl/hcrl_fuzzy.csv"
SPEED="0.001"

[ -f "$CSV" ]                             || { echo "CSV not found: $CSV"; exit 1; }
[ -x ./handshake_matrix_probe ]           || { echo "missing ./handshake_matrix_probe — rebuild first"; exit 1; }
[ -x ./dataset_replayer ]                 || { echo "missing ./dataset_replayer"; exit 1; }

mkdir -p results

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

TOTAL=${#COMBOS[@]}

run_pass() {
    local mode="$1"
    local extra_flag="$2"
    local LOG="results/hybrid_fuzzy_fulltrace_${mode}.txt"
    local DUMP="results/hybrid_fuzzy_fulltrace_${mode}_trials.csv"
    > "$LOG"
    > "$DUMP"

    {
        echo "========================================================="
        echo "= Fuzzy full-trace sweep [mode=$mode]"
        echo "= $(date -Iseconds 2>/dev/null || date)"
        echo "= CSV:                 $CSV"
        echo "= Speed:               $SPEED (real-time)"
        echo "= Replayer duration:   $DURATION_MS ms (~$((DURATION_MS/60000)) min)"
        echo "= Batch per combo:     $BATCH trials"
        echo "= Combos in rotation:  $TOTAL"
        echo "= Timeout per recv:    $TIMEOUT_MS ms"
        echo "========================================================="
    } | tee -a "$LOG"

    # Start the replayer in the background for the full trace duration.
    ./dataset_replayer "$CSV" --duration_ms "$DURATION_MS" --speed "$SPEED" \
        > /dev/null 2>&1 &
    local REPLAYER_PID=$!

    # Let the replayer warm up.
    sleep 0.5

    local rotation=0
    local start_ts=$(date +%s)

    # Rotate through combos while the replayer is alive.
    while kill -0 "$REPLAYER_PID" 2>/dev/null; do
        rotation=$((rotation + 1))
        local elapsed_s=$(( $(date +%s) - start_ts ))
        {
            echo ""
            echo "----- rotation $rotation  (elapsed ${elapsed_s} s of $((DURATION_MS/1000)) s) -----"
        } | tee -a "$LOG"

        for combo in "${COMBOS[@]}"; do
            IFS=":" read -r kem sig <<< "$combo"
            # Re-check replayer between combos so we exit promptly at the end.
            kill -0 "$REPLAYER_PID" 2>/dev/null || break
            $TASKSET ./handshake_matrix_probe "$kem" "$sig" "$BATCH" \
                --dump "$DUMP" --timeout_ms "$TIMEOUT_MS" $extra_flag \
                >> "$LOG" 2>&1
        done
    done

    wait "$REPLAYER_PID" 2>/dev/null || true

    {
        echo ""
        echo "Done ($mode). Completed $rotation rotations."
        echo "  Log:            $LOG"
        echo "  Per-trial CSV:  $DUMP  ($(wc -l < "$DUMP") lines)"
    } | tee -a "$LOG"
}

echo ""
echo "############ PART 1: CRYPTO (~92 min) ############"
run_pass "crypto" ""

echo ""
echo "############ PART 2: NULL (~92 min) ############"
run_pass "null" "--null"

echo ""
echo "All done."
echo "  crypto:  results/hybrid_fuzzy_fulltrace_crypto.txt (+.csv)"
echo "  null:    results/hybrid_fuzzy_fulltrace_null.txt   (+.csv)"
