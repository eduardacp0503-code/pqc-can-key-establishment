#!/bin/bash
# sweep_hybrid_fuzzy_confidence.sh
#
# High-confidence Fuzzy hang test at real-time trace speed. Runs each of the 15
# safe combos with N=1000 trials, both with full crypto and in --null control
# mode (skips all cryptographic operations while preserving wire sizes and
# recv patterns). The comparison isolates the source of robustness (protocol
# design vs. cryptography).
#
# Usage:
#   ./sweep_hybrid_fuzzy_confidence.sh [trials] [timeout_ms]
#
# Defaults: 1000 trials, 100 ms timeout per recv.
#
# Output (both files per mode):
#   results/hybrid_fuzzy_conf_crypto.txt
#   results/hybrid_fuzzy_conf_crypto_trials.csv
#   results/hybrid_fuzzy_conf_null.txt
#   results/hybrid_fuzzy_conf_null_trials.csv

set -e

TRIALS="${1:-1000}"
TIMEOUT_MS="${2:-100}"
CSV="datasets/hcrl/hcrl_fuzzy.csv"
SPEED="0.001"   # real-time (Time column is in ms, replayer expects s)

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

# Enough replayer time to cover all trials of a single combo.
# Even null trials are ~1-5ms each, crypto trials ~2-20ms each. 40s is safe.
REPLAYER_DURATION_MS=40000

TOTAL=${#COMBOS[@]}

run_sweep() {
    local mode="$1"
    local extra_flag="$2"
    local LOG="results/hybrid_fuzzy_conf_${mode}.txt"
    local DUMP="results/hybrid_fuzzy_conf_${mode}_trials.csv"
    > "$LOG"
    > "$DUMP"

    {
        echo "========================================================="
        echo "= Fuzzy confidence sweep [mode=$mode]"
        echo "= $(date -Iseconds 2>/dev/null || date)"
        echo "= CSV:                  $CSV"
        echo "= Replayer speed:       $SPEED  (real-time)"
        echo "= Trials per combo:     $TRIALS"
        echo "= Timeout per recv:     $TIMEOUT_MS ms"
        echo "= Replayer duration:    $REPLAYER_DURATION_MS ms"
        echo "= Combos:               $TOTAL"
        echo "= Per-trial dump:       $DUMP"
        echo "========================================================="
    } | tee -a "$LOG"

    local idx=0
    for combo in "${COMBOS[@]}"; do
        IFS=":" read -r kem sig <<< "$combo"
        idx=$((idx+1))

        echo ""                                                        | tee -a "$LOG"
        echo "----- [$idx/$TOTAL]  $kem  +  $sig  [$mode] -----"       | tee -a "$LOG"

        ./dataset_replayer "$CSV" --loop \
            --duration_ms "$REPLAYER_DURATION_MS" --speed "$SPEED" \
            > /dev/null 2>&1 &
        local REPLAYER_PID=$!

        sleep 0.2

        $TASKSET ./handshake_matrix_probe "$kem" "$sig" "$TRIALS" \
            --dump "$DUMP" --timeout_ms "$TIMEOUT_MS" $extra_flag 2>&1 | tee -a "$LOG"

        kill $REPLAYER_PID 2>/dev/null || true
        wait $REPLAYER_PID 2>/dev/null || true
    done

    echo ""                                                            | tee -a "$LOG"
    echo "Done ($mode)."                                               | tee -a "$LOG"
    echo "  Log:            $LOG"                                      | tee -a "$LOG"
    echo "  Per-trial CSV:  $DUMP ($(wc -l < "$DUMP") lines)"          | tee -a "$LOG"
}

echo ""
echo "############ PART 1: CRYPTO ############"
run_sweep "crypto" ""

echo ""
echo "############ PART 2: NULL (no crypto) ############"
run_sweep "null" "--null"

echo ""
echo "All done."
echo "  crypto:  results/hybrid_fuzzy_conf_crypto.txt (+.csv)"
echo "  null:    results/hybrid_fuzzy_conf_null.txt   (+.csv)"
