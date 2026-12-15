#!/bin/bash
# sweep_hybrid_matrix_load.sh — full hybrid matrix (4 KEMs x 8 sigs)
# with background CAN traffic replayed from a dataset.
#
# Replays a SynCAN or HCRL CSV on vcan0 while the handshake runs, so each
# trial has to arbitrate against real automotive traffic — the missing
# component in last sweep's isolated runs.
#
# Usage:
#   ./sweep_hybrid_matrix_load.sh <dataset.csv> [trials] [--syncan|--hcrl] [tag]
#
# Arguments:
#   <dataset.csv>  Path to CSV to replay (SynCAN or HCRL format)
#   [trials]       Trials per combo (default 20)
#   [--syncan]     Timestamps in ms (SynCAN default) — replayer speed 0.001
#   [--hcrl]       Timestamps in s (HCRL default)   — replayer speed 1.0
#   [tag]          Suffix for output filename (default = dataset basename)
#
# Examples:
#   ./sweep_hybrid_matrix_load.sh /root/datasets/train_1.csv 20 --syncan syncan
#   ./sweep_hybrid_matrix_load.sh /root/datasets/hcrl_normal.csv 20 --hcrl hcrl
#
# Output:
#   results/hybrid_matrix_<tag>.txt
#
# NOTE: does NOT apply isolate.sh — the whole point is to expose the
# handshake to competing bus traffic. Only pin the handshake process to
# CPU 0 (taskset).

set -e

DATASET="${1:?Usage: $0 <dataset.csv> [trials] [--syncan|--hcrl] [tag]}"
TRIALS="${2:-20}"
MODE="${3:---syncan}"
TAG="${4:-$(basename "$DATASET" .csv)}"

case "$MODE" in
    --syncan) SPEED=0.001 ;;   # SynCAN: ms timestamps
    --hcrl)   SPEED=1.0   ;;   # HCRL: s timestamps
    *) echo "Unknown mode: $MODE (use --syncan or --hcrl)"; exit 1 ;;
esac

[ -f "$DATASET" ] || { echo "Dataset not found: $DATASET"; exit 1; }
[ -x ./handshake_matrix ]  || { echo "missing ./handshake_matrix";  exit 1; }
[ -x ./dataset_replayer ]  || { echo "missing ./dataset_replayer";  exit 1; }

mkdir -p results
OUT="results/hybrid_matrix_${TAG}.txt"
> "$OUT"

TASKSET="taskset -c 0"

KEMS=("ML-KEM-512" "ML-KEM-768" "ML-KEM-1024" "ECDH-P256")
SIGS=("ECDSA-P256" "ECDSA-P384" "ECDSA-P521" \
      "Falcon-512" "Falcon-1024" \
      "ML-DSA-44" "ML-DSA-65" "ML-DSA-87")

TOTAL=$(( ${#KEMS[@]} * ${#SIGS[@]} ))

# Generous replayer window per combo — SLH is off the table, but ECDSA-P521
# hybrid is the slowest at ~90 ms/trial * 20 trials = ~2 s. 30 s per combo is
# more than enough headroom.
DURATION_MS=30000

{
    echo "========================================================="
    echo "= Hybrid matrix under dataset load — $TAG"
    echo "= Dataset: $DATASET"
    echo "= Replayer speed: $SPEED  |  window per combo: ${DURATION_MS} ms"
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
        echo "----- [$idx/$TOTAL]  $kem  +  $sig  (under $TAG load) -----" | tee -a "$OUT"

        ./dataset_replayer "$DATASET" --loop --duration_ms "$DURATION_MS" --speed "$SPEED" &
        REPLAYER_PID=$!
        sleep 1

        $TASKSET ./handshake_matrix "$kem" "$sig" "$TRIALS" 2>&1 | tee -a "$OUT"

        kill $REPLAYER_PID 2>/dev/null || true
        wait $REPLAYER_PID 2>/dev/null || true
    done
done

echo ""                              | tee -a "$OUT"
echo "Done. Results in $OUT"        | tee -a "$OUT"
