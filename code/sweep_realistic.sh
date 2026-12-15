#!/bin/bash
# sweep_realistic.sh
#
# Runs the PQC handshake under realistic background load from a SynCAN CSV.
# Replaces the synthetic uniform-fps noise generator with a dataset replay.
#
# Usage:
#   ./sweep_realistic.sh <syncan_csv> [alg] [trials]
#
# Example:
#   ./sweep_realistic.sh datasets/train_1.csv ML-KEM-768 20
#
# Output: sweep_realistic.txt with handshake stats under realistic load

set -e

DATASET="${1:?Usage: $0 <syncan_csv> [alg] [trials]}"
ALG="${2:-ML-KEM-768}"
TRIALS="${3:-20}"
OUT="sweep_realistic.txt"

if [ ! -f "$DATASET" ]; then
    echo "Dataset not found: $DATASET"
    exit 1
fi

if [ ! -x ./dataset_replayer ]; then
    echo "dataset_replayer not built. Run: gcc -O2 -o dataset_replayer dataset_replayer.c"
    exit 1
fi

if [ ! -x ./handshake ]; then
    echo "handshake not built."
    exit 1
fi

echo "=== Realistic sweep ==="
echo "Dataset: $DATASET"
echo "Algorithm: $ALG"
echo "Trials: $TRIALS"
echo ""

# Total measurement window (give plenty of headroom for $TRIALS handshakes)
# Each handshake takes ~1 ms; with N=20 trials and warm-up overhead, ~5 seconds is safe.
DURATION_MS=10000

# Launch dataset replayer in background, looping the file
# --speed 0.001: SynCAN timestamps are in milliseconds, not seconds
./dataset_replayer "$DATASET" --loop --duration_ms "$DURATION_MS" --speed 0.001 &
REPLAYER_PID=$!

# Let it warm up the bus
sleep 1

# Now run the handshake under this load
# args: <alg> <noise_rate=0 since replayer is the noise> <n_trials>
./handshake "$ALG" 0 "$TRIALS" 2>&1 | tee "$OUT"

# Wait for replayer to finish (or kill it if still running)
wait $REPLAYER_PID 2>/dev/null || kill $REPLAYER_PID 2>/dev/null

echo ""
echo "Done. Results in $OUT"