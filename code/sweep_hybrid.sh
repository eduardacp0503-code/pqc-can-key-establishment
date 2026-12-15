#!/bin/bash
# sweep_hybrid.sh
#
# Tests all combinations of (KEM, signature) = 3 x 3 = 9 hybrid setups.
# Each runs the authenticated handshake: KEM_pk is signed, ECU1 verifies before encap.
#
# Usage:
#   ./sweep_hybrid.sh [trials] [--realistic <syncan_csv>]
#
# Examples:
#   ./sweep_hybrid.sh 20
#   ./sweep_hybrid.sh 20 --realistic datasets/train_1.csv

set -e

TRIALS="${1:-20}"
REALISTIC=""
DATASET=""

if [ "$2" = "--realistic" ] && [ -n "$3" ]; then
    REALISTIC=1
    DATASET="$3"
    if [ ! -f "$DATASET" ]; then
        echo "Dataset not found: $DATASET"
        exit 1
    fi
fi

KEMS=("ML-KEM-512" "ML-KEM-768" "ML-KEM-1024")
SIGS=("Falcon-512" "ML-DSA-44" "SLH_DSA_PURE_SHA2_128S" "ECDSA-P256")

if [ ! -x ./handshake_hybrid ]; then
    echo "handshake_hybrid not built. Run: gcc -O2 -o handshake_hybrid handshake_hybrid.c -loqs -lcrypto"
    exit 1
fi

mkdir -p results

OUT="results/sweep_hybrid.txt"
[ "$REALISTIC" = "1" ] && OUT="results/sweep_hybrid_realistic.txt"
> "$OUT"

echo "=== Hybrid sweep ===" | tee -a "$OUT"
echo "Trials per combination: $TRIALS" | tee -a "$OUT"
[ "$REALISTIC" = "1" ] && echo "Background load: $DATASET (SynCAN)" | tee -a "$OUT"
echo "" | tee -a "$OUT"

for kem in "${KEMS[@]}"; do
    for sig in "${SIGS[@]}"; do
        echo "###" | tee -a "$OUT"
        echo "### KEM=$kem  SIG=$sig" | tee -a "$OUT"
        echo "###" | tee -a "$OUT"

        # SLH-DSA-128S takes ~2s per sign x trials; pad replayer duration generously
        DURATION_MS=90000
        if [ "$REALISTIC" = "1" ]; then
            ./dataset_replayer "$DATASET" --loop --duration_ms "$DURATION_MS" --speed 0.001 &
            REPLAYER_PID=$!
            sleep 1
        fi

        ./handshake_hybrid "$kem" "$sig" "$TRIALS" 2>&1 | tee -a "$OUT"

        if [ "$REALISTIC" = "1" ]; then
            kill $REPLAYER_PID 2>/dev/null || true
            wait $REPLAYER_PID 2>/dev/null || true
        fi

        echo "" | tee -a "$OUT"
    done
done

echo "Done. Results in $OUT"