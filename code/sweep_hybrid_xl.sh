#!/bin/bash
# sweep_hybrid_xl.sh
#
# Hybrid (KEM+SIG) handshake sweep on CAN XL.
# 3 ML-KEM × 3 viable signatures = 9 combinations.
#
# Usage:
#   ./sweep_hybrid_xl.sh [trials] [--realistic <csv>]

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
SIGS=("Falcon-512" "ML-DSA-44" "ECDSA-P256")

if [ ! -x ./handshake_hybrid_xl ]; then
    echo "handshake_hybrid_xl not built. Run: gcc -O2 -o handshake_hybrid_xl handshake_hybrid_xl.c -loqs -lcrypto"
    exit 1
fi

mkdir -p results

OUT="results/sweep_hybrid_xl_idle.txt"
[ "$REALISTIC" = "1" ] && OUT="results/sweep_hybrid_xl_realistic.txt"
> "$OUT"

echo "=== Hybrid XL sweep ===" | tee -a "$OUT"
echo "Trials per combination: $TRIALS" | tee -a "$OUT"
[ "$REALISTIC" = "1" ] && echo "Background load: $DATASET" | tee -a "$OUT"
echo "" | tee -a "$OUT"

for kem in "${KEMS[@]}"; do
    for sig in "${SIGS[@]}"; do
        echo "###" | tee -a "$OUT"
        echo "### KEM=$kem  SIG=$sig" | tee -a "$OUT"
        echo "###" | tee -a "$OUT"

        DURATION_MS=90000
        if [ "$REALISTIC" = "1" ]; then
            ./dataset_replayer "$DATASET" --loop --duration_ms "$DURATION_MS" --speed 0.001 &
            REPLAYER_PID=$!
            sleep 1
        fi

        ./handshake_hybrid_xl "$kem" "$sig" "$TRIALS" 2>&1 | tee -a "$OUT"

        if [ "$REALISTIC" = "1" ]; then
            kill $REPLAYER_PID 2>/dev/null || true
            wait $REPLAYER_PID 2>/dev/null || true
        fi

        echo "" | tee -a "$OUT"
    done
done

echo "Done. Results in $OUT"
