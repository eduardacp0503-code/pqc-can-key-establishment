#!/bin/bash
# sweep_sig_fpu.sh — hardware-FPU vs soft-FPU signature comparison, isolated.
#
# Runs each signature algorithm twice: once with the standard sig_bench (uses
# the A53's hardware FPU + NEON) and once with sig_bench_soft (built with
# -mgeneral-regs-only — no FPU, no NEON). Output shows the penalty side by
# side per algorithm.
#
# Expected outcome:
#   Falcon-512   : 10-30× slower on soft-FPU (FP-heavy keygen + sign)
#   Falcon-1024  : same or worse
#   ML-DSA-*     : ~unchanged (integer-only)
#   ECDSA-*      : ~unchanged (uses OpenSSL bignum, not FP)
#
# Assumes isolate.sh has already been applied. Pins to CPU 0 via taskset.
#
# Usage:
#   ./sweep_sig_fpu.sh [trials]     # default 20

set -e

TRIALS="${1:-20}"

[ -x ./sig_bench ]      || { echo "missing ./sig_bench (HW-FPU baseline)"; exit 1; }
[ -x ./sig_bench_soft ] || { echo "missing ./sig_bench_soft (soft-FPU) — run build_liboqs_soft.sh first"; exit 1; }

mkdir -p results
OUT="results/sig_fpu_comparison.txt"
> "$OUT"

# Same list as sweep_aligned.sh — aligned by NIST security level
SIGS=(
    "Falcon-512:1:PQC"
    "ML-DSA-44:1:PQC"
    "ECDSA-P256:1:classical"
    "ML-DSA-65:3:PQC"
    "Falcon-1024:3:PQC"
    "ECDSA-P384:3:classical"
    "ML-DSA-87:5:PQC"
    "ECDSA-P521:5:classical"
)

echo "=========================================================" | tee -a "$OUT"
echo "= Signature sweep: HW-FPU vs soft-FPU"                     | tee -a "$OUT"
echo "= $(date -Iseconds 2>/dev/null || date)"                   | tee -a "$OUT"
echo "= Trials per configuration: $TRIALS"                       | tee -a "$OUT"
echo "=========================================================" | tee -a "$OUT"

for entry in "${SIGS[@]}"; do
    IFS=':' read -r alg level family <<< "$entry"

    echo ""                                            | tee -a "$OUT"
    echo "### $alg  (Level $level, $family)"           | tee -a "$OUT"
    echo "### ---------------------------------------" | tee -a "$OUT"

    echo "" | tee -a "$OUT"
    echo "----- HW-FPU baseline -----"                 | tee -a "$OUT"
    taskset -c 0 ./sig_bench "$alg" "$TRIALS" 2>&1 | tee -a "$OUT"

    echo "" | tee -a "$OUT"
    echo "----- Soft-FPU (no NEON) -----"              | tee -a "$OUT"
    taskset -c 0 ./sig_bench_soft "$alg" "$TRIALS" 2>&1 | tee -a "$OUT"
done

echo ""                                                | tee -a "$OUT"
echo "Done. Results in $OUT"                          | tee -a "$OUT"