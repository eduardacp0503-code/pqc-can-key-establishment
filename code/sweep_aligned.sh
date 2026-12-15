#!/bin/bash
# sweep_aligned.sh — run KEMs and signatures aligned by NIST security level.
#
# Answers Paula's ask: "no mixing across levels". Each level compares only
# algorithms claiming the same security strength (~AES-128 / 192 / 256).
#
# Runs the handshake binaries pinned to CPU 0 (via taskset) so measurements
# are not polluted by scheduler jitter. Assumes isolate.sh has already been
# applied.
#
# Usage:
#   ./sweep_aligned.sh [trials]           # default 20
#   ./sweep_aligned.sh 20 --skip-rsa15360 # skip the ~20-min RSA-15360 keygen
#   ./sweep_aligned.sh 20 --kems-only     # skip signature sweep
#   ./sweep_aligned.sh 20 --sigs-only     # skip KEM sweep
#
# Outputs (one file per level):
#   results/aligned_L1.txt
#   results/aligned_L3.txt
#   results/aligned_L5.txt

set -e

TRIALS="${1:-20}"
SKIP_RSA15360=0
DO_KEMS=1
DO_SIGS=1
for arg in "$@"; do
    case "$arg" in
        --skip-rsa15360) SKIP_RSA15360=1 ;;
        --kems-only) DO_SIGS=0 ;;
        --sigs-only) DO_KEMS=0 ;;
    esac
done

# NIST security level layout
declare -A KEM_L1=([pqc]="ML-KEM-512"  [classical]="ECDH-P256 RSA-2048")
declare -A KEM_L3=([pqc]="ML-KEM-768"  [classical]="ECDH-P384 RSA-3072")
declare -A KEM_L5=([pqc]="ML-KEM-1024" [classical]="ECDH-P521 RSA-15360")

declare -A SIG_L1=([pqc]="Falcon-512 ML-DSA-44" [classical]="ECDSA-P256")
declare -A SIG_L3=([pqc]="ML-DSA-65 Falcon-1024" [classical]="ECDSA-P384")
declare -A SIG_L5=([pqc]="ML-DSA-87"             [classical]="ECDSA-P521")

# Binaries — pinned to CPU 0 via taskset for stable measurement
TASKSET="taskset -c 0"
BIN_HS="$TASKSET ./handshake"                    # ML-KEM
BIN_HSC="$TASKSET ./handshake_classical"         # RSA / ECDH
BIN_SIG="$TASKSET ./sig_bench"                   # PQC & classical signatures

if [ ! -x ./handshake ] || [ ! -x ./handshake_classical ] || [ ! -x ./sig_bench ]; then
    echo "Missing binaries. Build first:"
    echo "  gcc -O2 -o handshake handshake.c -loqs"
    echo "  gcc -O2 -o handshake_classical handshake_classical.c -lcrypto"
    echo "  gcc -O2 -o sig_bench sig_bench.c -loqs -lcrypto"
    exit 1
fi

mkdir -p results

run_kem_level() {
    local level=$1
    local pqc_algs=$2
    local classical_algs=$3
    local out="results/aligned_L${level}_kem.txt"

    echo "========================================================="   | tee    "$out"
    echo "= KEM sweep — NIST security level $level"                    | tee -a "$out"
    echo "= $(date -Iseconds 2>/dev/null || date)"                     | tee -a "$out"
    echo "========================================================="   | tee -a "$out"

    for alg in $pqc_algs; do
        echo -e "\n--- $alg (PQC) ---"                                 | tee -a "$out"
        $BIN_HS "$alg" 0 "$TRIALS"                             2>&1 | tee -a "$out"
    done

    for alg in $classical_algs; do
        if [ "$alg" = "RSA-15360" ] && [ "$SKIP_RSA15360" = "1" ]; then
            echo -e "\n--- $alg SKIPPED (--skip-rsa15360) ---"          | tee -a "$out"
            continue
        fi
        echo -e "\n--- $alg (classical) ---"                            | tee -a "$out"
        [ "$alg" = "RSA-15360" ] && echo "NOTE: keygen ~20 s/trial × $TRIALS trials"  | tee -a "$out"
        $BIN_HSC "$alg" "$TRIALS"                              2>&1 | tee -a "$out"
    done

    echo -e "\nDone: $out"
}

run_sig_level() {
    local level=$1
    local pqc_algs=$2
    local classical_algs=$3
    local out="results/aligned_L${level}_sig.txt"

    echo "========================================================="   | tee    "$out"
    echo "= Signature sweep — NIST security level $level"              | tee -a "$out"
    echo "= $(date -Iseconds 2>/dev/null || date)"                     | tee -a "$out"
    echo "========================================================="   | tee -a "$out"

    for alg in $pqc_algs $classical_algs; do
        echo -e "\n--- $alg ---"                                        | tee -a "$out"
        $BIN_SIG "$alg" "$TRIALS"                              2>&1 | tee -a "$out"
    done

    echo -e "\nDone: $out"
}

if [ "$DO_KEMS" = "1" ]; then
    run_kem_level 1 "${KEM_L1[pqc]}" "${KEM_L1[classical]}"
    run_kem_level 3 "${KEM_L3[pqc]}" "${KEM_L3[classical]}"
    run_kem_level 5 "${KEM_L5[pqc]}" "${KEM_L5[classical]}"
fi

if [ "$DO_SIGS" = "1" ]; then
    run_sig_level 1 "${SIG_L1[pqc]}" "${SIG_L1[classical]}"
    run_sig_level 3 "${SIG_L3[pqc]}" "${SIG_L3[classical]}"
    run_sig_level 5 "${SIG_L5[pqc]}" "${SIG_L5[classical]}"
fi

echo -e "\nAll sweeps complete. Files in results/aligned_L*.txt"