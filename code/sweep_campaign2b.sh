#!/bin/bash
# sweep_campaign2b.sh — three short follow-up tests of campaign 2 (~20-30 min).
#
# Run from code/ AFTER `./isolate.sh` (as root).
#
#   T1 fpu    : checks which liboqs sig_bench and sig_bench_soft load (ldd);
#               reruns sweep_sig_fpu.sh only if they load DIFFERENT libraries.
#   T2 rng    : first handshake of a fresh process (--cold --warmup none),
#               with and without --preinit-rng (random bytes drawn once before
#               the loop, no KEM/SIG operation). Tests whether the ~10 ms
#               first-call cost of ECU1 is random-generator setup.
#   T3 cpuidle: steady configuration (warm-up all, ECUs on cores 0/1) with the
#               CPU idle states enabled and then disabled (states >= 1), to test
#               whether the slower ECDSA combinations come from idle wake-up.
#               The idle states are restored at the end.
#
# Usage:  ./sweep_campaign2b.sh [trials=500] [reps=30]
#         TESTS="T2" ./sweep_campaign2b.sh      # run one test only
# Output: results/campaign2b/ (trials.csv, t1_fpu.txt, t3_cpuidle_states.txt, logs)

set -o pipefail
TRIALS="${1:-500}"
REPS="${2:-30}"
TESTS="${TESTS:-T1 T2 T3}"
OUT="results/campaign2b"
CSV="$OUT/trials.csv"
BIN="./handshake_matrix_v2"
mkdir -p "$OUT"

echo "Building $BIN ..."
gcc -O2 -Wno-deprecated-declarations -o handshake_matrix_v2 handshake_matrix_v2.c -loqs -lcrypto || exit 1

MTU=$(cat /sys/class/net/vcan0/mtu 2>/dev/null || echo 0)
if [ "$MTU" != "2060" ]; then
    ip link set vcan0 down && ip link set vcan0 mtu 2060 && ip link set vcan0 up || { echo "vcan0 MTU"; exit 1; }
fi

in_tests() { case " $TESTS " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }
run() {  # run <log> <args...>
    local log="$1"; shift
    $BIN "$@" --dump "$CSV" >> "$log" 2>&1 || echo "FAILED: $*" | tee -a "$log"
}

# ------------------------------------------------------------------ T1
if in_tests T1; then
    F="$OUT/t1_fpu.txt"; : > "$F"
    echo "== T1: libraries loaded ==" | tee -a "$F"
    for b in ./sig_bench ./sig_bench_soft; do
        echo "--- $b" | tee -a "$F"
        if [ -x "$b" ]; then ldd "$b" | grep -i oqs | tee -a "$F"; else echo "missing $b" | tee -a "$F"; fi
    done
    A=$(ldd ./sig_bench 2>/dev/null | grep -i oqs | awk '{print $3}')
    B=$(ldd ./sig_bench_soft 2>/dev/null | grep -i oqs | awk '{print $3}')
    if [ -n "$B" ] && [ "$A" != "$B" ]; then
        echo "Different libraries: rerunning sweep_sig_fpu.sh 200" | tee -a "$F"
        ./sweep_sig_fpu.sh 200 >> "$F" 2>&1 && cp results/sig_fpu_comparison.txt "$OUT/sig_fpu_comparison.txt"
    else
        echo "SAME library (or soft binary missing): the soft-FPU result is not valid." | tee -a "$F"
        echo "Rebuild with ./build_liboqs_soft.sh, check ldd again, then: TESTS=T1 ./sweep_campaign2b.sh" | tee -a "$F"
    fi
fi

COMBOS_RNG=("ML-KEM-768 Falcon-512" "ML-KEM-768 ML-DSA-44" "ML-KEM-768 ECDSA-P256" "ECDH-P256 Falcon-512")
# third token: fd or xl (xl rows get the tag suffix _xl). KEM-only XL tests the bimodality.
COMBOS_IDLE=("ML-KEM-768 Falcon-512 fd" "ML-KEM-768 ML-DSA-44 fd" "ML-KEM-768 ECDSA-P256 fd" "ML-KEM-768 ECDSA-P384 fd" "ECDH-P256 Falcon-512 fd"              "ML-KEM-768 NONE xl" "ML-KEM-512 NONE xl" "ML-KEM-768 ML-DSA-44 xl" "ECDH-P256 Falcon-1024 xl")

# ------------------------------------------------------------------ T2
if in_tests T2; then
    L="$OUT/t2_rng.log"; : > "$L"
    for c in "${COMBOS_RNG[@]}"; do
        set -- $c
        echo "T2: $1 + $2 ($REPS x 2 processes)"
        for r in $(seq 1 "$REPS"); do   # interleaved: baseline, then preinit
            run "$L" "$1" "$2" 1 --cold --warmup none --cpu-ecu1 0 --cpu-ecu2 1 --tag startup_base
            run "$L" "$1" "$2" 1 --cold --warmup none --preinit-rng --cpu-ecu1 0 --cpu-ecu2 1 --tag startup_rng
        done
    done
fi

# ------------------------------------------------------------------ T3
if in_tests T3; then
    L="$OUT/t3_cpuidle.log"; : > "$L"
    S="$OUT/t3_cpuidle_states.txt"; : > "$S"
    for d in /sys/devices/system/cpu/cpu0/cpuidle/state*; do
        echo "$(basename $d): name=$(cat $d/name) latency_us=$(cat $d/latency) disable=$(cat $d/disable)" | tee -a "$S"
    done
    if [ ! -d /sys/devices/system/cpu/cpu0/cpuidle/state1 ]; then
        echo "No idle state >= 1 exposed: T3 skipped." | tee -a "$S"
    else
        for c in "${COMBOS_IDLE[@]}"; do
            set -- $c; X=""; T="idle_on"; [ "$3" = "xl" ] && { X="--xl"; T="idle_on_xl"; }
            echo "T3 idle ON : $1 + $2 ($3)"
            run "$L" "$1" "$2" "$TRIALS" --warmup all --cpu-ecu1 0 --cpu-ecu2 1 $X --tag "$T"
        done
        for f in /sys/devices/system/cpu/cpu*/cpuidle/state[1-9]*/disable; do echo 1 > "$f"; done
        echo "idle states >= 1 disabled" | tee -a "$S"
        for c in "${COMBOS_IDLE[@]}"; do
            set -- $c; X=""; T="idle_off"; [ "$3" = "xl" ] && { X="--xl"; T="idle_off_xl"; }
            echo "T3 idle OFF: $1 + $2 ($3)"
            run "$L" "$1" "$2" "$TRIALS" --warmup all --cpu-ecu1 0 --cpu-ecu2 1 $X --tag "$T"
        done
        for f in /sys/devices/system/cpu/cpu*/cpuidle/state[1-9]*/disable; do echo 0 > "$f"; done
        echo "idle states restored" | tee -a "$S"
    fi
fi

echo "Done. Rows per tag:"
[ -s "$CSV" ] && awk -F, 'NR>1{c[$1]++} END{for(k in c) printf "  %-14s %d\n", k, c[k]}' "$CSV"
grep -h "FAILED" "$OUT"/*.log 2>/dev/null | head
