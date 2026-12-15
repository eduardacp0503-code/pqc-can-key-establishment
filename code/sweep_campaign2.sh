#!/bin/bash
# sweep_campaign2.sh — measurement campaign 2 (handshake_matrix_v2).
#
# Run from code/ AFTER `sudo ./isolate.sh`.
#
# Usage:
#   ./sweep_campaign2.sh [trials=500] [startup_reps=30]
#   PASSES="D" ./sweep_campaign2.sh            # re-run a single pass
#   PASSES="C D E" ./sweep_campaign2.sh 500 30
#
# Passes (default: all "A B C D E F G H"):
#   A env        record_env.sh -> results/campaign2/env.txt
#   B legacy_fd  taskset -c 0, no cpu options, warmup keygen, FD, 4 KEMs x 8 SIGs
#                (replicates the paper's pinned matrix, larger n)
#   C steady_fd  --warmup all --cpu-ecu1 0 --cpu-ecu2 1, FD, 4x8
#   D steady_xl  same as C with --xl
#   E kemonly    sig NONE, 4 KEMs, steady options; FD (kemonly_fd) and XL (kemonly_xl)
#   F ondemand   --cold --warmup all + cpus; FD (ondemand_fd) and XL (ondemand_xl), 4x8
#   G startup    --cold --warmup none + cpus, trials=1, repeated R times per combo
#                (fresh process each time); FD (startup_fd) and XL (startup_xl), 4x8.
#                Trial index is always 0; the repetition count is the number of rows.
#   H fpu        ./sweep_sig_fpu.sh 200 if ./sig_bench_soft exists (else skipped)
#
# Output (results/campaign2/):
#   env.txt, pass_<X>_<name>.log (one per pass), trials.csv (all passes; the
#   `tag` column tells them apart), sig_fpu_comparison.txt (pass H).
#   Re-running a pass REPLACES its rows in trials.csv (rows with the same tag are
#   purged first); other passes are untouched.
#
# Rough time estimate (Cortex-A53 @ 1.5 GHz; handshakes take a few ms each,
# slow combos such as Falcon sign / ML-DSA-87 take tens of ms):
#   B, C, D, F : 32 combos x trials handshakes each  ~ 5-25 min per pass at 500 trials
#                (F, F-XL add keygen+sign inside the window; cost comparable to the
#                above since keygen/sign were already executed outside the window)
#   E          : 4 KEMs x 2 transports, a few minutes
#   G          : 32 combos x 2 transports x R fresh processes (= 1920 runs at R=30),
#                dominated by process start-up + liboqs/OpenSSL init + long-term SIG
#                keygen (Falcon-1024 keygen is slow): roughly 20-60 min
#   H          : a few minutes
# A failing combo is logged ("FAILED: ...") and the campaign continues.

set -eo pipefail

TRIALS="${1:-500}"
REPS="${2:-30}"
PASSES="${PASSES:-A B C D E F G H}"

OUT="results/campaign2"
CSV="$OUT/trials.csv"
BIN="./handshake_matrix_v2"

KEMS=("ML-KEM-512" "ML-KEM-768" "ML-KEM-1024" "ECDH-P256")
SIGS=("ECDSA-P256" "ECDSA-P384" "ECDSA-P521" \
      "Falcon-512" "Falcon-1024" \
      "ML-DSA-44" "ML-DSA-65" "ML-DSA-87")

STEADY_OPTS="--warmup all --cpu-ecu1 0 --cpu-ecu2 1"

mkdir -p "$OUT"

# Always rebuild, so the binary matches the current source (the board clock
# may be wrong, which makes mtime comparisons unreliable).
echo "Building $BIN ..."
gcc -O2 -Wno-deprecated-declarations -o handshake_matrix_v2 handshake_matrix_v2.c -loqs -lcrypto

# vcan0 must accept CAN XL frames (MTU 2060); after a reboot it comes back as 72.
MTU=$(cat /sys/class/net/vcan0/mtu 2>/dev/null || echo 0)
if [ "$MTU" != "2060" ]; then
    echo "vcan0 MTU is $MTU; setting it to 2060 (CAN XL) ..."
    ip link set vcan0 down && ip link set vcan0 mtu 2060 && ip link set vcan0 up \
        || { echo "Could not set vcan0 MTU to 2060 (run as root)."; exit 1; }
fi
echo "vcan0 MTU: $(cat /sys/class/net/vcan0/mtu)"

in_passes() { case " $PASSES " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }

# Remove existing rows of the given tags from the CSV (keeps header).
purge_tags() {
    [ -s "$CSV" ] || return 0
    local pat="" t
    for t in "$@"; do pat="$pat|$t"; done
    pat="${pat#|}"
    awk -F, -v pat="^($pat)$" 'NR==1 || $1 !~ pat' "$CSV" > "$CSV.tmp" && mv "$CSV.tmp" "$CSV"
}

# run_matrix <log> <tag> <prefix> <kem_list_name> <sig_list_name> <reps> <trials> [opts...]
#   prefix: command prefix (e.g. "taskset -c 0" or "")
#   lists are passed by array NAME (bash nameref-free: eval)
run_matrix() {
    local log="$1" tag="$2" prefix="$3" kname="$4" sname="$5" reps="$6" trials="$7"
    shift 7
    local opts=("$@")
    local kems sigs
    eval "kems=(\"\${${kname}[@]}\")"
    eval "sigs=(\"\${${sname}[@]}\")"
    local total=$(( ${#kems[@]} * ${#sigs[@]} ))
    local idx=0 kem sig rep
    {
        echo "========================================================="
        echo "= tag=$tag  trials=$trials  reps=$reps  combos=$total"
        echo "= prefix='$prefix'  opts='${opts[*]}'"
        echo "= $(date -Iseconds 2>/dev/null || date)"
        echo "========================================================="
    } | tee -a "$log"
    for kem in "${kems[@]}"; do
        for sig in "${sigs[@]}"; do
            idx=$((idx+1))
            echo "----- [$idx/$total] ($tag) $kem + $sig -----" | tee -a "$log"
            if [ "$reps" -le 1 ]; then
                $prefix $BIN "$kem" "$sig" "$trials" "${opts[@]}" --dump "$CSV" --tag "$tag" 2>&1 | tee -a "$log" \
                    || echo "FAILED: $tag $kem $sig" | tee -a "$log"
            else
                # startup pass: many fresh processes; keep terminal quiet, log only
                for rep in $(seq 1 "$reps"); do
                    $prefix $BIN "$kem" "$sig" "$trials" "${opts[@]}" --dump "$CSV" --tag "$tag" >> "$log" 2>&1 \
                        || echo "FAILED: $tag $kem $sig rep=$rep" | tee -a "$log"
                done
                echo "      done $reps reps"
            fi
        done
    done
}

SIGS_NONE=("NONE")

# ---------------------------------------------------------------- A
if in_passes A; then
    echo "##### Pass A: env"
    ./record_env.sh "$OUT/env.txt" 2>&1 | tee -a "$OUT/pass_A_env.log" \
        || echo "FAILED: record_env" | tee -a "$OUT/pass_A_env.log"
fi

# ---------------------------------------------------------------- B
if in_passes B; then
    echo "##### Pass B: legacy_fd"
    purge_tags legacy_fd
    run_matrix "$OUT/pass_B_legacy_fd.log" legacy_fd "taskset -c 0" KEMS SIGS 1 "$TRIALS"
fi

# ---------------------------------------------------------------- C
if in_passes C; then
    echo "##### Pass C: steady_fd"
    purge_tags steady_fd
    run_matrix "$OUT/pass_C_steady_fd.log" steady_fd "" KEMS SIGS 1 "$TRIALS" $STEADY_OPTS
fi

# ---------------------------------------------------------------- D
if in_passes D; then
    echo "##### Pass D: steady_xl"
    purge_tags steady_xl
    run_matrix "$OUT/pass_D_steady_xl.log" steady_xl "" KEMS SIGS 1 "$TRIALS" $STEADY_OPTS --xl
fi

# ---------------------------------------------------------------- E
if in_passes E; then
    echo "##### Pass E: kemonly"
    purge_tags kemonly_fd kemonly_xl
    run_matrix "$OUT/pass_E_kemonly.log" kemonly_fd "" KEMS SIGS_NONE 1 "$TRIALS" $STEADY_OPTS
    run_matrix "$OUT/pass_E_kemonly.log" kemonly_xl "" KEMS SIGS_NONE 1 "$TRIALS" $STEADY_OPTS --xl
fi

# ---------------------------------------------------------------- F
if in_passes F; then
    echo "##### Pass F: ondemand"
    purge_tags ondemand_fd ondemand_xl
    run_matrix "$OUT/pass_F_ondemand.log" ondemand_fd "" KEMS SIGS 1 "$TRIALS" --cold --warmup all --cpu-ecu1 0 --cpu-ecu2 1
    run_matrix "$OUT/pass_F_ondemand.log" ondemand_xl "" KEMS SIGS 1 "$TRIALS" --cold --warmup all --cpu-ecu1 0 --cpu-ecu2 1 --xl
fi

# ---------------------------------------------------------------- G
if in_passes G; then
    echo "##### Pass G: startup (R=$REPS fresh processes per combo)"
    purge_tags startup_fd startup_xl
    run_matrix "$OUT/pass_G_startup.log" startup_fd "" KEMS SIGS "$REPS" 1 --cold --warmup none --cpu-ecu1 0 --cpu-ecu2 1
    run_matrix "$OUT/pass_G_startup.log" startup_xl "" KEMS SIGS "$REPS" 1 --cold --warmup none --cpu-ecu1 0 --cpu-ecu2 1 --xl
fi

# ---------------------------------------------------------------- H
if in_passes H; then
    echo "##### Pass H: fpu"
    if [ -x ./sig_bench_soft ]; then
        { ./sweep_sig_fpu.sh 200 2>&1 | tee -a "$OUT/pass_H_fpu.log"; } \
            || echo "FAILED: sweep_sig_fpu.sh" | tee -a "$OUT/pass_H_fpu.log"
        if [ -f results/sig_fpu_comparison.txt ]; then
            cp results/sig_fpu_comparison.txt "$OUT/"
        fi
    else
        echo "SKIPPED: ./sig_bench_soft not found (also needs ./sig_bench)."
        echo "  Build it with: sudo ./build_liboqs_soft.sh   (needs sig_bench.c in the cwd or /root/pqc-handshake)"
        echo "  then re-run:   PASSES=\"H\" ./sweep_campaign2.sh"
    fi
fi

# ---------------------------------------------------------------- summary
echo
echo "===== Row counts per tag in $CSV ====="
if [ -s "$CSV" ]; then
    awk -F, 'NR>1 {c[$1]++} END {for (t in c) printf "  %-16s %d\n", t, c[t]}' "$CSV" | sort
else
    echo "  (no CSV yet)"
fi
echo "Done. Copy $OUT back and run analysis/parse_campaign2.py"
