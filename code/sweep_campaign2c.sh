#!/bin/bash
# sweep_campaign2c.sh — campaign 2 matrix with the deep CPU idle state disabled.
#
# Campaign 2b showed that the cpu-sleep idle state (exit latency 1500 us on
# this board) inflates the steady-state latencies when ECU1 and ECU2 run on
# separate cores. This sweep repeats the steady and on-demand passes of
# campaign 2 (4 KEMs x 8 SIGs, CAN FD and CAN XL, plus KEM-only) with idle
# states >= 1 disabled on all cores, and restores them at the end.
#
# Run from code/ AFTER ./isolate.sh (as root).
# Usage: ./sweep_campaign2c.sh [trials=500]
# Output: results/campaign2c/trials.csv (tags noidle_steady_fd, noidle_steady_xl,
#         noidle_ondemand_fd, noidle_ondemand_xl, noidle_kemonly_fd, noidle_kemonly_xl)

set -o pipefail
TRIALS="${1:-500}"
OUT="results/campaign2c"
CSV="$OUT/trials.csv"
LOG="$OUT/campaign2c.log"
BIN="./handshake_matrix_v2"
mkdir -p "$OUT"; : > "$LOG"

gcc -O2 -Wno-deprecated-declarations -o handshake_matrix_v2 handshake_matrix_v2.c -loqs -lcrypto || exit 1
MTU=$(cat /sys/class/net/vcan0/mtu 2>/dev/null || echo 0)
[ "$MTU" = "2060" ] || { ip link set vcan0 down && ip link set vcan0 mtu 2060 && ip link set vcan0 up; }

KEMS=("ML-KEM-512" "ML-KEM-768" "ML-KEM-1024" "ECDH-P256")
SIGS=("ECDSA-P256" "ECDSA-P384" "ECDSA-P521" "Falcon-512" "Falcon-1024" "ML-DSA-44" "ML-DSA-65" "ML-DSA-87")
CPU="--cpu-ecu1 0 --cpu-ecu2 1"

restore() { for f in /sys/devices/system/cpu/cpu*/cpuidle/state[1-9]*/disable; do echo 0 > "$f"; done; echo "idle states restored" | tee -a "$LOG"; }
trap restore EXIT
for f in /sys/devices/system/cpu/cpu*/cpuidle/state[1-9]*/disable; do echo 1 > "$f"; done
{ echo "date: $(date -Iseconds)"; for d in /sys/devices/system/cpu/cpu*/cpuidle/state*; do echo "$d disable=$(cat $d/disable) name=$(cat $d/name)"; done; } | tee -a "$LOG"

run() { $BIN "$@" --dump "$CSV" >> "$LOG" 2>&1 || echo "FAILED: $*" | tee -a "$LOG"; }

for tr in fd xl; do
    X=""; [ "$tr" = "xl" ] && X="--xl"
    for k in "${KEMS[@]}"; do
        echo "kemonly $tr $k"; run "$k" NONE "$TRIALS" --warmup all $CPU $X --tag "noidle_kemonly_$tr"
        for s in "${SIGS[@]}"; do
            echo "steady $tr $k + $s";   run "$k" "$s" "$TRIALS" --warmup all $CPU $X --tag "noidle_steady_$tr"
            echo "ondemand $tr $k + $s"; run "$k" "$s" "$TRIALS" --cold --warmup all $CPU $X --tag "noidle_ondemand_$tr"
        done
    done
done

echo "Done. Rows per tag:"
awk -F, 'NR>1{c[$1]++} END{for(k in c) printf "  %-20s %d\n", k, c[k]}' "$CSV"
grep -c "FAILED" "$LOG"
