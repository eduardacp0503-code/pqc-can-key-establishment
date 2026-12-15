#!/bin/bash
# sweep_campaign2d.sh — reruns the campaign-2c blocks that were measured while
# the CPU was thermally throttled to 800 MHz (cpu-thermal passive trip 95 C;
# disabling the cpu-sleep idle state heats the SoC). Before each block the
# idle states are re-enabled until the temperature falls below COOL_MC; the
# block then runs with idle states >= 1 disabled. Temperature, frequency and
# cpufreq cooling state are logged before and after every block, so that any
# block measured below 1.3 GHz can be discarded.
#
# Run from code/ AFTER ./isolate.sh (as root).  Usage: ./sweep_campaign2d.sh [trials=500]
# Output: results/campaign2d/trials.csv (same noidle_* tags as campaign 2c),
#         results/campaign2d/blocks.csv (tag,kem,sig,temp_start,temp_end,freq_start,freq_end,cool_end)

set -o pipefail
TRIALS="${1:-500}"
COOL_MC=80000
OUT="results/campaign2d"; CSV="$OUT/trials.csv"; LOG="$OUT/campaign2d.log"; BL="$OUT/blocks.csv"
BIN="./handshake_matrix_v2"
mkdir -p "$OUT"; : > "$LOG"; echo "tag,kem,sig,temp_start,temp_end,freq_start,freq_end,cool_end" > "$BL"
gcc -O2 -Wno-deprecated-declarations -o handshake_matrix_v2 handshake_matrix_v2.c -loqs -lcrypto || exit 1
MTU=$(cat /sys/class/net/vcan0/mtu 2>/dev/null || echo 0)
[ "$MTU" = "2060" ] || { ip link set vcan0 down && ip link set vcan0 mtu 2060 && ip link set vcan0 up; }

TZ_T=/sys/class/thermal/thermal_zone0/temp
FQ=/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq
CD=/sys/class/thermal/cooling_device0/cur_state
idle() { for f in /sys/devices/system/cpu/cpu*/cpuidle/state[1-9]*/disable; do echo "$1" > "$f"; done; }
trap 'idle 0; echo "idle states restored" | tee -a "$LOG"' EXIT
CPU="--cpu-ecu1 0 --cpu-ecu2 1 --xl --warmup all"

block() {  # block <tag> <kem> <sig> [--cold]
    local tag="$1" kem="$2" sig="$3"; shift 3
    idle 0
    while [ "$(cat $TZ_T)" -ge "$COOL_MC" ] || [ "$(cat $CD)" != "0" ]; do sleep 5; done
    idle 1
    local t0=$(cat $TZ_T) f0=$(cat $FQ)
    echo "$tag $kem + $sig (temp ${t0})"
    $BIN "$kem" "$sig" "$TRIALS" $CPU "$@" --dump "$CSV" --tag "$tag" >> "$LOG" 2>&1 || echo "FAILED: $tag $kem $sig" | tee -a "$LOG"
    echo "$tag,$kem,$sig,$t0,$(cat $TZ_T),$f0,$(cat $FQ),$(cat $CD)" >> "$BL"
}

for s in ML-DSA-44 ML-DSA-65 ML-DSA-87; do
    block noidle_steady_xl ML-KEM-1024 "$s"
    block noidle_ondemand_xl ML-KEM-1024 "$s" --cold
done
block noidle_kemonly_xl ECDH-P256 NONE
for s in ECDSA-P256 ECDSA-P384 ECDSA-P521 Falcon-512 Falcon-1024 ML-DSA-44 ML-DSA-65 ML-DSA-87; do
    block noidle_steady_xl ECDH-P256 "$s"
    block noidle_ondemand_xl ECDH-P256 "$s" --cold
done

echo "Done. Blocks:"; cat "$BL"
grep -c "FAILED" "$LOG"
