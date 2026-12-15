#!/bin/bash
# record_env.sh — snapshot of the measurement environment for campaign 2.
#
# Writes results/campaign2/env.txt (run from code/). Never aborts on a missing
# item. Run it AFTER `sudo ./isolate.sh` so the governor/frequency state is the
# one actually used for the measurements.
#
# Usage:
#   ./record_env.sh [output_file]

OUT="${1:-results/campaign2/env.txt}"
mkdir -p "$(dirname "$OUT")"

section() { { echo; echo "##### $*"; } >> "$OUT"; }
run()     { section "$*"; { eval "$*" 2>&1 || true; } >> "$OUT"; }

: > "$OUT"
section "date";      { date -Iseconds || true; } >> "$OUT" 2>&1
run "hostname"
run "uname -a"
run "cat /etc/os-release"
run "lscpu"
section "/proc/cpuinfo (first core)"
{ awk 'BEGIN{RS=""} NR==1{print}' /proc/cpuinfo || true; } >> "$OUT" 2>&1

section "cpufreq (governor, cur/min/max kHz per core)"
{
for c in /sys/devices/system/cpu/cpu[0-9]*; do
    f="$c/cpufreq"
    [ -d "$f" ] || { echo "$(basename "$c"): no cpufreq"; continue; }
    echo "$(basename "$c"): governor=$(cat "$f/scaling_governor" 2>/dev/null || echo n/a)" \
         "cur=$(cat "$f/scaling_cur_freq" 2>/dev/null || echo n/a)" \
         "min=$(cat "$f/scaling_min_freq" 2>/dev/null || echo n/a)" \
         "max=$(cat "$f/scaling_max_freq" 2>/dev/null || echo n/a)"
done
} >> "$OUT" 2>&1 || true

section "/sys/devices/soc0/*"
{
if [ -d /sys/devices/soc0 ]; then
    for f in /sys/devices/soc0/*; do
        [ -f "$f" ] && echo "$(basename "$f") = $(cat "$f" 2>/dev/null | tr -d '\0')"
    done
else
    echo "(not present)"
fi
} >> "$OUT" 2>&1 || true

section "/proc/device-tree/model and compatible"
{
[ -f /proc/device-tree/model ]      && { echo -n "model: ";      tr '\0' ' ' < /proc/device-tree/model; echo; }
[ -f /proc/device-tree/compatible ] && { echo -n "compatible: "; tr '\0' ' ' < /proc/device-tree/compatible; echo; }
true
} >> "$OUT" 2>&1 || true

run "openssl version -a"
run "gcc --version"
section "ldd --version | head -1"
{ ldd --version 2>&1 | head -1 || true; } >> "$OUT"

section "liboqs: oqsconfig.h"
{
found=0
for f in $(find /usr/local/include /usr/include -name oqsconfig.h 2>/dev/null); do
    found=1
    echo "=== $f ==="
    cat "$f"
done
[ "$found" = 0 ] && echo "(oqsconfig.h not found)"
true
} >> "$OUT" 2>&1 || true

section "liboqs: shared libraries"
{
found=0
for f in $(find /usr/local/lib /usr/lib /opt/liboqs-soft -name 'liboqs*.so*' 2>/dev/null); do
    found=1
    ls -l "$f"
done
[ "$found" = 0 ] && echo "(liboqs .so not found)"
true
} >> "$OUT" 2>&1 || true

run "ip -details link show vcan0"
section "isolate.sh --check"
{ if [ -x ./isolate.sh ]; then ./isolate.sh --check 2>&1 || true; else echo "(./isolate.sh not found/executable)"; fi; } >> "$OUT" 2>&1

section "sha256sum code/*.c and built binaries"
{
sha256sum ./*.c 2>/dev/null || true
for b in $(find . -maxdepth 1 -type f -perm -u+x ! -name '*.sh' ! -name '*.py' ! -name '*.c' 2>/dev/null | sort); do
    sha256sum "$b"
done
true
} >> "$OUT" 2>&1 || true

echo "Environment written to $OUT"
