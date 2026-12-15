#!/bin/bash
# isolate.sh — put the board in a clean state for crypto measurements.
#
# Kills non-essential services, brings Ethernet down, pins CPU governor
# to 'performance', and verifies vcan0 state.  Run as root before any
# sweep that will feed data to the paper.
#
# Usage:
#   sudo ./isolate.sh              # apply isolation
#   sudo ./isolate.sh --restore    # undo (revert governor, restart services)
#   sudo ./isolate.sh --check      # just report current state
#
# What "clean" means here:
#   * No cron / systemd-timesyncd firing during a trial
#   * Ethernet PHY down so no IRQs from it
#   * All 4 A53 cores fixed to max frequency (no DVFS jitter)
#   * vcan0 confirmed up with the right MTU (2060 = CAN XL capable)

set -e

STATE_DIR="/tmp/isolate_state"
mkdir -p "$STATE_DIR"

SERVICES_TO_STOP=(
    "cron"
    "systemd-timesyncd"
    "rsyslog"
    "wpa_supplicant"
    "bluetooth"
    "avahi-daemon"
)

do_apply() {
    echo "=== Applying isolation ==="

    # 1. Stop non-essential services (remember which were active)
    > "$STATE_DIR/stopped_services.txt"
    for svc in "${SERVICES_TO_STOP[@]}"; do
        if systemctl is-active --quiet "$svc" 2>/dev/null; then
            systemctl stop "$svc"
            echo "$svc" >> "$STATE_DIR/stopped_services.txt"
            echo "  stopped: $svc"
        fi
    done

    # 2. Bring Ethernet down (remember previous state)
    if ip link show eth0 >/dev/null 2>&1; then
        prev=$(ip link show eth0 | head -1)
        if echo "$prev" | grep -q "state UP"; then
            ip link set eth0 down
            echo "eth0" > "$STATE_DIR/downed_ifaces.txt"
            echo "  eth0: down"
        fi
    fi

    # 3. CPU governor -> performance on every core (remember previous)
    > "$STATE_DIR/prev_governor.txt"
    for gov in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do
        [ -f "$gov" ] || continue
        prev=$(cat "$gov")
        echo "$gov=$prev" >> "$STATE_DIR/prev_governor.txt"
        echo performance > "$gov"
    done
    echo "  governor: performance on all cores"

    # 4. Verify vcan0
    if ip link show vcan0 >/dev/null 2>&1; then
        mtu=$(ip link show vcan0 | head -1 | grep -oP 'mtu \d+' | awk '{print $2}')
        echo "  vcan0: up, MTU=$mtu"
        if [ "$mtu" != "2060" ]; then
            echo "  WARNING: MTU is $mtu, expected 2060 for CAN XL." >&2
            echo "    fix with: ip link set vcan0 down && ip link set vcan0 mtu 2060 && ip link set vcan0 up"
        fi
    else
        echo "  vcan0: NOT PRESENT" >&2
    fi

    echo
    echo "State saved to $STATE_DIR/ — run '$0 --restore' to undo."
}

do_restore() {
    echo "=== Restoring previous state ==="

    # Restart services
    if [ -f "$STATE_DIR/stopped_services.txt" ]; then
        while read -r svc; do
            [ -z "$svc" ] && continue
            systemctl start "$svc" 2>/dev/null && echo "  started: $svc"
        done < "$STATE_DIR/stopped_services.txt"
    fi

    # Bring Ethernet back up if we downed it
    if [ -f "$STATE_DIR/downed_ifaces.txt" ]; then
        while read -r iface; do
            [ -z "$iface" ] && continue
            ip link set "$iface" up 2>/dev/null && echo "  $iface: up"
        done < "$STATE_DIR/downed_ifaces.txt"
    fi

    # Restore governors
    if [ -f "$STATE_DIR/prev_governor.txt" ]; then
        while IFS='=' read -r gov val; do
            [ -z "$gov" ] && continue
            echo "$val" > "$gov" 2>/dev/null && echo "  $gov -> $val"
        done < "$STATE_DIR/prev_governor.txt"
    fi

    rm -rf "$STATE_DIR"
    echo "restored."
}

do_check() {
    echo "=== Current state ==="
    echo "Uptime:   $(uptime -p 2>/dev/null || uptime)"
    echo "Loadavg:  $(cut -d' ' -f1-3 /proc/loadavg)"
    echo "Governor: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo n/a)"
    echo "CPU freq: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq 2>/dev/null || echo n/a) kHz"
    echo "eth0:     $(ip link show eth0 2>/dev/null | head -1 | awk '{for(i=1;i<=NF;i++) if($i=="state") print $(i+1)}')"
    echo "vcan0:    $(ip link show vcan0 2>/dev/null | head -1)"
    echo
    echo "Active non-essential services:"
    for svc in "${SERVICES_TO_STOP[@]}"; do
        if systemctl is-active --quiet "$svc" 2>/dev/null; then
            echo "  $svc: ACTIVE"
        fi
    done
}

case "${1:-apply}" in
    --restore) do_restore ;;
    --check)   do_check ;;
    --apply|apply|"") do_apply ;;
    *) echo "Usage: $0 [--apply | --restore | --check]"; exit 1 ;;
esac