#!/bin/bash
# can_monitor.sh — companion CAN traffic logger for the aligned sweeps.
#
# Runs candump in the background against vcan0, timestamping every frame,
# and reports frame counts in fixed windows.  Purpose: correlate handshake
# trials with concurrent bus traffic so we can filter out contention effects.
#
# Handshake IDs occupied by our protocols:
#   0x100  KEM_pk
#   0x101  KEM_ct
#   0x102  signature (hybrid)
# Anything else = "external" traffic that could steal bus time from us.
#
# Usage:
#   ./can_monitor.sh start [duration_s]   # default: run until Ctrl-C
#   ./can_monitor.sh stop                 # kill running logger
#   ./can_monitor.sh summary [logfile]    # summarise a captured log

LOGFILE="/tmp/can_trace_$(date +%s 2>/dev/null || echo 1).log"
PIDFILE="/tmp/can_monitor.pid"

do_start() {
    local duration=${1:-0}

    if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
        echo "already running (PID $(cat "$PIDFILE"))"
        exit 1
    fi

    LOG="$LOGFILE"
    if [ "$duration" -gt 0 ]; then
        timeout "$duration" candump -tA vcan0 > "$LOG" 2>/dev/null &
    else
        candump -tA vcan0 > "$LOG" 2>/dev/null &
    fi
    echo $! > "$PIDFILE"

    echo "started (PID $(cat "$PIDFILE"))"
    echo "logging to $LOG"
    [ "$duration" -gt 0 ] && echo "will auto-stop after ${duration}s"
}

do_stop() {
    if [ ! -f "$PIDFILE" ]; then
        echo "not running"
        exit 0
    fi
    local pid; pid=$(cat "$PIDFILE")
    if kill -0 "$pid" 2>/dev/null; then
        kill "$pid"
        wait "$pid" 2>/dev/null || true
        echo "stopped PID $pid"
    else
        echo "stale PIDFILE, cleaning"
    fi
    rm -f "$PIDFILE"
}

do_summary() {
    local log="${1:-}"
    if [ -z "$log" ]; then
        # Find newest can_trace_*.log
        log=$(ls -t /tmp/can_trace_*.log 2>/dev/null | head -1)
    fi
    if [ -z "$log" ] || [ ! -f "$log" ]; then
        echo "no log file found"
        exit 1
    fi

    echo "=== Summary of $log ==="
    local total; total=$(wc -l < "$log")
    echo "Total frames: $total"

    if [ "$total" = "0" ]; then
        echo "(empty)"
        return
    fi

    # candump -tA format: (2026-06-23 14:03:12.123456) vcan0 100#deadbeef...
    # ID appears after "vcan0 " and before "#"
    echo
    echo "Frame counts by CAN ID:"
    awk '{
        for (i = 1; i <= NF; i++) {
            if ($i == "vcan0") {
                idfield = $(i+1)
                sub(/#.*/, "", idfield)
                sub(/^0*/, "", idfield); if (idfield == "") idfield = "0"
                count[idfield]++
            }
        }
    }
    END {
        for (id in count) printf "  0x%-8s %d\n", id, count[id]
    }' "$log" | sort -k2 -n -r | head -20

    echo
    echo "Handshake vs external traffic:"
    awk '
    /vcan0/ {
        for (i = 1; i <= NF; i++) {
            if ($i == "vcan0") {
                idfield = $(i+1)
                sub(/#.*/, "", idfield)
                if (idfield == "100" || idfield == "101" || idfield == "102")
                    hs++
                else
                    ext++
            }
        }
    }
    END {
        printf "  handshake frames (0x100/0x101/0x102): %d\n", hs+0
        printf "  external frames:                     %d\n", ext+0
        if ((hs+ext) > 0) printf "  external ratio: %.2f%%\n", 100.0*(ext+0)/(hs+ext)
    }' "$log"
}

case "${1:-}" in
    start)   shift; do_start "$@" ;;
    stop)    do_stop ;;
    summary) shift; do_summary "$@" ;;
    *) echo "Usage: $0 {start [duration_s] | stop | summary [logfile]}"; exit 1 ;;
esac