#!/bin/bash
# smoke_e2.sh — teste rápido de combinações na E2 (MCU como ECU1). Uso: ./smoke_e2.sh N "KEM SIG" ["KEM SIG" ...]
cd /root/pqc-handshake || exit 1
N="$1"; shift
for c in "$@"; do
  echo "== $c"
  ./handshake_matrix_v4 $c "$N" --remote-ecu1 --iface-ecu2 can0 --warmup all --cpu-ecu2 1 2>&1 | grep -E '^Status|did not|Unknown|error' | head -3
done
