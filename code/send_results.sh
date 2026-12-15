#!/bin/bash
# send_results.sh — prints results/campaign2 as base64 on the serial console,
# so it can be captured with PuTTY logging and decoded on the PC with
# tools_serial/unpack_from_log.py.
#
# Usage (on the board, from code/):
#   sudo dmesg -n 1          # optional: keep kernel messages off the console
#   ./send_results.sh [dir]  # default dir: results/campaign2
#
# The SHA-256 in the BEGIN marker lets the PC side detect any corrupted byte.

DIR="${1:-results/campaign2}"
[ -d "$DIR" ] || { echo "missing $DIR"; exit 1; }

TGZ=/tmp/c2_results.tgz
tar czf "$TGZ" "$DIR"
SHA=$(sha256sum "$TGZ" | cut -d' ' -f1)
SIZE=$(stat -c %s "$TGZ")
echo "Pacote: $SIZE bytes; ~$(( SIZE * 4 / 3 / 11000 + 1 )) s a 115200 baud."
echo "Confira se o log do PuTTY está ligado. Começando em 5 s..."
sleep 5
echo "===C2-BEGIN $SHA $SIZE==="
base64 -w 76 "$TGZ"
echo "===C2-END==="
