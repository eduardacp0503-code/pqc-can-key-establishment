"""
Convert HCRL attack CSV (DoS/Fuzzy/RPM/gear) into the replayer-friendly CSV.

Input format (comma-separated):
    <timestamp>,<hex_id>,<dlc>,<b0>,...,<bN>,<label>
    e.g.  1478195721.903877,0545,8,d8,00,00,8a,00,00,00,00,R

Output format (same as convert_hcrl.py normal dataset):
    Label,Time,ID,Signal1,Signal2,Signal3,Signal4
    Label = 1 if attack ('T'), 0 if normal ('R')
    Time  = milliseconds since first frame
    ID    = raw hex string (replayer parses base 16)
    Signals = empty
"""
import sys
from pathlib import Path

if len(sys.argv) < 3:
    sys.exit("usage: convert_hcrl_attack.py <input.csv> <output.csv>")

IN = Path(sys.argv[1])
OUT = Path(sys.argv[2])

if not IN.exists():
    sys.exit(f"missing input: {IN}")

t0 = None
written = 0
skipped = 0
attack_frames = 0
handshake_ids = {"0100", "0101", "0102"}
collisions = 0

with IN.open(encoding="utf-8") as fin, OUT.open("w", encoding="utf-8") as fout:
    fout.write("Label,Time,ID,Signal1,Signal2,Signal3,Signal4\n")
    for line in fin:
        parts = line.strip().split(",")
        if len(parts) < 3:
            skipped += 1
            continue
        try:
            t = float(parts[0])
        except ValueError:
            skipped += 1
            continue
        can_id_hex = parts[1].lower().zfill(4)
        label = parts[-1].strip()
        is_attack = (label == "T")
        if t0 is None:
            t0 = t
        rel_ms = (t - t0) * 1000.0
        fout.write(f"{1 if is_attack else 0},{rel_ms:.6f},{can_id_hex},,,,\n")
        written += 1
        if is_attack:
            attack_frames += 1
            if can_id_hex in handshake_ids:
                collisions += 1
        if written % 500_000 == 0:
            print(f"  {written:,} frames  (attacks so far: {attack_frames:,}, collisions: {collisions})")

duration = (t - t0) if t0 else 0
print(f"wrote {OUT}")
print(f"  total frames:    {written:,}")
print(f"  attack frames:   {attack_frames:,} ({100*attack_frames/written:.1f}%)")
print(f"  handshake collisions: {collisions}  (IDs 0x100/0x101/0x102)")
print(f"  duration:        {duration:.1f} s  (~{written/duration:.0f} fps avg)" if duration else "")
print(f"  skipped:         {skipped}")