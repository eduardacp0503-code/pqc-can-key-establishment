"""
Extract only the frames from hcrl_fuzzy.csv whose CAN ID collides with the
handshake IDs (0x100, 0x101, 0x102). Produces a compact CSV that can be
replayed as a worst-case adversarial trace (Scenario B).

Input:  hcrl_fuzzy.csv  (Label,Time,ID,Signal1..4 — output of convert_hcrl_attack.py)
Output: hcrl_fuzzy_collisions.csv  (same schema, only 694 collision frames)

The output time axis is rebased to start at 0 so replay is compact.
"""
import sys
from pathlib import Path

if len(sys.argv) < 3:
    sys.exit("usage: extract_fuzzy_collisions.py <input.csv> <output.csv>")

IN = Path(sys.argv[1])
OUT = Path(sys.argv[2])
if not IN.exists():
    sys.exit(f"missing input: {IN}")

HANDSHAKE_IDS = {"0100", "0101", "0102"}

collisions = []
first_ts = None
with IN.open(encoding="utf-8") as fin:
    header = fin.readline()
    for line in fin:
        parts = line.rstrip("\n").split(",")
        if len(parts) < 3:
            continue
        can_id = parts[2].lower().zfill(4)
        if can_id in HANDSHAKE_IDS:
            t = float(parts[1])
            if first_ts is None:
                first_ts = t
            rel = t - first_ts
            collisions.append((rel, can_id, parts[0]))  # (rebased_time_ms, id, label)

# Compact time axis: preserve original ordering but rebase to start at 0.
# Optional: normalize so collisions play back over a shorter window if wanted.
with OUT.open("w", encoding="utf-8") as fout:
    fout.write(header)
    for t_ms, can_id, label in collisions:
        fout.write(f"{label},{t_ms:.6f},{can_id},,,,\n")

print(f"wrote {OUT}")
print(f"  total collision frames: {len(collisions)}")
if collisions:
    print(f"  time span:              {collisions[-1][0]:.1f} ms  ({collisions[-1][0]/1000/60:.1f} min)")
    # Frames per handshake ID
    from collections import Counter
    counts = Counter(c[1] for c in collisions)
    for cid in sorted(counts):
        print(f"  ID 0x{cid}: {counts[cid]} frames")