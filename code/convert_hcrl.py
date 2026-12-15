"""
Converts HCRL Car-Hacking 'normal_run_data.txt' into a CSV consumable by
the modified dataset_replayer.c (with hex-ID support).

Output schema matches SynCAN: Label,Time,ID,Signal1,Signal2,Signal3,Signal4
  - Label: 0 (benign)
  - Time:  milliseconds since first frame
  - ID:    raw hex CAN ID (e.g., "0350"); replayer parses with strtol base 16
  - Signals: empty (replayer ignores anyway)

HCRL input format:
  Timestamp: 1479121434.850202        ID: 0350    000    DLC: 8    05 28 84 66 6d 00 00 a2
"""
import sys
from pathlib import Path

INPUT = Path(__file__).resolve().parent.parent / "datasets" / "hcrl" / "normal_run_data.txt"
OUTPUT = Path(__file__).resolve().parent.parent / "datasets" / "hcrl" / "hcrl_normal.csv"


def main():
    if not INPUT.exists():
        sys.exit(f"missing input: {INPUT}")

    t0 = None
    written = 0
    skipped = 0

    with INPUT.open(encoding="utf-8") as fin, OUTPUT.open("w", encoding="utf-8") as fout:
        fout.write("Label,Time,ID,Signal1,Signal2,Signal3,Signal4\n")
        for line in fin:
            parts = line.split()
            # Expect: ["Timestamp:", "<float>", "ID:", "<hex>", "000", "DLC:", "<n>", <data...>]
            if len(parts) < 7 or parts[0] != "Timestamp:" or parts[2] != "ID:":
                skipped += 1
                continue
            try:
                t = float(parts[1])
            except ValueError:
                skipped += 1
                continue
            can_id_hex = parts[3]
            if t0 is None:
                t0 = t
            rel_ms = (t - t0) * 1000.0
            fout.write(f"0,{rel_ms:.6f},{can_id_hex},,,,\n")
            written += 1
            if written % 200_000 == 0:
                print(f"  {written:,} rows")

    print(f"wrote {OUTPUT}")
    print(f"  total written: {written:,}")
    print(f"  skipped:       {skipped:,}")
    print(f"  duration:      {(t - t0):.1f} s (~{(written / (t - t0)):.0f} fps avg)" if t0 else "")


if __name__ == "__main__":
    main()
