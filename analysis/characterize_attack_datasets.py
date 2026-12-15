"""
Characterize the HCRL Car-Hacking attack datasets.

Produces a factual report per file:
  - total frames, attack frames, benign frames, attack ratio
  - duration, average fps
  - attack fps during attack windows (bursty vs continuous)
  - attacker CAN IDs, victim IDs (spoofed), collision risk with handshake IDs
  - top-N IDs by frequency, benign and attack

Output: notes/attack_datasets_landscape.md
"""
import csv
from collections import Counter, defaultdict
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent.parent / "datasets" / "hcrl" / "attacks"
OUT_MD = Path(__file__).resolve().parent.parent / "results" / "attack_datasets_landscape.md"

# Handshake protocol IDs — colision risk indicator
HANDSHAKE_IDS = {0x100, 0x101, 0x102}


def analyze(path: Path):
    total = benign = attack = 0
    id_counter_benign = Counter()
    id_counter_attack = Counter()
    ts_first = ts_last = None
    ts_first_attack = ts_last_attack = None
    attack_burst_ts = []
    handshake_collisions = 0

    with path.open(encoding="utf-8", errors="ignore") as f:
        rd = csv.reader(f)
        for row in rd:
            if len(row) < 4:
                continue
            try:
                ts = float(row[0])
                can_id = int(row[1], 16)
                label = row[-1].strip()
            except (ValueError, IndexError):
                continue

            total += 1
            if ts_first is None:
                ts_first = ts
            ts_last = ts

            if label == "T":
                attack += 1
                id_counter_attack[can_id] += 1
                if ts_first_attack is None:
                    ts_first_attack = ts
                ts_last_attack = ts
                attack_burst_ts.append(ts)
                if can_id in HANDSHAKE_IDS:
                    handshake_collisions += 1
            else:
                benign += 1
                id_counter_benign[can_id] += 1

    duration = (ts_last - ts_first) if ts_first is not None else 0
    duration_attack = (ts_last_attack - ts_first_attack) if ts_first_attack is not None else 0

    fps_avg = total / duration if duration > 0 else 0
    fps_attack_window = attack / duration_attack if duration_attack > 0 else 0

    return {
        "path": path,
        "total": total,
        "benign": benign,
        "attack": attack,
        "attack_ratio": (attack / total) if total > 0 else 0,
        "duration_s": duration,
        "attack_duration_s": duration_attack,
        "fps_avg": fps_avg,
        "fps_attack_window": fps_attack_window,
        "top_benign_ids": id_counter_benign.most_common(5),
        "top_attack_ids": id_counter_attack.most_common(5),
        "n_unique_attack_ids": len(id_counter_attack),
        "n_unique_benign_ids": len(id_counter_benign),
        "handshake_collisions": handshake_collisions,
    }


def hex_id(n):
    return f"0x{n:03X}"


def fmt_top(items):
    return ", ".join(f"{hex_id(cid)} ({n:,})" for cid, n in items)


def write_report(results):
    OUT_MD.parent.mkdir(parents=True, exist_ok=True)
    with OUT_MD.open("w", encoding="utf-8") as f:
        f.write("# Attack datasets — landscape\n\n")
        f.write("**Fonte:** HCRL Car-Hacking Dataset "
                "(Song, Kim & Kim, 2016) — Kia Soul via OBD-II sniffer.\n\n")
        f.write("**Handshake IDs em uso pelo nosso protocolo:** "
                "`0x100` (PK), `0x101` (CT), `0x102` (SIG).\n\n")

        f.write("## Sumário\n\n")
        f.write("| Dataset | Total frames | Attack frames | Attack ratio | Duração (s) | FPS médio | FPS na janela de ataque | IDs únicos (attack) | Colisões com handshake IDs |\n")
        f.write("|---|---:|---:|---:|---:|---:|---:|---:|---:|\n")
        for r in results:
            f.write(f"| {r['path'].stem} | {r['total']:,} | {r['attack']:,} | "
                    f"{r['attack_ratio']*100:.1f} % | {r['duration_s']:.1f} | "
                    f"{r['fps_avg']:.0f} | {r['fps_attack_window']:.0f} | "
                    f"{r['n_unique_attack_ids']} | {r['handshake_collisions']} |\n")
        f.write("\n")

        for r in results:
            name = r["path"].stem
            f.write(f"\n## {name}\n\n")
            f.write(f"- **Total de frames:** {r['total']:,}  \n")
            f.write(f"- **Attack frames:** {r['attack']:,} "
                    f"({r['attack_ratio']*100:.1f} % do total)\n")
            f.write(f"- **Benign frames:** {r['benign']:,}\n")
            f.write(f"- **Duração:** {r['duration_s']:.1f} s "
                    f"(≈ {r['duration_s']/60:.1f} min)\n")
            f.write(f"- **FPS médio:** {r['fps_avg']:.0f} frames/s\n")
            f.write(f"- **FPS durante janela de ataque:** {r['fps_attack_window']:.0f} frames/s\n")
            f.write(f"- **IDs únicos usados no ataque:** {r['n_unique_attack_ids']}\n")
            f.write(f"- **IDs únicos no tráfego benigno:** {r['n_unique_benign_ids']}\n")
            f.write(f"- **Top 5 IDs de ataque:** {fmt_top(r['top_attack_ids'])}\n")
            f.write(f"- **Top 5 IDs benignos:** {fmt_top(r['top_benign_ids'])}\n")
            f.write(f"- **Colisão com handshake IDs (0x100/0x101/0x102):** "
                    f"**{r['handshake_collisions']}** frames\n")

    print(f"wrote {OUT_MD}")


def main():
    files = sorted(DATA_DIR.glob("*.csv"))
    if not files:
        raise SystemExit(f"no files found in {DATA_DIR}")
    results = []
    for p in files:
        print(f"analyzing {p.name}...")
        results.append(analyze(p))
    write_report(results)

    # Print quick summary to console
    print("\n=== Summary ===")
    print(f"{'Dataset':<20} {'total':>10} {'attack':>10} {'ratio':>7} "
          f"{'dur':>7} {'fps':>6} {'unique_att':>11} {'hs_coll':>8}")
    for r in results:
        print(f"{r['path'].stem:<20} {r['total']:>10,} {r['attack']:>10,} "
              f"{r['attack_ratio']*100:>6.1f}% {r['duration_s']:>7.1f} "
              f"{r['fps_avg']:>6.0f} {r['n_unique_attack_ids']:>11} "
              f"{r['handshake_collisions']:>8}")


if __name__ == "__main__":
    main()