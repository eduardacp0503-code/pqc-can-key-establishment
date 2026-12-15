"""
Converte um dataset de ataque do HCRL Car-Hacking (DoS/Fuzzy/gear/RPM) para o
formato consumido pelo dataset_replayer.c, PRESERVANDO os IDs hex reais.

Preservar o ID e' o ponto do teste: e' o que faz os frames de fuzzing caiirem
(as vezes) exatamente em 0x100/0x101/0x200 e disputar o barramento com o
handshake PQC.

Formato de entrada (HCRL attacks, ex. Fuzzy_dataset.csv):
    1478195721.903877,0545,8,d8,00,00,8a,00,00,00,00,R
    ts , id , dlc , <dlc bytes> , label(R=normal / T=injetado)

Formato de saida (igual ao hcrl_normal / SynCAN esperado pelo replayer):
    Label,Time,ID,Signal1,Signal2,Signal3,Signal4
    - Label: 1 se frame injetado (T), 0 caso contrario
    - Time:  ms desde o primeiro frame
    - ID:    hex cru (o replayer faz strtol base 16)
    - Signals: vazios (o replayer ignora)

Uso:
    python convert_attack.py <entrada.csv> [saida.csv]
"""
import sys
from pathlib import Path


def main():
    if len(sys.argv) < 2:
        sys.exit("uso: python convert_attack.py <entrada.csv> [saida.csv]")

    inp = Path(sys.argv[1])
    if not inp.exists():
        sys.exit(f"entrada nao encontrada: {inp}")

    out = Path(sys.argv[2]) if len(sys.argv) > 2 else inp.with_name(
        inp.stem.lower().replace("_dataset", "") + "_replay.csv")

    t0 = None
    written = attack = skipped = 0

    with inp.open(encoding="utf-8", errors="ignore") as fin, \
            out.open("w", encoding="utf-8") as fout:
        fout.write("Label,Time,ID,Signal1,Signal2,Signal3,Signal4\n")
        for line in fin:
            parts = line.strip().split(",")
            # minimo: ts, id, dlc, >=0 bytes, label
            if len(parts) < 4:
                skipped += 1
                continue
            label_raw = parts[-1].strip().upper()
            if label_raw not in ("R", "T"):
                skipped += 1
                continue
            try:
                t = float(parts[0])
                int(parts[1], 16)  # valida o ID hex
            except ValueError:
                skipped += 1
                continue

            can_id_hex = parts[1].strip()
            if t0 is None:
                t0 = t
            rel_ms = (t - t0) * 1000.0
            label = 1 if label_raw == "T" else 0
            attack += label
            fout.write(f"{label},{rel_ms:.6f},{can_id_hex},,,,\n")
            written += 1
            if written % 500_000 == 0:
                print(f"  {written:,} linhas...")

    print(f"OK -> {out}")
    print(f"  frames: {written:,}  (injetados/T: {attack:,})  ignorados: {skipped:,}")


if __name__ == "__main__":
    main()
