"""Junta as campanhas 2c e 2d (cpuidle desligado) num único CSV limpo.

Os blocos (tag, kem, sig) refeitos na 2d substituem os da 2c, que foram medidos
com a CPU em 800 MHz (throttling térmico). Um bloco da 2d só é aceito se
`results/campaign2d/blocks.csv` registrar 1,3 GHz no início e no fim e o
cooling_device0 em 0. Como checagem extra, o decaps mediano de cada bloco é
comparado com o do mesmo KEM nos blocos sem suspeita: acima de 1,15× o bloco é
rejeitado.

Saída: results/campaign2cd/trials.csv e results/campaign2cd/merge_report.md
"""
import csv
import statistics as st
from pathlib import Path

HERE = Path(__file__).resolve().parent
RES = HERE.parent / "results"
OUT = RES / "campaign2cd"
OUT.mkdir(exist_ok=True)


def blocks_of(path):
    blocks, order = {}, []
    with open(path, encoding="utf-8") as f:
        rd = csv.DictReader(f)
        header = rd.fieldnames
        for r in rd:
            k = (r["tag"], r["kem"], r["sig"])
            if k not in blocks:
                blocks[k] = []
                order.append(k)
            blocks[k].append(r)
    return header, blocks, order


hdr, c2c, order_c = blocks_of(RES / "campaign2c" / "trials.csv")
# refações: 2d (23 blocos) e 2e (1 bloco, throttling na 2a metade na 2c); a mais recente prevalece
c2d, meta = {}, {}
for camp in ("campaign2d", "campaign2e"):
    _, b_, _ = blocks_of(RES / camp / "trials.csv")
    c2d.update(b_)
    with open(RES / camp / "blocks.csv", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            meta[(r["tag"], r["kem"], r["sig"])] = r

# reference decaps per KEM: campaign-2c blocks executed before the throttling (first 113 blocks)
ref = {}
for k in order_c[:113]:
    ref.setdefault(k[1], []).append(st.median(int(x["decaps_us"]) for x in c2c[k]))
ref = {k: st.median(v) for k, v in ref.items()}

def worst_window(rs, k):
    """maior razão (mediana de decaps em janelas de 50 trials) / referência do KEM"""
    return max(st.median(int(x["decaps_us"]) for x in rs[i:i + 50]) / ref[k[1]] for i in range(0, len(rs), 50))


lines = ["# Junção 2c + 2d + 2e (critério: pior janela de 50 trials ≤ 1,15 × referência)", "", "| bloco | origem | pior janela decaps / ref | temp início→fim (m°C) | freq início→fim | aceito |",
         "|---|---|---|---|---|---|"]
final = {}
for k in order_c:
    ratio = worst_window(c2c[k], k)
    if k in c2d:
        m = meta.get(k, {})
        r2 = worst_window(c2d[k], k)
        ok = (m.get("freq_start") == "1300000" and m.get("freq_end") == "1300000"
              and m.get("cool_end") == "0" and r2 <= 1.15 and len(c2d[k]) == len(c2c[k]))
        lines.append(f"| {k} | 2d (2c: {ratio:.2f}) | {r2:.2f} | {m.get('temp_start')}→{m.get('temp_end')} | "
                     f"{m.get('freq_start')}→{m.get('freq_end')} | {'sim' if ok else 'NÃO'} |")
        if ok:
            final[k] = c2d[k]
        continue
    if ratio > 1.15:
        lines.append(f"| {k} | 2c | {ratio:.2f} | — | — | NÃO (sem refação) |")
        continue
    final[k] = c2c[k]

with open(OUT / "trials.csv", "w", encoding="utf-8", newline="") as f:
    w = csv.DictWriter(f, fieldnames=hdr)
    w.writeheader()
    for k in order_c:
        if k in final:
            w.writerows(final[k])
missing = [k for k in order_c if k not in final]
lines += ["", f"Blocos no arquivo final: {len(final)} de {len(order_c)}. Faltando: {missing if missing else 'nenhum'}."]
(OUT / "merge_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
print("\n".join(lines[-1:]))
