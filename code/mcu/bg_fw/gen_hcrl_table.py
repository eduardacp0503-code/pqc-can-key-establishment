"""gen_hcrl_table.py — gera hcrl_table.h para o firmware gerador de tráfego de fundo (bg_fw), 01/12/2026.

A partir de datasets/hcrl/normal_run_data.txt (HCRL, tráfego normal) extrai, por CAN ID:
  período = mediana dos intervalos entre frames do mesmo ID; DLC (o mais comum);
  fase = instante da 1ª ocorrência (mod período); até NSAMP payloads reais consecutivos (ciclados).
O firmware transmite cada ID periodicamente com esses parâmetros: mesma carga média e mesmas
prioridades do trace, mas como escalonamento periódico (não é replay frame a frame — declarar).
"""
import collections
import statistics as st
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))
import bg_traffic_slcan as b  # noqa: E402  (mesmo parser usado no teste com o V1)

NSAMP = 16
fr = b.load(b.DEF_TRACE, 0)
by = collections.defaultdict(list)
for t, cid, dlc, data in fr:
    by[cid].append((t, dlc, data))

rows = []
for cid in sorted(by):
    v = by[cid]
    ts = [x[0] for x in v]
    gaps = [ts[i + 1] - ts[i] for i in range(len(ts) - 1)]
    per_us = int(round(st.median(gaps) * 1e6))
    dlc = collections.Counter(x[1] for x in v).most_common(1)[0][0]
    samples = []
    for _, d, data in v:
        if d == dlc:
            samples.append(bytes.fromhex(data).ljust(8, b"\0"))
        if len(samples) == NSAMP:
            break
    phase_us = int(round(ts[0] * 1e6)) % max(per_us, 1)
    rows.append((cid, per_us, phase_us, dlc, samples, len(v)))

span = fr[-1][0] - fr[0][0]
rate = sum(1e6 / r[1] for r in rows)
out = [f"/* hcrl_table.h — gerado por gen_hcrl_table.py a partir de {b.DEF_TRACE.name}. NÃO EDITAR. */",
       f"/* {len(rows)} IDs; taxa periódica = {rate:.0f} frames/s; trace: {len(fr)} frames em {span:.1f} s = {len(fr)/span:.0f} frames/s */",
       "#define HCRL_N %d" % len(rows), "#define HCRL_NSAMP %d" % NSAMP,
       "typedef struct { uint16_t id; uint8_t dlc; uint32_t period_us, phase_us; uint8_t data[HCRL_NSAMP][8]; } hcrl_t;",
       "static const hcrl_t HCRL[HCRL_N] = {"]
for cid, per, ph, dlc, smp, n in rows:
    while len(smp) < NSAMP:
        smp.append(smp[len(smp) % max(1, len(smp))] if smp else bytes(8))
    data = ",".join("{" + ",".join("0x%02X" % x for x in s) + "}" for s in smp)
    out.append(f"  {{0x{cid:03X}, {dlc}, {per}u, {ph}u, {{{data}}}}},  /* {n} frames no trace */")
out.append("};")
(HERE / "hcrl_table.h").write_text("\n".join(out) + "\n", encoding="utf-8")
print(f"{len(rows)} IDs, {rate:.0f} frames/s periódicos (trace: {len(fr)/span:.0f} frames/s)")
for cid, per, ph, dlc, smp, n in rows:
    print(f"  0x{cid:03X} dlc {dlc} período {per/1000:.2f} ms")
