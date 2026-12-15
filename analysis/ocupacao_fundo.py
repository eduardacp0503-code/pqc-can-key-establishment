"""ocupacao_fundo.py — ocupação do barramento pelo fundo HCRL (bg_fw no G0B1), 14/12/2026.
Entrada: results/e1_fisico/analisador_logico/ocupacao_fundo/ocup_bg{0,100,200,250}_c{1,2,3}.vcd
         (D0 = CANL, 24 MHz, 1,3 s, sem handshake). Frames como em e2_gpio_timeline.py (gap recessivo > 8 µs).
Ocupação = soma de (SOF..fim do ACK + 8 bits de ACK delimiter/EOF a 1 Mbit/s) / duração; com intermission: +3 bits.
Saída: .../ocupacao_fundo/ocupacao_resumo.txt
"""
import os, glob, statistics as st
import sys; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e2_gpio_timeline import parse, frames
B = os.path.join(os.path.dirname(__file__), '..', 'results', 'e1_fisico', 'analisador_logico', 'ocupacao_fundo')
L = []
for sc in (0, 100, 200, 250):
    rates, occ, occ_ifs, durs = [], [], [], []
    for f in sorted(glob.glob(os.path.join(B, f'ocup_bg{sc}_c*.vcd'))):
        d0, _, T = parse(f)
        fr = [x for x in frames(d0) if 0 < x[0] and x[1] < T]
        if not fr: rates.append(0); occ.append(0); occ_ifs.append(0); continue
        span = fr[-1][1] - fr[0][0]
        busy = sum((b - a) + 0.008 for a, b in fr)
        rates.append((len(fr) - 1) / span * 1e3); occ.append(busy / T * 100); occ_ifs.append((busy + 0.003 * len(fr)) / T * 100)
        durs += [(b - a) * 1e3 for a, b in fr]
    L.append(f"escala {sc:3d}%: {st.mean(rates):7.0f} frames/s (capturas {', '.join(f'{r:.0f}' for r in rates)}); "
             f"ocupação {st.mean(occ):5.1f}% ({min(occ):.1f}–{max(occ):.1f}); com intermission {st.mean(occ_ifs):5.1f}%"
             + (f"; frame (SOF→ACK) mediana {st.median(durs):.1f} µs, {min(durs):.1f}–{max(durs):.1f}" if durs else ""))
open(os.path.join(B, 'ocupacao_resumo.txt'), 'w', encoding='utf-8').write('\n'.join(L) + '\n')
print('\n'.join(L).encode('ascii', 'replace').decode())
