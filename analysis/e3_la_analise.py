"""e3_la_analise.py — E3 (duas MCUs) observada no barramento com o analisador lógico (14/12/2026).
Entrada: results/e3_mcu_mcu/analisador/e3la_<KEM>_<SIG>__cNN.vcd (ML-DSA; ECC em 14/12 com e3la_ecc.csv) (D0 = barramento, 24 MHz, 1,3 s cada);
         tempos das MCUs: e3la.csv (768/65 e 1024/87, mesma corrida das capturas) e, para 512/44 (cuja corrida
         foi interrompida antes do dump), Os/e3_ML-KEM-512_ML-DSA-44.csv (mesma imagem -Os, 300 handshakes).
Rajadas = frames separados por < 0,5 ms. Handshake = três rajadas consecutivas inteiras na captura:
  A (ECU2: PK + assinatura) → B (ECU1: ciphertext) → C (relatório/confirmação), precedidas de > 100 ms ocioso.
gap1 = B.início − A.fim (≈ verify + encaps na ECU1); gap2 = C.início − B.fim (≈ decaps na ECU2).
Compara medianas com o CSV: span (A.início→C.fim) × hs; gap1 × verify+encaps; gap2 × decaps;
resíduo do CSV (hs − verify − encaps − decaps) × tempo de barramento observado (A + B + C + excessos dos gaps).
Saída: results/e3_mcu_mcu/analisador/e3la_resumo.txt
"""
import os, sys, glob, statistics as st
import pandas as pd
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e2_gpio_timeline import parse, frames
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'results', 'e3_mcu_mcu')
A = os.path.join(R, 'analisador')
csv = pd.concat([pd.read_csv(os.path.join(A, 'e3la.csv')), pd.read_csv(os.path.join(A, 'e3la_ecc.csv'))])
ref = {('ML-KEM-512', 'ML-DSA-44'): pd.read_csv(os.path.join(R, 'Os', 'e3_ML-KEM-512_ML-DSA-44.csv'))}
for (k, s), g in csv.groupby(['kem', 'sig']): ref[(k, s)] = g
L = []
for (k, s) in [('ML-KEM-512', 'ML-DSA-44'), ('ML-KEM-768', 'ML-DSA-65'), ('ML-KEM-1024', 'ML-DSA-87'),
               ('ML-KEM-768', 'ECDSA-P256'), ('ML-KEM-512', 'ECDSA-P384'), ('ECDH-P256', 'ECDSA-P256')]:
    hs = []
    m0 = ref[(k, s)]; m0 = m0[m0.status == 'ok']
    ve0 = (m0.verify_us + m0.encaps_us).median() / 1e3; de0 = m0.decaps_us.median() / 1e3; TOL = 2.0
    for f in sorted(glob.glob(os.path.join(A, f'e3la_{k}_{s}__c*.vcd'))):
        d0, _, T = parse(f); fr = frames(d0)
        if not fr: continue
        b = [[fr[0]]]
        for x in fr[1:]:
            (b[-1].append(x) if x[0] - b[-1][-1][1] < 0.5 else b.append([x]))
        b = [(g[0][0], g[-1][1]) for g in b]
        for i in range(len(b) - 2):
            a, bb, c = b[i], b[i + 1], b[i + 2]
            idle_before = a[0] - (b[i - 1][1] if i > 0 else 0)
            if a[0] < 1 or c[1] > T - 1:
                continue
            if s.startswith('ML-DSA'):   # regra original: > 100 ms ocioso antes (assinatura ML-DSA leva > 400 ms)
                if idle_before < 100 or (a[1] - a[0]) < 1 or bb[0] - a[1] > 200 or c[0] - bb[1] > 200:
                    continue
            elif abs((bb[0] - a[1]) - ve0) > TOL or abs((c[0] - bb[1]) - de0) > TOL:
                # ECDSA assina em ~50 ms, então o ocioso entre handshakes não separa as rajadas: aceita a trinca
                # cujos intervalos ficam a ±TOL das medianas de verify+encaps e de decaps das MCUs. Os intervalos
                # deixam de ser validação independente; a soma das rajadas continua independente do CSV.
                continue
                continue
            hs.append(dict(A=a[1] - a[0], g1=bb[0] - a[1], B=bb[1] - bb[0], g2=c[0] - bb[1], C=c[1] - c[0], span=c[1] - a[0]))
    m = ref[(k, s)]; m = m[m.status == 'ok']
    ve = (m.verify_us + m.encaps_us).median() / 1e3; de = m.decaps_us.median() / 1e3; h = m.hs_us.median() / 1e3
    resid = (m.hs_us - m.verify_us - m.encaps_us - m.decaps_us).median() / 1e3
    if not hs: L.append(f'{k} + {s}: nenhum handshake inteiro'); continue
    md = {x: st.median([d[x] for d in hs]) for x in hs[0]}
    bus = md['A'] + md['B'] + md['C']
    L.append(f"{k} + {s}: {len(hs)} handshakes inteiros em {len(glob.glob(os.path.join(A, f'e3la_{k}_{s}__c*.vcd')))} capturas (n MCU = {len(m)})\n"
             f"  rajadas (mediana, ms): A (ECU2 PK+sig) {md['A']:.3f} | B (ECU1 CT) {md['B']:.3f} | C {md['C']:.3f}; soma {bus:.3f}\n"
             f"  gap1 {md['g1']:.3f} vs verify+encaps {ve:.3f} (excesso {md['g1'] - ve:+.3f}); gap2 {md['g2']:.3f} vs decaps {de:.3f} (excesso {md['g2'] - de:+.3f})\n"
             f"  span no barramento {md['span']:.3f} vs hs das MCUs {h:.3f} (dif {md['span'] - h:+.3f})\n"
             f"  resíduo do CSV (hs − verify − encaps − decaps) {resid:.3f} vs barramento + excessos {bus + (md['g1'] - ve) + (md['g2'] - de):.3f}; "
             f"só rajadas {bus:.3f} ({bus / resid * 100:.0f}% do resíduo)\n"
             f"  faixa do span: {min(d['span'] for d in hs):.3f}–{max(d['span'] for d in hs):.3f}")
open(os.path.join(A, 'e3la_resumo.txt'), 'w', encoding='utf-8').write('\n'.join(L) + '\n')
print('\n'.join(L).encode('ascii', 'replace').decode())
