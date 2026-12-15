"""Linha do tempo de um handshake da E2 a partir das capturas do marcador GPIO (14/12/2026).

Entrada: results/e2_mcu/analisador_gpio/e2_gpio_mlkem512_falcon512_24MHz_{1,2,3}.vcd
         (D0 = CANL contra o GND do barramento, D1 = PA13 da ECU1, alto durante verify + encaps).
Saida:   results/e2_mcu/analisador_gpio/gpio_timeline_resumo.txt  (estatisticas de todos os handshakes)
         results/e2_mcu/analisador_gpio/gpio_timeline_frames.csv  (frames do handshake representativo)
         (com --tex <arquivo>) figura TikZ do handshake representativo.

Frames: transicoes de D0 agrupadas; um frame termina quando o barramento fica recessivo (D0 = 1)
por mais de GAP_US (EOF + intermission = 10 bits a 1 Mbit/s; o maior trecho recessivo dentro de um
frame, com stuffing, e de 5 bits = 5 us na fase de arbitragem).
Handshake: os frames antes da subida do marcador (desde o ultimo intervalo ocioso > IDLE_MS) sao da
ECU2 (PK + assinatura); os depois da descida, ate o proximo intervalo ocioso, sao da ECU1 (CT + relatorio).
Estas capturas servem para a figura, nao como dado de latencia (ver README da pasta).
"""
import sys, os, statistics as st

BASE = os.path.join(os.path.dirname(__file__), '..', 'results', 'e2_mcu', 'analisador_gpio')
FILES = [os.path.join(BASE, 'e2_gpio_mlkem512_falcon512_24MHz_%d.vcd' % i) for i in (1, 2, 3)]
GAP_US = 8.0
IDLE_MS = 0.5


def parse(path):
    scale = 1e-10  # timescale 100 ps
    t = 0; d0 = []; d1 = []; lv = {}; body = False
    for line in open(path):
        if line.startswith('$timescale'):
            assert '100 ps' in line, line
        if line.startswith('$enddefinitions'):
            body = True; continue
        if not body or line.startswith('$') or not line.strip():
            continue
        parts = line.split()
        if parts[0].startswith('#'):
            t = int(parts[0][1:]); parts = parts[1:]
        for r in parts:
            v, s = int(r[0]), r[1:]
            if lv.get(s) == v:
                continue
            lv[s] = v
            (d0 if s == '!' else d1).append((t * scale * 1e3, v))  # ms
    return d0, d1, t * scale * 1e3


def frames(d0):
    """Lista (inicio, fim) em ms: inicio = 1a borda dominante, fim = ultima borda recessiva."""
    out = []; start = None; last_rec = None
    for tm, v in d0:
        if v == 0:
            if start is None:
                start = tm
            elif last_rec is not None and (tm - last_rec) * 1e3 > GAP_US:
                out.append((start, last_rec)); start = tm
        else:
            last_rec = tm
    if start is not None and last_rec is not None and last_rec > start:
        out.append((start, last_rec))
    return out


def pulses(d1, t_end):
    out = []; up = None
    for tm, v in d1:
        if v == 1:
            up = tm
        elif up is not None:
            out.append((up, tm)); up = None
    return out  # pulsos incompletos nas bordas da captura sao descartados


def handshakes(fr, pu):
    hs = []
    for a, b in pu:
        before = [f for f in fr if f[1] <= a]
        after = [f for f in fr if f[0] >= b]
        if not before or not after:
            continue
        # rajada da ECU2: para tras ate um intervalo ocioso > IDLE_MS
        burst2 = [before[-1]]
        for f in reversed(before[:-1]):
            if burst2[0][0] - f[1] > IDLE_MS:
                break
            burst2.insert(0, f)
        burst1 = [after[0]]
        for f in after[1:]:
            if f[0] - burst1[-1][1] > IDLE_MS:
                break
            burst1.append(f)
        hs.append(dict(burst2=burst2, pulse=(a, b), burst1=burst1))
    return hs


def main():
    allh = []
    for p in FILES:
        d0, d1, tend = parse(p)
        fr = frames(d0); pu = pulses(d1, tend)
        h = handshakes(fr, pu)
        for x in h:
            x['file'] = os.path.basename(p)
        allh += h
        print(os.path.basename(p), 'frames', len(fr), 'pulsos', len(pu), 'handshakes', len(h))
    n2 = [len(x['burst2']) for x in allh]; n1 = [len(x['burst1']) for x in allh]
    mode2 = st.mode(n2); mode1 = st.mode(n1)
    ok = [x for x in allh if len(x['burst2']) == mode2 and len(x['burst1']) == mode1]
    m = lambda xs: st.median(xs)
    met = {
        'ecu2_burst_ms': [x['burst2'][-1][1] - x['burst2'][0][0] for x in ok],
        'rx_to_gpio_ms': [x['pulse'][0] - x['burst2'][-1][1] for x in ok],
        'gpio_ms': [x['pulse'][1] - x['pulse'][0] for x in ok],
        'gpio_to_tx_ms': [x['burst1'][0][0] - x['pulse'][1] for x in ok],
        'ecu1_burst_ms': [x['burst1'][-1][1] - x['burst1'][0][0] for x in ok],
        'first_to_last_ms': [x['burst1'][-1][1] - x['burst2'][0][0] for x in ok],
        'frame_ecu2_us': [(f[1] - f[0]) * 1e3 for x in ok for f in x['burst2']],
    }
    lines = ['Fonte: %s' % ', '.join(os.path.basename(f) for f in FILES),
             'Handshakes completos: %d; frames ECU2 por handshake (moda) = %d (distribuicao %s); '
             'frames ECU1 (moda) = %d (distribuicao %s); usados os %d com as duas modas' % (
                 len(allh), mode2, sorted(set(n2)), mode1, sorted(set(n1)), len(ok))]
    for k, v in met.items():
        lines.append('%-18s mediana %.3f  min %.3f  max %.3f  (n=%d)' % (k, m(v), min(v), max(v), len(v)))
    # representativo: o de 'first_to_last' mais proximo da mediana
    med = m(met['first_to_last_ms'])
    rep = min(ok, key=lambda x: abs((x['burst1'][-1][1] - x['burst2'][0][0]) - med))
    t0 = rep['burst2'][0][0]
    lines.append('Representativo: %s, pulso em %.3f ms da captura' % (rep['file'], rep['pulse'][0]))
    out = '\n'.join(lines)
    print(out)
    open(os.path.join(BASE, 'gpio_timeline_resumo.txt'), 'w', encoding='utf-8').write(out + '\n')
    with open(os.path.join(BASE, 'gpio_timeline_frames.csv'), 'w', encoding='utf-8') as fo:
        fo.write('origem,inicio_ms,fim_ms\n')
        for f in rep['burst2']:
            fo.write('ECU2,%.4f,%.4f\n' % (f[0] - t0, f[1] - t0))
        fo.write('GPIO,%.4f,%.4f\n' % (rep['pulse'][0] - t0, rep['pulse'][1] - t0))
        for f in rep['burst1']:
            fo.write('ECU1,%.4f,%.4f\n' % (f[0] - t0, f[1] - t0))
    if '--tex' in sys.argv:
        tex(sys.argv[sys.argv.index('--tex') + 1], rep, t0, met, m)


def tex(path, rep, t0, met, m):
    b2 = [(a - t0, b - t0) for a, b in rep['burst2']]
    b1 = [(a - t0, b - t0) for a, b in rep['burst1']]
    g = (rep['pulse'][0] - t0, rep['pulse'][1] - t0)
    end = b1[-1][1]
    W = 6.7  # cm de eixo (coluna IEEE = 8.9 cm, menos os rotulos)
    s = W / end
    X = lambda ms: '%.3f' % (ms * s)
    L = []
    L.append('% Gerado por Research - uOttawa/analysis/e2_gpio_timeline.py (nao editar a mao).')
    L.append('% Fonte: results/e2_mcu/analisador_gpio/*.vcd; resumo em gpio_timeline_resumo.txt.')
    L.append('\\begin{tikzpicture}[font=\\scriptsize]')
    L.append('\\draw[->] (0,0) -- (%.2f,0) node[right]{ms};' % (W + 0.25))
    step = 2 if end < 30 else 5
    t = 0
    while t <= end + 1e-9:
        L.append('\\draw (%s,0) -- (%s,-0.07) node[below]{%d};' % (X(t), X(t), t))
        t += step
    yb, yg = 0.95, 1.65
    L.append('\\node[anchor=east] at (0,%.2f) {CAN bus};' % (yb + 0.15))
    L.append('\\node[anchor=east] at (0,%.2f) {ECU1 pin};' % (yg + 0.15))
    for a, b in b2:
        L.append('\\fill[black!70] (%s,%.2f) rectangle (%s,%.2f);' % (X(a), yb, X(max(b, a + 0.03)), yb + 0.3))
    for a, b in b1:
        L.append('\\fill[black!35] (%s,%.2f) rectangle (%s,%.2f);' % (X(a), yb, X(max(b, a + 0.03)), yb + 0.3))
    L.append('\\draw[thick] (0,%.2f) -- (%s,%.2f) -- (%s,%.2f) -- (%s,%.2f) -- (%s,%.2f) -- (%.2f,%.2f);' % (
        yg, X(g[0]), yg, X(g[0]), yg + 0.3, X(g[1]), yg + 0.3, X(g[1]), yg, W, yg))
    # anotacoes
    L.append('\\draw[{Bar[width=4pt]}-{Bar[width=4pt]}] (%s,%.2f) -- (%s,%.2f) '
             'node[pos=0, below=1pt, anchor=north west, align=left]{ECU2: PK + signature\\\\%d frames, %.2f\\,ms};' % (
                 X(b2[0][0]), yb - 0.08, X(b2[-1][1]), yb - 0.08, len(b2), b2[-1][1] - b2[0][0]))
    L.append('\\node[above=1pt, align=center] at (%s,%.2f) {verify + encaps on the MCU, %.2f\\,ms};' % (
        X((g[0] + g[1]) / 2), yg + 0.3, g[1] - g[0]))
    L.append('\\draw[{Bar[width=4pt]}-{Bar[width=4pt]}] (%s,%.2f) -- (%s,%.2f) '
             'node[pos=1, below=1pt, anchor=north east, align=right]{ECU1: CT + report\\\\%d frames, %.2f\\,ms};' % (
                 X(b1[0][0]), yb - 0.08, X(b1[-1][1]), yb - 0.08, len(b1), b1[-1][1] - b1[0][0]))
    L.append('\\draw[densely dotted] (%s,%.2f) -- (%s,%.2f);' % (X(g[0]), yb, X(g[0]), yg + 0.3))
    L.append('\\draw[densely dotted] (%s,%.2f) -- (%s,%.2f);' % (X(g[1]), yb, X(g[1]), yg + 0.3))
    L.append('\\end{tikzpicture}')
    open(path, 'w', encoding='utf-8', newline='\n').write('\n'.join(L) + '\n')
    print('figura:', path)


if __name__ == '__main__':
    main()
