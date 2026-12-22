"""parse_bench_log.py -- decodifica o log do candump (-L) do bench Falcon-512 (bench_main.c) e compoe o handshake estimado.
Uso:  python -I parse_bench_log.py bench_B1.log [bench_B2.log ...] [--trials ..\\..\\..\\results\\e2_mcu\\e2fast_trials.csv]
Entrada: linhas do `candump -L can0` (formato `(ts) can0 300##1<hex...>`); so os IDs 0x300-0x35F importam, repeticoes sao
descartadas (usa a ULTIMA ocorrencia de cada ID, i.e. a ultima rodada completa).
Saida (texto, mesmo formato nos dois imagens): autoteste, ciclos por chamada (min/p50/p99/max/media) de PQClean (controle)
e FN-DSA modo original, tempo em ms a 160 MHz, e a composicao do handshake ML-KEM-512 + Falcon-512:
   hs_est = hs_I2 - verify_I2 + verify_FN         (todo o resto = barramento + Variscite + encaps medido no I2, inalterado)
com os numeros do I2 lidos de e2fast_trials.csv (tag e2fast_I2_fd_1_5), nao digitados.
O que este script NAO faz: nao substitui a medicao do handshake completo (imagem F1); ele so compoe a estimativa e checa o
controle (o PQClean do bench deve reproduzir o verify de 0,91 Mciclos do I2 dentro de poucos %)."""
import sys, re, struct, pathlib
import numpy as np

CPU = 160e6
HERE = pathlib.Path(__file__).resolve().parent
DEF_TRIALS = HERE.parent.parent.parent / "results" / "e2_mcu" / "e2fast_trials.csv"


def read_frames(path):
    fr = {}
    for line in open(path, encoding="utf-8", errors="replace"):
        m = re.search(r"\s(?:can\d|vcan\d)\s+([0-9A-Fa-f]{3,8})#(#?)([0-9A-Fa-f]*)\s*$", line.strip())
        if not m:
            continue
        cid = int(m.group(1), 16)
        data = m.group(3)
        if m.group(2) == "#":
            data = data[1:]                       # 1o nibble = flags do FD
        if not (0x300 <= cid <= 0x35F) or len(data) != 128:
            continue
        fr[cid] = struct.unpack("<16I", bytes.fromhex(data))
    return fr


def nr(a, p):
    s = np.sort(np.asarray(a, dtype=float)); k = int(np.ceil(p / 100 * len(s))) - 1
    return float(s[max(k, 0)])


def report(path, trials):
    fr = read_frames(path)
    print(f"=== {path}")
    if 0x300 not in fr or 0x301 not in fr or 0x302 not in fr:
        print("  frames de resumo (0x300/0x301/0x302) ausentes: o candump pegou o bench? (ver README, secao 'se nao aparecer nada')")
        return
    st = fr[0x302]
    bits = st[2]
    names = ["PQClean aceita vetores validos", "FN-DSA aceita vetores validos", "PQClean rejeita assinatura adulterada",
             "FN-DSA rejeita assinatura adulterada", "PQClean rejeita mensagem adulterada", "FN-DSA rejeita mensagem adulterada"]
    print(f"  imagem BENCH_ID={st[1]}  autoteste = 0x{bits:02X} ({'OK' if bits == 0x3F else 'FALHOU'}); tamanhos de assinatura dos {st[3]} vetores: {list(st[4:4+min(st[3],8)])}")
    for i, n in enumerate(names):
        print(f"     [{'x' if bits >> i & 1 else ' '}] {n}")
    res = {}
    for impl, nm in ((0, "PQClean falcon-512/clean (controle = Falcon do I2)"), (1, "FN-DSA pqm4 (asm M4), modo Falcon original")):
        w = fr[0x300 + impl]
        raw = []
        for f in range(w[3] // 16):
            raw += list(fr.get((0x310 if impl == 0 else 0x340) + f, [0] * 16))
        raw = np.array(raw, dtype=float)
        have = int((raw > 0).sum())
        print(f"  {nm}: N={w[3]} (frames brutos recebidos: {have}/{w[3]}), FLASH_ACR=0x{w[5]:X}, rodada={w[14]}, falhas no timing={w[11]}")
        mn, p50, p99, mx, mean = w[6], w[7], w[8], w[9], w[10]
        print(f"     ciclos: min {mn}  p50 {p50}  p99 {p99}  max {mx}  media {mean}   |   ms: p50 {p50/CPU*1e3:.3f}  p99 {p99/CPU*1e3:.3f}  max {mx/CPU*1e3:.3f}")
        if have == w[3]:
            print(f"     (recalculado do bruto: p50 {nr(raw,50):.0f}  p99 {nr(raw,99):.0f}  max {raw.max():.0f}  desvio-padrao {raw.std():.0f})")
        res[impl] = dict(p50=p50, p99=p99, mean=mean)
    if 0 in res and 1 in res:
        print(f"  razao FN-DSA/PQClean (p50): {res[1]['p50']/res[0]['p50']:.3f}  (aceleracao x{res[0]['p50']/res[1]['p50']:.2f})")
    # --- composicao com o I2 ---
    try:
        import pandas as pd
        d = pd.read_csv(trials)
        g = d[(d.tag == "e2fast_I2_fd_1_5") & (d.kem == "ML-KEM-512") & (d.sig == "Falcon-512") & (d.status == "ok")]
        hs50, hs99 = nr(g.hs_us, 50), nr(g.hs_us, 99)
        v_i2, e_i2 = float(g.verify_us.median()), float(g.encaps_us.median())
        print(f"  --- composicao (I2 de {trials.name}, n={len(g)}): hs p50 {hs50/1e3:.3f} / p99 {hs99/1e3:.3f} ms, verify mediano {v_i2/1e3:.3f} ms ({v_i2*160/1e6:.3f} Mciclos), encaps {e_i2/1e3:.3f} ms")
        if 0 in res:
            print(f"      controle: PQClean no bench p50 = {res[0]['p50']/CPU*1e6:.0f} us  x  verify do I2 = {v_i2:.0f} us  -> razao {res[0]['p50']/CPU*1e6/v_i2:.3f} (esperado ~1,00; se longe de 1, o bench NAO reproduz a condicao do handshake)")
        if 1 in res:
            vfn50 = res[1]['p50'] / CPU * 1e6
            est50 = hs50 - v_i2 + vfn50
            est99 = hs99 - v_i2 + res[1]['p99'] / CPU * 1e6
            print(f"      hs_est p50 = {hs50/1e3:.3f} - {v_i2/1e3:.3f} + {vfn50/1e3:.3f} = {est50/1e3:.3f} ms ;  p99 (delta dos p99) ~ {est99/1e3:.3f} ms ;  limiar 14,000 ms: {'ABAIXO' if est99 < 14000 else 'NAO abaixo'} no p99 estimado")
            need = v_i2 - (hs99 - 14000)
            print(f"      para o p99 do handshake ficar < 14 ms, o verify do FN-DSA precisaria de p99 <= ~{need/1e3:.3f} ms ({need*160/1e6:.3f} Mciclos) (aprox.: resto do handshake constante)")
            print("      ESTIMATIVA composta, nao medida no handshake: o que vale e a imagem F1 (README, caminho A).")
    except Exception as e:  # noqa
        print(f"  (composicao com o I2 indisponivel: {e})")


if __name__ == "__main__":
    args = sys.argv[1:]
    trials = DEF_TRIALS
    if "--trials" in args:
        i = args.index("--trials"); trials = pathlib.Path(args[i + 1]); del args[i:i + 2]
    for a in args:
        report(a, trials)
