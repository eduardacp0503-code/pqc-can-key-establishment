"""bg_traffic_slcan.py — tráfego de fundo para a E1: replay do HCRL (normal_run_data.txt) por um WeAct V1
(firmware SLCAN, porta COM) ligado ao PC, como 3º nó no barramento CAN FD físico. 30/11/2026.

Sem dependências: escreve direto na porta (\\\\.\\COMx); a porta é CDC-ACM (USB), o baud é ignorado.

ATENÇÃO (a testar no hardware):
  * O barramento roda CAN FD (1M nominal + 2M/5M dados). Um nó em CAN clássico "puro" trata frames FD
    como erro de formato e gera error frames, o que destruiria o handshake. O V1 precisa estar em modo
    FD (ou tolerante a FD) com a mesma taxa de dados. Os comandos SLCAN de FD variam por firmware
    (ex.: "Y2"/"Y5" no slcan do CANable 2.x) [VERIFICAR no firmware WeAct V1.0.0.6]; por isso --init é
    configurável. Validar primeiro com cangen/candump antes de rodar com o handshake.
  * IDs do HCRL abaixo de 0x100 ganham a arbitragem dos frames do handshake (0x100..0x103): é o
    comportamento realista de prioridade, mas registrar no artigo.

Uso:
  python bg_traffic_slcan.py --port COM7 --init "C,S8,O" --duration 120
  python bg_traffic_slcan.py --port COM7 --init "C,S8,Y5,O" --scale 1.0 --loop
Formato da linha do HCRL:
  Timestamp: 1479121434.850202        ID: 0350    000    DLC: 8    05 28 84 66 6d 00 00 a2
"""
import argparse
import re
import time
from pathlib import Path

DEF_TRACE = Path(__file__).resolve().parent.parent / "datasets" / "hcrl" / "normal_run_data.txt"
LINE = re.compile(r"Timestamp:\s*([\d.]+)\s+ID:\s*([0-9a-fA-F]+)\s+\d+\s+DLC:\s*(\d+)\s*((?:[0-9a-fA-F]{2}\s*)*)")


def load(path, max_frames):
    out = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for ln in f:
            m = LINE.search(ln)
            if not m:
                continue
            ts, cid, dlc, data = float(m[1]), int(m[2], 16), int(m[3]), m[4].split()
            out.append((ts, cid, dlc, "".join(data[:dlc]).upper()))
            if max_frames and len(out) >= max_frames:
                break
    t0 = out[0][0]
    return [(ts - t0, cid, dlc, d) for ts, cid, dlc, d in out]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", required=True)
    ap.add_argument("--trace", default=str(DEF_TRACE))
    ap.add_argument("--init", default="C,S8,O", help="comandos SLCAN separados por vírgula")
    ap.add_argument("--scale", type=float, default=1.0, help="1.0 = tempo real; 2.0 = 2x mais rápido")
    ap.add_argument("--duration", type=float, default=60.0, help="segundos (0 = trace inteiro)")
    ap.add_argument("--loop", action="store_true")
    ap.add_argument("--max-frames", type=int, default=0)
    a = ap.parse_args()

    fr = load(a.trace, a.max_frames)
    span = fr[-1][0]
    print(f"{len(fr)} frames, {span:.1f} s de trace, {len(fr)/span:.0f} frames/s médios (escala {a.scale})")
    port = open(r"\\.\%s" % a.port, "r+b", buffering=0)
    for c in a.init.split(","):
        port.write((c.strip() + "\r").encode())
        time.sleep(0.05)
    t_start = time.perf_counter()
    sent = 0
    try:
        while True:
            base = time.perf_counter()
            for ts, cid, dlc, data in fr:
                due = base + ts / a.scale
                while True:
                    now = time.perf_counter()
                    if now >= due:
                        break
                    if due - now > 0.002:
                        time.sleep(0.001)
                port.write(f"t{cid:03X}{dlc}{data}\r".encode())
                sent += 1
                if a.duration and now - t_start > a.duration:
                    raise StopIteration
            if not a.loop:
                break
    except (StopIteration, KeyboardInterrupt):
        pass
    finally:
        el = time.perf_counter() - t_start
        port.write(b"C\r")
        port.close()
        print(f"enviados {sent} frames em {el:.1f} s ({sent/el:.0f} frames/s)")


if __name__ == "__main__":
    main()
