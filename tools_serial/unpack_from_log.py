"""Recupera results/campaign2 a partir de um log do PuTTY.

Uso (no PC):
    python unpack_from_log.py <putty.log>

Procura o último bloco ===C2-BEGIN <sha> <size>=== ... ===C2-END=== no log,
decodifica o base64, confere o SHA-256 e extrai o pacote em
`Research - uOttawa/` (os arquivos caem em results/campaign2/).
Se o SHA não bater, nada é extraído: rode send_results.sh de novo.
"""
import base64
import hashlib
import io
import re
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent  # Research - uOttawa/
B64_LINE = re.compile(r"^[A-Za-z0-9+/=]+$")
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 1
    text = Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
    lines = [ANSI.sub("", l).strip() for l in text.replace("\r", "\n").split("\n")]

    begins = [i for i, l in enumerate(lines) if l.startswith("===C2-BEGIN ")]
    if not begins:
        print("Marcador ===C2-BEGIN não encontrado no log.")
        return 1
    start = begins[-1]
    _, sha_expected, size = lines[start].strip("=").split()[:3]
    body = []
    for l in lines[start + 1:]:
        if l.startswith("===C2-END"):
            break
        if l and B64_LINE.match(l):
            body.append(l)
    else:
        print("Marcador ===C2-END não encontrado: a captura foi cortada.")
        return 1

    data = base64.b64decode("".join(body))
    sha = hashlib.sha256(data).hexdigest()
    if sha != sha_expected:
        print(f"SHA-256 não confere ({len(data)} de {size} bytes). "
              "Nada foi extraído; rode send_results.sh de novo.")
        return 1

    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        tar.extractall(ROOT, filter="data")
        names = tar.getnames()
    print(f"OK: {len(data)} bytes, SHA-256 confere. {len(names)} itens extraídos em {ROOT}:")
    for n in names:
        print("  ", n)
    return 0


if __name__ == "__main__":
    sys.exit(main())
