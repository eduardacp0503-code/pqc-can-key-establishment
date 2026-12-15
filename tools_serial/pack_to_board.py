"""Empacota os arquivos da campanha 2 num texto para colar no terminal serial.

Uso (no PC):
    python pack_to_board.py                 # todos os arquivos
    python pack_to_board.py a.c b.sh        # só os arquivos indicados (de code/)

Gera `para_placa.txt` nesta pasta. Na placa, dentro da pasta `code/` do
projeto, cole um bloco de cada vez. Cada bloco confere o próprio SHA-256
(a mensagem "OK" aparece); o último bloco junta as partes, confere o pacote
e extrai os arquivos.
"""
import base64
import hashlib
import io
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CODE = HERE.parent / "code"
FILES = [
    "handshake_matrix_v2.c",
    "sweep_campaign2.sh",
    "record_env.sh",
    "send_results.sh",
    "CAMPAIGN2_README.md",
]
LINES_PER_CHUNK = 100


def build_tgz(files) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name in files:
            data = (CODE / name).read_bytes().replace(b"\r\n", b"\n")
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = int((CODE / name).stat().st_mtime)
            info.mode = 0o755 if name.endswith(".sh") else 0o644
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def main() -> None:
    files = sys.argv[1:] or FILES
    tgz = build_tgz(files)
    b64 = base64.encodebytes(tgz).decode().splitlines()  # 76 chars/line
    chunks = [b64[i:i + LINES_PER_CHUNK] for i in range(0, len(b64), LINES_PER_CHUNK)]
    out = []
    out.append(f"# {len(chunks) + 1} blocos. Cole um por vez dentro de code/ na placa.")
    out.append("")
    out.append("# ---- BLOCO 0 (preparação) ----")
    out.append("rm -f /tmp/c2_part_*")
    out.append("")
    for n, chunk in enumerate(chunks, 1):
        text = "\n".join(chunk) + "\n"
        sha = hashlib.sha256(text.encode()).hexdigest()
        out.append(f"# ---- BLOCO {n}/{len(chunks)} ----")
        out.append(f"cat > /tmp/c2_part_{n:03d} << 'C2EOF'")
        out.extend(chunk)
        out.append("C2EOF")
        out.append(f"echo '{sha}  /tmp/c2_part_{n:03d}' | sha256sum -c")
        out.append("")
    sha_all = hashlib.sha256(tgz).hexdigest()
    out.append("# ---- BLOCO FINAL (juntar, conferir e extrair) ----")
    out.append("cat /tmp/c2_part_* | base64 -d > /tmp/c2_code.tgz")
    out.append(f"echo '{sha_all}  /tmp/c2_code.tgz' | sha256sum -c && tar xzvf /tmp/c2_code.tgz")
    out.append("")
    dest = HERE / "para_placa.txt"
    dest.write_text("\n".join(out), encoding="utf-8", newline="\n")
    print(f"{len(tgz)} bytes comprimidos, {len(chunks)} blocos -> {dest}")


if __name__ == "__main__":
    main()
