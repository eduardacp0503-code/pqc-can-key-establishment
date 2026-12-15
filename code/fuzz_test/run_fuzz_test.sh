#!/usr/bin/env bash
#
# run_fuzz_test.sh - Teste de disponibilidade (liveness) do handshake PQC sob
# ataque Fuzzy do HCRL. NAO detecta ataque: verifica SE trava e EM QUE MOMENTO.
#
# Roda no alvo Linux (i.MX 8M / WSL) com SocketCAN. Requer sudo p/ criar vcan0.
#
# Uso:
#   ./run_fuzz_test.sh [attack_replay.csv] [n_frames] [timeout_s] [speed]
#     attack_replay.csv  CSV ja convertido (convert_attack.py). default: fuzzy_replay.csv
#     n_frames           frames da fase de dados. default: 200
#     timeout_s          teto p/ capturar o travamento. default: 20
#     speed              1.0 = tempo real; <1 acelera (0.2 = 5x). default: 0.2
#
set -u

IFACE=vcan0
ATTACK_CSV="${1:-fuzzy_replay.csv}"
NFRAMES="${2:-200}"
TIMEOUT_S="${3:-20}"
SPEED="${4:-0.2}"
LOG="fuzz_run_$(date +%Y%m%d_%H%M%S).log"

here="$(cd "$(dirname "$0")" && pwd)"
cd "$here"

if [ ! -f "$ATTACK_CSV" ]; then
  echo "ERRO: dataset convertido nao encontrado: $ATTACK_CSV"
  echo "  gere com: python3 convert_attack.py <Fuzzy_dataset.csv> $ATTACK_CSV"
  exit 1
fi

# 1. vcan0 (fila curta favorece overflow sob flood, aproxima do barramento real)
if ! ip link show "$IFACE" >/dev/null 2>&1; then
  sudo modprobe vcan
  sudo ip link add dev "$IFACE" type vcan
fi
sudo ip link set "$IFACE" up
sudo ip link set "$IFACE" txqueuelen 10 2>/dev/null || true

# 2. build
echo "== build =="
gcc -O2 -o dataset_replayer dataset_replayer.c || { echo "falhou build replayer"; exit 1; }
if command -v pkg-config >/dev/null && pkg-config --exists liboqs libcrypto; then
  gcc -O2 -o handshake_session_fuzz handshake_session_fuzz.c \
      $(pkg-config --cflags --libs liboqs libcrypto) || exit 1
else
  gcc -O2 -o handshake_session_fuzz handshake_session_fuzz.c -loqs -lcrypto || exit 1
fi

# 3. replayer de fundo (loop, injeta os IDs crus do Fuzzy no vcan0)
echo "== replayer Fuzzy em background (speed=$SPEED) =="
./dataset_replayer "$ATTACK_CSV" --loop --speed "$SPEED" &
REPLAYER=$!
trap 'kill "$REPLAYER" 2>/dev/null' EXIT
sleep 0.3

# 4. handshake sob timeout externo; stderr = markers
echo "== handshake: mlkem-aes N=$NFRAMES timeout=${TIMEOUT_S}s ==" | tee "$LOG"
timeout --signal=KILL "$TIMEOUT_S" \
  ./handshake_session_fuzz mlkem-aes "$NFRAMES" 2>>"$LOG"
RC=$?

kill "$REPLAYER" 2>/dev/null; trap - EXIT

# 5. veredito
echo "--------------------------------------------------"
if [ "$RC" -eq 137 ] || [ "$RC" -eq 124 ]; then
  echo "RESULTADO: >>> TRAVOU <<< (timeout ${TIMEOUT_S}s, rc=$RC)"
  echo "Momento do travamento (ultimos markers antes do kill):"
  tail -6 "$LOG" | sed 's/^/    /'
  echo
  echo "O ultimo 'recv WAIT' indica o papel, o ID e o frame N/M em que ficou preso."
  echo "Se houver 'send FAIL' logo antes, o travamento foi por ENOBUFS no envio."
else
  echo "RESULTADO: concluiu SEM travar (rc=$RC)"
  echo "Veja as 'falhas de tag' no stdout — indicam corrupcao por colisao de ID,"
  echo "mesmo sem travamento."
fi
echo "Log completo: $here/$LOG"
