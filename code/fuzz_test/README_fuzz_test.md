# Teste de disponibilidade (liveness) do handshake PQC sob ataque Fuzzy

**Objetivo (pedido dos orientadores):** rodar o dataset de ataque Fuzzy do HCRL
contra o sistema **nao para detectar o ataque**, e sim para ver **se o handshake
PQC trava** e **em que momento**.

## O que este teste faz

Injeta o trafego do dataset Fuzzy (IDs e dados aleatorios, em tempo real) no
`vcan0` como carga de fundo, enquanto o handshake ML-KEM-768 + AES-GCM roda por
cima. Nao ha logica de deteccao: so observamos disponibilidade.

## Onde o sistema trava (hipotese instrumentada)

O `recv_msg` le um numero **fixo** de frames (`frames_expected`) com `read()`
**bloqueante e sem timeout** (herdado do `handshake_session.c` original). O
travamento acontece quando chegam **menos** frames do que o esperado no ID do
handshake. O flood do Fuzzy causa isso por duas vias:

- **(a) perda de frame:** sob flood o `vcan0` satura e dropa fragmentos
  legitimos do handshake -> o peer fica preso esperando o fragmento que sumiu.
- **(b) ENOBUFS no envio:** o `send_msg` original **ignorava** o retorno do
  `write()`; sob fila cheia o `write()` falha no meio da transferencia e o peer
  trava no `recv`. A copia instrumentada agora **loga** essa falha (`send FAIL`).

Observacao honesta: **colisao** de um frame de fuzzing em 0x100/0x101 **sozinha**
normalmente **nao** trava neste modelo (fork + pipe) — ela corrompe a chave e
vira **falha de tag** na fase de dados. O travamento e' um problema de
**perda/atraso**, nao de colisao pura. Os dois efeitos aparecem separados no log.

## Arquivos

- `convert_attack.py` — converte `<Attack>_dataset.csv` (HCRL) para o formato do
  replayer, **preservando os IDs hex** (o que permite colidir com 0x100/0x101/0x200).
- `handshake_session_fuzz.c` — copia instrumentada do handshake (markers com
  timestamp em stderr, antes de cada `read` bloqueante; checa `write()`).
- `dataset_replayer.c` — replayer original (injeta o CSV no vcan0).
- `run_fuzz_test.sh` — orquestra tudo e da o veredito.
- `fuzzy_replay.csv` — dataset Fuzzy ja convertido (turnkey).

## Como rodar (no alvo Linux / WSL)

```sh
chmod +x run_fuzz_test.sh
./run_fuzz_test.sh                       # usa fuzzy_replay.csv, N=200, timeout=20s, speed=0.2
# ou ajuste:
./run_fuzz_test.sh fuzzy_replay.csv 500 30 1.0
```

Para os outros ataques (DoS/gear/RPM), gere o CSV antes:

```sh
python3 convert_attack.py /caminho/DoS_dataset.csv dos_replay.csv
./run_fuzz_test.sh dos_replay.csv
```

## Como ler o resultado

- **rc 137/124 = TRAVOU.** O ultimo `recv WAIT id 0x... frame N/M` diz o papel
  (ecu1/ecu2), o ID e o fragmento exato em que ficou preso = o "momento".
  Um `send FAIL ... ENOBUFS` logo antes aponta a via (b).
- **rc 0 = nao travou.** Olhe "Tag failures" no stdout: mede a corrupcao por
  colisao de ID mesmo sem travamento.

## Parametros que empurram para o travamento

- `speed` menor (0.2 = 5x mais rapido) aumenta a taxa de injecao -> mais overflow.
- `txqueuelen 10` (setado pelo script) encurta a fila do vcan0, aproximando do
  comportamento de um barramento CAN real saturado.
- Repetir com `speed 1.0` mostra se, em tempo real, o sistema sobrevive.

## Reproducibilidade

Rode algumas vezes: por ser corrida (race) de fila, o frame/momento do
travamento pode variar. Anote o `recv WAIT` final de cada rodada; a dispersao
em si e' um resultado (o sistema nao tem garantia de liveness sob flood).