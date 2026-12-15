# Protocolo v2: implementação em C (Linux e MCUs)

14/12/2026. Implementa o handshake revisado (v2) da implementação de referência (`model/protocol/pqcan.py`, classes `ECU2v2`/`ECU1v2`) para medir o v2 na bancada:

- **par Linux (E1):** duas ECUs na Variscite, uma em cada adaptador;
- **par MCU–MCU (E3):** ECU1 no G431, ECU2 no G0B1, com a Variscite só como controlador.

**Status: nada disto rodou em hardware ainda.** O que está testado:

- o núcleo comum (`pqcan_v2.c`) foi conferido byte a byte contra o `pqcan.py`;
- o programa Linux passou por checagem estática;
- as imagens das MCUs compilam e ligam.

Medir é o próximo passo.

## O protocolo no fio (igual ao `pqcan.py`)

**Mensagens**

| ID | Direção | Conteúdo |
|---|---|---|
| 0x100 ANN | ECU2 → ECU1 | `epoch(4) \| len(pk)(2) \| pk \| sig` |
| 0x101 REQ | ECU1 → ECU2 | `epoch(4) \| idlen(1) \| "ECU1" \| nonce(16) \| ct \| tag1(16)` |
| 0x102 RSP | ECU2 → ECU1 | `tag2(16)` |

**Assinatura e chaves**

- `sig = Sign(sk_id, ann_body)`, com `ann_body = "PQCAN-ANN-v2|ECU2|<KEM>|<SIG>|" epoch(4) "|" pk`.
- `tr = SHA-256(ann_body | sig | "ECU1" | nonce | ct)`.
- `kc1, kc2, ks = HKDF-SHA256(ss, salt = tr, info = kc1 | kc2 | session)`.
- `tag1 = HMAC(kc1, tr)[:16]` e `tag2 = HMAC(kc2, tr)[:16]`.

**Fragmentação:** cada frame CAN FD de 64 B (com BRS) é `[seq][epoch & 0xFF] + 62 B`.

- O primeiro fragmento leva `len(msg)` em 2 B.
- Um fragmento com tag alheia é descartado.
- Uma quebra de sequência aborta a mensagem.

**Regras**

- A ECU1 aborta se a assinatura falhar (falha fechada) e só aceita uma época maior que a última.
- A ECU2 usa cada chave efêmera uma única vez e a apaga.

**Diferenças em relação ao `pqcan.py`.** Nenhuma muda um byte do ANN, do REQ ou do RSP.

1. **Mensagens de aborto do harness.**
   - `0x103 ABORT1` (ECU1 → ECU2): `[0x01]` assinatura inválida, `[0x04]` época velha.
   - `0x10A ABORT2` (ECU2 → ECU1): `[0x02]` tag1 errado, `[0x03]` REQ malformado.
   - No `pqcan.py` o aborto é silencioso e o outro lado esgota o tempo. Aqui as mensagens servem só para não esperar 2 s em `--tamper`.
2. **Pré-hash.** `SHA-256(ann_body | sig)` é calculado quando o ANN é montado (ECU2) ou aceito (ECU1), ou seja, fora de `t_crit`. O transcrito final é idêntico, só a ordem do cálculo muda.
3. **ECDSA/ECDH.** `ECDSA-P256/P384` e `ECDH-P256` não existem no `oqs`. Os nomes seguem o `handshake_matrix_v4`.
4. **Uma época pendente por vez.** A ECU2 anuncia uma época por tentativa e só aceita REQ dessa época. O `pqcan.py` guarda um dicionário de épocas; com um anúncio pendente, as duas formas são equivalentes.
5. **SHA-256/HMAC/HKDF.** Usam o C próprio (`pqcan_v2.c`) também no Linux, sem as instruções SHA do ARMv8 que o OpenSSL usaria. Assim o código é o mesmo das MCUs e o custo aparece à parte (`kdf1_us`, `kdf2_us`).

**Contagem de frames.** Coincide com `v2_paths.py`: `REQ_OVH = 4+1+4+16+16` e caminho crítico = REQ + 1 RSP. Por exemplo, ML-KEM-768 dá 19 frames de REQ e 1 de RSP, ou seja, 20 frames.

## Arquivos

**Novos**

| Arquivo | O que é |
|---|---|
| `pqcan_v2.h`, `pqcan_v2.c` | Núcleo comum (C99, sem alocação): SHA-256, HMAC, HKDF, `ann_body`, `v2_frame`, `v2_rx_push` (= `v2_recv`), `v2_selftest()` |
| `handshake_v2.c` | Par Linux, ECU1 = pai e ECU2 = filho (fork). KEM/assinatura copiados sem mudança do `handshake_matrix_v4.c` (linhas 202–502) |
| `e3_ctl_v2.c` | Controlador da E3 v2 (derivado do `e3_ctl.c`, que não mudou) |
| `e2_mcu/ecu1_fw/main_v2.c` | ECU1 v2 (G431). Hardware/FDCAN/RNG copiados de `main.c`, que não mudou |
| `e2_mcu/ecu2_g0b1_fw/main_v2.c` | ECU2 v2 (G0B1). Idem; a única mudança no código copiado é que `rd_fifo` guarda o DLC (para reconhecer o START v2) |
| `v2_test/v2_vectors.c` | Expõe o `pqcan_v2.c` ao teste (só PC) |
| `v2_test/test_v2_compat.py` | Teste de compatibilidade contra o `pqcan.py` |
| `v2_test/test_v2_compat_2026-12-14.log` | Saída do teste |

**Alterados** (com backup `build_antes_v2.ps1.bak` ao lado)

- `e2_mcu/ecu1_fw/build.ps1`: switch `-V2`.
- `e2_mcu/ecu2_g0b1_fw/build.ps1`: switch `-V2`.

Sem `-V2` os dois scripts geram as mesmas imagens de antes. A única diferença é um `-I` a mais, que não muda o código gerado.

**Imagens geradas**

- `ecu1_fw/build/ecu1_multi_d5M_uecc_v2.{elf,hex,bin,map}`
- `ecu2_g0b1_fw/build/ecu2_g0b1_{mldsa,ecc_uecc,falcon}_Os_v2.{elf,hex,bin,map}`

## Como compilar e rodar

### 1. Teste de compatibilidade (PC, sem hardware)

O teste usa o gcc do WSL, porque o Windows não tem gcc nativo.

```powershell
wsl -d WSL -- sh -c "cd code/v2_test && gcc -std=c99 -O2 -Wall -I.. -o /tmp/v2_vectors v2_vectors.c ../pqcan_v2.c"
```
```powershell
python -I -X utf8 code/v2_test/test_v2_compat.py --bin /tmp/v2_vectors --runner "wsl -d WSL --"
```

Rode o Python no PowerShell, não no Git Bash: o Git Bash reescreve o caminho `/tmp/...` passado ao `wsl`. O teste também roda na Variscite sem `--runner`, desde que `cryptography` esteja instalado.

### 2. Par Linux (Variscite)

Copie para `/root/pqc-handshake/` os arquivos `handshake_v2.c`, `pqcan_v2.c`, `pqcan_v2.h` e `e3_ctl_v2.c`. Depois:

```sh
gcc -O2 -Wall -o handshake_v2 handshake_v2.c pqcan_v2.c -loqs -lcrypto
./handshake_v2 --selftest
# fumaça em vcan0 (MTU 72 = CAN FD)
./handshake_v2 ML-KEM-768 ML-DSA-44 50 --iface vcan0 --tag v2_smoke_vcan
# barramento físico, como a E1 (txqueuelen 1000 nas duas interfaces!)
ip link set can0 txqueuelen 1000; ip link set can1 txqueuelen 1000
./handshake_v2 ML-KEM-768 ML-DSA-44 1000 --iface-ecu1 can0 --iface-ecu2 can1 --cpu-ecu1 2 --cpu-ecu2 3 --dump v2.csv --tag v2_idle
# caminhos de aborto
./handshake_v2 ML-KEM-768 ML-DSA-44 100 --iface-ecu1 can0 --iface-ecu2 can1 --tamper 10 --tag v2_tamper_sig
./handshake_v2 ML-KEM-768 ML-DSA-44 100 --iface-ecu1 can0 --iface-ecu2 can1 --tamper-kc 10 --tag v2_tamper_kc
```

Os núcleos 2/3 acima são só um exemplo: use os mesmos `--cpu-*` da E1 [VERIFICAR o `run_*` da E1].

Combinações aceitas:

- **KEM:** ML-KEM-512/768/1024, ECDH-P256.
- **Assinatura:** ML-DSA-44/65/87, Falcon-512/1024, ECDSA-P256/P384.
- **Transporte:** só CAN FD (CAN XL não foi portado).

**CSV (`--dump`).** As colunas do v4 seguidas de `t_crit_us,t_full_us,kdf1_us,kdf2_us,ann_frames,req_frames`.

| Coluna | Janela |
|---|---|
| `t_full_us` | Do instante antes do 1º frame do ANN até a ECU1 conferir o RSP |
| `t_crit_us` | Da ECU1 começar o encaps até conferir o RSP |
| `hs_us` | Janela da ECU2: do ANN até o RSP entregue ao socket |
| `keygen_us`, `sign_us` | Fora de qualquer janela |

Status possíveis: `ok`, `abort_sig`, `abort_kc`, `abort_epoch`, `comm_fail`, `ss_mismatch`. As estatísticas usam só as tentativas `ok`.

### 3. E3 v2 (MCU–MCU)

**Gravação.** Use o mesmo comando DFU da E3 (`STM32_Programmer_CLI -c port=USB1 -e all -w <hex> -v -s 0x08000000`).

- **ECU1 (G431):** `ecu1_multi_d5M_uecc_v2.hex`. Tem todas as combinações.
- **ECU2 (G0B1):** uma imagem por família de assinatura, como na E3:
  - `ecu2_g0b1_mldsa_Os_v2.hex`: ML-KEM × ML-DSA;
  - `ecu2_g0b1_ecc_uecc_Os_v2.hex`: ML-KEM/ECDH × ECDSA, com micro-ecc;
  - `ecu2_g0b1_falcon_Os_v2.hex`: ML-KEM × Falcon.

**Execução.**

```sh
gcc -O2 -std=gnu99 -Wall -o e3_ctl_v2 e3_ctl_v2.c
./e3_ctl_v2 ML-KEM-768 ML-DSA-44 30 --iface can0 --dump e3v2.csv --tag e3v2_smoke
./e3_ctl_v2 ML-KEM-768 ML-DSA-44 30 --iface can0 --tamper 10 --tamper-kc 7 --tag e3v2_tamper
```

**Proteções contra mistura de versões.**

- O `e3_ctl_v2` recusa uma ECU2 sem a imagem v2.
- Uma ECU2 v2 responde ao `e3_ctl` v1 com ACK status 3.
- Se a ECU1 não for v2, a ECU2 encerra com o status 3 no relatório type 9.

**Janelas nas MCUs.** Os relógios das duas MCUs são independentes, então nada é subtraído entre elas.

| Coluna | Onde é medida | Janela |
|---|---|---|
| `t_crit_us` | DWT da ECU1 | Encaps até o RSP conferido |
| `t_full_us` | ECU1 | Da chegada do 1º frame do ANN até o RSP conferido; não inclui a transmissão do 1º frame (~1 frame) |
| `hs_us` | TIM2 da ECU2 | Do instante antes do 1º frame do ANN até o RSP entregue à FIFO |
| `ann_tx_us` | ECU2 | Coluna extra: do 1º ao último frame do ANN entregue à FIFO |

O marcador PA13 da ECU1 (analisador) fica alto do verify até o REQ entregue à FIFO de TX.

## Resultados dos testes (14/12/2026)

**`test_v2_compat.py`** (log em `v2_test/test_v2_compat_2026-12-14.log`). Termina com: OK, nenhum byte diferente do `pqcan.py`.

1. **Primitivas: 32 comparações**, todas iguais.
   - SHA-256 (13 tamanhos, de 0 a 4097 B, incluindo as bordas de bloco 55/56/63/64), HMAC (7 tamanhos de chave, inclusive > 64 B) e HKDF (12 casos aleatórios), contra `hashlib`/`hmac`/`cryptography`.
   - As 4 constantes embutidas no `v2_selftest()` (FIPS 180-4 "abc", RFC 4231 casos 1–2, RFC 5869 caso 1) conferem com o Python, e `v2_selftest()` retorna 0.
2. **Handshakes completos: 38, todos idênticos.** São 19 combinações em duas épocas (1 e 300; com 300 a tag de 8 bits já deu a volta): ML-KEM-512/768/1024 × {ML-DSA-44/65/87, Falcon-512/1024}, mais ML-KEM-768/ECDH-P256 × ECDSA-P256/P384. Em cada um:
   - o `pqcan.py` roda o protocolo inteiro sobre o `Bus` dele;
   - o C gera, com as mesmas entradas, `ann_body`, todos os frames ANN/REQ/RSP e `ks`, e tudo é comparado;
   - o C também remonta o ANN e o REQ e confere época, tag1 e ks.
3. **Remontagem: 300 sequências aleatórias**, mesmo resultado em `v2_recv` e `v2_rx_push`. As sequências têm frames de tag alheia, troca de vizinhos, perdas, duplicatas e trava de tag.
4. **Sensibilidade do teste.** Dois mutantes do `pqcan_v2.c` foram detectados:
   - info `"sessiom"`: 38 falhas;
   - quebra de sequência tratada como descarte: 20 falhas.

**Limite do teste.** O módulo Python `oqs` (liboqs-python) não está instalado neste PC, então KEM e assinatura foram dublês determinísticos com os tamanhos reais. O teste cobre todo o formato v2, mas não a matemática do ML-KEM/ML-DSA, que é a mesma liboqs/PQClean das medições v1.

**`handshake_v2.c`: só checagem estática.**

- Ambiente: `gcc 7.5 -fsyntax-only -Wall -Wextra`, com os headers da liboqs de `placa-setup/liboqs-main.zip` (e um `oqsconfig.h` mínimo) e os do OpenSSL 1.1.1g do sysroot Qt do WSL.
- Resultado: sem erros nem avisos, a não ser os de deprecação do OpenSSL, suprimidos. O v4 já tinha esses avisos.
- Não roda neste PC: o kernel do WSL não tem `vcan` (`CONFIG_CAN_VCAN` desligado) e não há liboqs compilada.

**`e3_ctl_v2.c`.** Compila sem avisos (`gcc -Wall -Wextra`, WSL). Sem barramento, só foi executado até abrir a interface.

**Firmware.** Compila e liga sem avisos. Os dois `main_v2.c` também foram compilados à mão com `-Wall -Wextra -Wno-unused-parameter` (a ECU2 nos três conjuntos), sem avisos. Nunca foi gravado.

## Tamanho das imagens (arm-none-eabi-gcc 13.3, saída do `build.ps1`/`arm-none-eabi-size`)

| Imagem | Otim. | Flash (B) | RAM .data+.bss (B) | Pilha | v1 equivalente (flash / RAM) |
|---|---|---|---|---|---|
| `ecu1_multi_d5M_uecc_v2` (G431) | -O2 | 118 852 de 131 072 (90,7 %) | 19 408 de 22 528 | 8 KB na CCM | `ecu1_multi_d5M_uecc`: 114 856 / 19 196 |
| `ecu2_g0b1_mldsa_Os_v2` (G0B1) | -Os | 40 408 (30,8 %) | 14 448 | 133 008 livres (mín. 118 784) | `mldsa_Os`: 36 876 / 14 436 |
| `ecu2_g0b1_ecc_uecc_Os_v2` | -Os | 43 836 (33,4 %) | 5 080 | 142 376 livres (mín. 8 192) | `ecc_uecc_Os`: 40 280 / 6 516 |
| `ecu2_g0b1_falcon_Os_v2` | -Os | **130 912 (99,9 %)** | 8 688 | 138 768 livres (mín. 94 208) | `falcon`: 127 364 / 9 028 |

**SHA-256 dos .hex.** Os 16 primeiros caracteres:

- `ecu1_multi_d5M_uecc_v2`: de76adc3880d3d17
- `mldsa_Os_v2`: 1113b33b52cea3ce
- `ecc_uecc_Os_v2`: f1c9571d7511f705
- `falcon_Os_v2`: 10f512c883148d71

## Riscos e pendências

- **Nada rodou em hardware.** A lógica de `handshake_v2.c` e dos dois `main_v2.c` (estados, timeouts, relatórios) não foi exercitada; só o núcleo `pqcan_v2.c` foi. Primeiro passo na bancada: `--selftest`, depois o fumaça em `vcan0`, depois `can0`/`can1`, e só então a E3 com N=30.
- **ECU1 com -O2, não -Os.** Mantive o -O2 porque é a otimização da imagem da ECU1 usada na E3 v1 (`ecu1_multi_d5M_uecc`). Assim verify e encaps ficam comparáveis entre v1 e v2. As ECU2 estão em -Os, como na E3. Se a ECU1 tiver de ir para -Os, o `build.ps1` dela precisa de um `-Opt` (hoje não tem).
- **Falcon em 99,9 % da flash.** Qualquer acréscimo na imagem Falcon da ECU2 pode não caber.
- **`kdf*_us` no Linux é pessimista.** O SHA-256 usa C portável, não as extensões de criptografia do ARMv8 [VERIFICAR se o A53 do i.MX 8M Quad as expõe]. O custo aparece à parte justamente por isso.
- **`t_full` tem definições diferentes.** No Linux ele parte de antes do 1º frame do ANN. Na MCU parte da chegada do 1º frame, porque os relógios são distintos. Não compare os dois sem somar ~1 frame (~0,1 ms a 1/5 Mbit/s [VERIFICAR com o `canmodel.py`]).
- **`--tamper-kc` usa índices diferentes.** No Linux é o índice da tentativa; na MCU, `época − 1`. Os dois coincidem porque a época é sempre tentativa + 1.
- **Efeito colateral do `build.ps1` da ECU2.** Ele move os `.su` (uso de pilha por função) para `build\su_<set>\`. O build v2 sobrescreveu os `.su` de mesmo nome do último build v1 nas pastas `su_mldsa`, `su_ecc` e `su_falcon`. São só diagnóstico, mas quem precisar deles para a v1 deve recompilar a v1.
- **Contagem de frames do ANN.** Para Falcon e ECDSA a assinatura tem tamanho variável, então `ann_frames` no CSV é calculado com o tamanho real de cada tentativa.
- **O `oqs` (Python) não está instalado**, então os bytes reais de ML-KEM/ML-DSA não passaram pelo teste de compatibilidade (só os tamanhos). Isso não afeta o formato.
