# Campanha 2 — como rodar na placa

Arquivos novos (nada do que já existia foi alterado):

- `handshake_matrix_v2.c` — harness com `--xl`, `--cold`, `--warmup`, `--cpu-ecu1/2`, `--dump`, `--tag`, sig `NONE`
- `record_env.sh` — registra o ambiente em `results/campaign2/env.txt`
- `sweep_campaign2.sh` — executa os passes A–H
- `../analysis/parse_campaign2.py` — gera `dados/campaign2_summary.md` e `analysis/csv/campaign2_summary.csv`

## 1. Copiar para a placa

Copie para o diretório de trabalho da placa (o mesmo onde estão `isolate.sh`, `sweep_sig_fpu.sh`, `sig_bench`, etc.):
`handshake_matrix_v2.c`, `record_env.sh`, `sweep_campaign2.sh`.

```bash
chmod +x record_env.sh sweep_campaign2.sh
```

## 2. Compilar

```bash
gcc -O2 -o handshake_matrix_v2 handshake_matrix_v2.c -loqs -lcrypto
```

(O sweep compila sozinho se o binário não existir.) Confirme que o `vcan0` está com MTU 2060 (necessário para CAN XL); o `isolate.sh` avisa se não estiver.

## 3. Isolar a placa e rodar

```bash
sudo ./isolate.sh
./sweep_campaign2.sh 500 30        # 500 trials por combinação, 30 repetições no startup
```

Para rodar só um passe (as linhas daquele tag no `trials.csv` são substituídas; os demais passes ficam intactos):

```bash
PASSES="D" ./sweep_campaign2.sh        # só steady_xl
PASSES="C D E" ./sweep_campaign2.sh 500 30
```

Estimativa grosseira: passes B–F, alguns a dezenas de minutos cada (32 combinações × 500 handshakes de poucos ms; ML-DSA-87/Falcon são os mais lentos); G (startup) é dominado pela criação de processos (1920 execuções com R=30), ordem de 20–60 min. Se uma combinação falhar, o log registra `FAILED: ...` e o sweep continua.

## 4. O que cada passe responde

| Passe | Tag(s) | Limitação do artigo que endereça |
|---|---|---|
| A `env` | — | Ambiente documentado (SO, kernel, liboqs/OpenSSL, governor, frequências, hashes dos binários) |
| B `legacy_fd` | `legacy_fd` | n=20 → n maior, **mesma configuração** (um único núcleo, warm-up só de keygen) |
| C `steady_fd` | `steady_fd` | Warm-up de todas as operações (keygen/encaps/decaps/sign/verify) e ECU1/ECU2 em núcleos separados |
| D `steady_xl` | `steady_xl` | Matriz autenticada 4×8 sobre CAN XL com configuração fixada (antes só havia um subconjunto) |
| E `kemonly` | `kemonly_fd`, `kemonly_xl` | Uma única implementação de ECDH e KEM-only no mesmo harness (comparação ECDH-P256 × ML-KEM sem assinatura) |
| F `ondemand` | `ondemand_fd`, `ondemand_xl` | Keygen do KEM + assinatura da ECU2 **dentro** da janela medida |
| G `startup` | `startup_fd`, `startup_xl` | Custo do primeiro handshake / partida a frio (processo novo, sem warm-up, trial=1 × R repetições; `trial` é sempre 0) |
| H `fpu` | — | Falcon sem FPU (`sig_bench_soft`; precisa de `sudo ./build_liboqs_soft.sh` antes, senão o passe é pulado) |

Janela de tempo do handshake (`hs_us`): padrão = envio da PK, envio da assinatura, recepção do CT e decaps (keygen e sign fora da janela, como no `handshake_matrix`). Com `--cold` = keygen + sign + envio + recepção + decaps. O sincronismo por pipe entre as ECUs nunca entra na janela. Detalhes no cabeçalho do `.c`.

## 5. Trazer os resultados de volta e analisar

Copie a pasta `results/campaign2/` da placa para `Research - uOttawa/results/campaign2/` (por exemplo `scp -r root@<placa>:<dir>/results/campaign2 results/`). Depois, no PC:

```bash
cd "Research - uOttawa/analysis"
python parse_campaign2.py            # lê ../results/campaign2/trials.csv
# ou: python parse_campaign2.py caminho/para/trials.csv
```

Saídas: `PhD/dados/campaign2_summary.md` e `analysis/csv/campaign2_summary.csv`. Se existir `results/hybrid_matrix_trials.csv` (rodada antiga, n=20), ele é comparado com `legacy_fd`.

Observações: os arquivos estão com final de linha LF (rodam direto no Linux); a validação de sintaxe do `.c` foi feita só com stubs de `oqs`/`openssl` — a compilação real e qualquer resultado dependem de rodar na placa.

## Transferência só pela serial

**PC → placa:** no PC, rode `python tools_serial/pack_to_board.py`. Isso gera `tools_serial/para_placa.txt`. Na placa, dentro de `code/`, cole o BLOCO 0, depois cada bloco numerado (cada um deve imprimir `OK`) e por fim o BLOCO FINAL, que confere o pacote e extrai os 5 arquivos.

**Placa → PC:**
1. No PuTTY, ligue *Session > Logging > Printable output* e escolha um arquivo, por exemplo `C:\tmp\c2.log`.
2. Na placa, rode `sudo dmesg -n 1` (para manter as mensagens do kernel fora do console) e depois `./send_results.sh`.
3. Depois de aparecer `===C2-END===`, rode no PC `python tools_serial/unpack_from_log.py C:\tmp\c2.log`.

O script confere o SHA-256 e extrai em `Research - uOttawa/results/campaign2/`. Se aparecer "SHA-256 não confere", rode `send_results.sh` de novo.
