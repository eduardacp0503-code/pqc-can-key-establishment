# Falcon-512 do pqm4 (FN-DSA, assembly Cortex-M4) no E2: o que rodar na bancada

Preparado em 21/12/2026. **Nada aqui foi gravado nem rodado em placa**: só compilado (ARM) e testado no PC (x86, WSL).
Todo número de "esperado" é aritmética sobre arquivos do projeto e está marcado como **estimativa**; o que vale é o que a bancada medir.
Pasta nova; nada fora dela foi alterado (`ecu1_fw`, `ecu1_fw_fast`, `third_party/pqm4` intactos).

## 0. Resumo em 8 linhas

- No handshake do E2 o MCU **só verifica** o Falcon (a assinatura é feita na Variscite, fora da janela cronometrada). Caminho crítico no MCU = verify Falcon + encaps ML-KEM (janela do GPIO PA13). No I2, ML-KEM-512 + Falcon-512: verify 5,685 ms, encaps 2,644 ms, `hs` 14,950 ms (p50) / 15,082 ms (p99) (`results/e2_mcu/e2fast_trials.csv`, tag `e2fast_I2_fd_1_5`, medianas/p99 recalculados).
- O FN-DSA do pqm4 **não** interopera como está (hash-to-point e tamanho fixo de 666 B), mas o próprio fonte traz o "modo Falcon original" (`util.c`: id começando com `0xFF` → hash = `nonce‖msg`) e o `comp_decode` aceita zeros no fim. Com um wrapper de ~40 linhas (`fndsa_orig_verify.c`) o **mesmo handshake roda sem mudar nada na Variscite**.
- Provado no PC: 300 assinaturas do PQClean falcon-512/clean (formato do liboqs) são aceitas pelo wrapper; adulterações de assinatura, mensagem e pk são rejeitadas; a versão padded (666 B) também é aceita (`host_test/host_test_log.txt`). O assembly M4 só se confere na placa (autoteste do bench e do smoke).
- Compilou e linkou (arm-none-eabi-gcc 13.3.1, `-O3`): imagens **F1** (handshake), **B1** e **B2** (microbenchmark). Tamanhos na seção 4.
- Estimativa (não medida): verify do FN-DSA 0,397 Mciclos (pqm4, 20 MHz/0 WS) × 1,40–1,85 (penalidade de wait states medida nos outros esquemas) = 3,5–4,6 ms → `hs` ≈ 12,7–13,9 ms (p50), p99 ≈ 12,9–14,0 ms. **Fica colado em 14 ms no extremo pessimista**: o resultado pode ir para qualquer lado; por isso medir (e, se ficar perto, n = 10⁴).
- Ordem sugerida: B1 (≈ 20 min, mostra se vale a pena) → controle I2 do mesmo dia → F1 (handshake de verdade).

## 1. Placas e serial (LEIA ANTES DE GRAVAR)

| Placa | Serial | Papel | Gravar nesta rodada? |
|---|---|---|---|
| WeAct V2 | **209336AB5143** | **ECU1** (G431 com firmware E2) | **SIM** (única que se grava) |
| WeAct V2 | 209E36895143 | adaptador Candlelight da Variscite (`can0`) | **NUNCA** |
| WeAct V1 (G0B1) | — | gerador de fundo / ECU2 do E3 | desconectar do barramento |

**Você confunde as duas V2 ao entrar em DFU.** Regra: com a placa em DFU (BOOT0 pressionado ao plugar), rode
`STM32_Programmer_CLI.exe -l usb` e **leia o campo `Serial number`**: tem que ser `209336AB5143`. Se aparecer `209E36895143`, **desplugue**, é a outra placa (o adaptador da Variscite); só então siga. Só grave com um único V2 em DFU de cada vez, e só depois de conferir o serial.
(Estado conhecido: no fim de 16/12 o 209336AB5143 estava com o I2 como ECU1. Se mudou depois, confira; o que importa é que o adaptador `can0` da Variscite seja o 209E36895143, com Candlelight.)

Antes de tudo: o V1 (G0B1) fora do barramento ou com o `bg_fw` parado (`cansend can0 7F0#0064`); terminação como no E2 (2 nós ativos: adaptador + ECU1).
Lembrete (como no E2): estes firmwares usam PA13 (SWDIO) como marcador → **desligam o SWD**; regravar só por DFU. Depois de gravados, a placa deixa de ser adaptador USB; o USB só alimenta.

## 2. Arquivos desta pasta

| Arquivo | O que é |
|---|---|
| `fndsa_orig_verify.c` | wrapper: `falcon512_verify()` com o FN-DSA do pqm4 em modo Falcon original (aceita assinatura do liboqs/PQClean, tamanho variável ≤ 752 B) |
| `bench_main.c`, `bench_vectors.h` | microbenchmark (verify PQClean = controle × FN-DSA, mesmos 8 vetores, N = 480 chamadas por implementação), saída por CAN FD |
| `build_fn.ps1` | build (espelha `ecu1_fw_fast/build_fast.ps1`); `-Image F1\|B1\|B2` |
| `build_fn\*.hex` | imagens já compiladas (SHA-256, primeiros 16 hex: B1 `3aaf2b03e29a73c5`, B2 `9d6537370196c627`, F1 `c45a658658f494de`) |
| `host_test\` | teste de interoperabilidade no PC (`run_host_test.sh`, log em `host_test_log.txt`) e gerador dos vetores |
| `parse_bench_log.py` | decodifica o log do `candump` do bench e compõe o handshake estimado |
| `analise_f1.py` | resumo do CSV do handshake (tags `e2fnm4_*`) |

Rebuild (opcional; PowerShell, dentro de `falcon_m4\`): `powershell -NoProfile -ExecutionPolicy Bypass -File .\build_fn.ps1 -Image B1` (idem `B2`, `F1`). Teste no PC: `wsl bash -lc "cd code/mcu/falcon_m4/host_test && bash run_host_test.sh"` (regera `bench_vectors.h`; é determinista).

## 3. Caminho B — microbenchmark do verify (faça primeiro)

Mede, na própria placa e com a configuração do I2 (HSE 16 MHz → PLL 160 MHz, boost, 4 WS, prefetch+ICACHE+DCACHE ligados, `-O3`, `keccakf1600` do pqm4 na CCM, pilha de 12 KB na SRAM1/2, `clock_init()` copiado literalmente de `ecu1_fw/main.c`), em ciclos de DWT, cada chamada isolada: (impl 0) **PQClean falcon-512/clean** = o Falcon do I2, como **controle**; (impl 1) **FN-DSA pqm4 em modo Falcon original**. Mensagem de 800 B (= PK do ML-KEM-512), 8 assinaturas distintas do PQClean, entradas copiadas para a RAM antes de cada chamada (como o handshake). Autoteste antes de medir: aceita as 8 válidas e rejeita assinatura/mensagem adulterada nas duas implementações.

**Passo a passo (B1):**

1. Na Variscite (ssh), prepare o `can0` (mesmos comandos de `sweep_e2_tag.sh`):
   ```sh
   ip link set can0 down
   ip link set can0 type can bitrate 1000000 dbitrate 5000000 fd on restart-ms 100
   ip link set can0 txqueuelen 1000
   ip link set can0 up
   ```
2. No PC: ponha a placa em DFU (BOOT0 pressionado ao plugar), **confira o serial (seção 1)** e grave:
   ```powershell
   STM32_Programmer_CLI.exe -l usb      # Serial number tem que ser 209336AB5143
   STM32_Programmer_CLI.exe -c port=USB1 -e all -w "code\mcu\falcon_m4\build_fn\ecu1_fn_B1_O3_d5M.hex" -v -s 0x08000000
   ```
   (o `STM32_Programmer_CLI.exe` não está no PATH da máquina de desenvolvimento; use o da instalação do CubeProgrammer da bancada.)
3. Solte o BOOT0, replugue. A placa roda sozinha: autoteste + 960 verifies ≈ 5–6 s. **LED vermelho (PA2) aceso = terminou e tudo ok; LED verde (PA0) aceso = autoteste ou timing FALHOU** (então os números não valem; me mande o log mesmo assim). O LED azul passa a alternar a cada ~1 s (rodada de transmissão).
4. Na Variscite, capture ~6 s (o bench repete tudo a cada ~1 s, pode começar a captura depois de ligar):
   ```sh
   timeout 6 candump -L can0,300:7E0,340:7E0 > /root/fase1/bench_B1.log
   wc -l /root/fase1/bench_B1.log     # esperado: ~63 linhas por rodada (3 de resumo + 60 de ciclos brutos), 5–6 rodadas
   ```
5. Traga o log para o PC (mesmo método usado para os CSVs) em `Research - uOttawa\results\e2_mcu\falcon_m4\bench_B1.log` (crie a pasta) e rode:
   ```powershell
   cd code\mcu\falcon_m4
   python -I parse_bench_log.py "..\..\..\results\e2_mcu\falcon_m4\bench_B1.log"
   ```
   O script imprime: autoteste (as 6 caixas devem estar marcadas), ciclos min/p50/p99/max do PQClean e do FN-DSA, a razão entre eles, o **controle** (PQClean do bench ÷ verify do I2 = esperado ≈ 1,00: se estiver longe, o bench não reproduz o handshake e o resultado não vale) e a **composição** `hs_est = hs_I2 − verify_I2 + verify_FN` (lê o I2 de `e2fast_trials.csv`, não de números digitados).
6. Repita 2–3× com **desplugar/replugar** (variação entre boots) e guarde os logs (`bench_B1_r2.log`, …).
7. (Opcional, 10 min) B2 = mesmo procedimento com `ecu1_fn_B2_O3_d5M.hex` (Keccak do FN-DSA na CCM, o do pqm4 na flash): é o limite superior do FN-DSA com Keccak sem wait states. Observação: não dá para pôr os dois Keccak na CCM (8 096 B + 4 184 B > 10 240 B), por isso B2 não é uma imagem de handshake viável com ML-KEM rápido.

Marcador no analisador (opcional): PA13 sobe só durante cada chamada do FN-DSA (480 pulsos); a largura do pulso = verify do FN-DSA.

**Critério de decisão (aritmética sobre o I2, não é medida nova):** para o p99 do handshake ficar < 14 ms, mantido o resto, o verify do FN-DSA precisa de p99 ≲ **4,60 ms (0,74 Mciclos)** (p50 ≲ 4,73 ms). Se o bench der bem acima disso, o handshake não cruza 14 ms e a frase do artigo se mantém (com a ressalva do Falcon). Se der abaixo, vá para o caminho A.

## 4. Caminho A — handshake completo com a ECU2 inalterada

Imagem **F1** = I2 (mesmo `main.c` derivado, ML-KEM `m4fspeed` 512/768/1024, ML-DSA-44 `m4f`, Falcon-1024 PQClean, ECDSA/ECDH micro-ecc, `-O3`, cache ligada, `keccakf1600` na CCM) **exceto** `falcon512_verify` = FN-DSA(modo Falcon original). Flash 112 072 B de 131 072, RAM 9 380 B (igual ao I2), CCM 8 096 B, pilha 12 KB (saída do `build_fn.ps1`). ML-DSA-65/87 continuam fora (como no I2). O Keccak do FN-DSA (assembly próprio, representação intercalada) fica na flash: não é o `keccakf1600` do pqm4, então o hash do Falcon **não** ganha o 0-WS da CCM aqui (é o que B2 estima).

Diferenças de F1 para I2 (o que pode contaminar a comparação): (i) código do Falcon-512; (ii) endereços/alinhamento da flash mudam (imagem 4,4 KB maior); nada mais. Por isso o **controle I2 no mesmo dia** (passo 1).

1. **Controle I2 (mesmo dia).** Grave `ecu1_fw_fast\build_fast\I2_ccm.hex` (SHA-256 `13b43d7e4813a614…`, **confira o serial**), e na Variscite:
   ```sh
   cd /root/pqc-handshake && ./isolate.sh
   ./smoke_e2.sh 20 "ML-KEM-512 Falcon-512"        # tem que dar Status ok=20
   KEMS="ML-KEM-512 ML-KEM-768 ML-KEM-1024" SIGS="Falcon-512" ./sweep_e2_tag.sh 500 5000000 can0 e2fnm4_I2ctl_fd_1_5 0
   ```
2. **F1.** Em DFU (**confira o serial**), grave `falcon_m4\build_fn\ecu1_fn_F1_O3_d5M.hex` (mesmo comando de gravação da seção 3, trocando o `.hex`). Replug; LED vermelho aceso depois do primeiro `READY`. Na Variscite:
   ```sh
   ./smoke_e2.sh 20 "ML-KEM-512 Falcon-512" "ML-KEM-768 Falcon-512"   # Status ok=20, ss_ok
   ./handshake_matrix_v4 ML-KEM-512 Falcon-512 20 --remote-ecu1 --iface-ecu2 can0 --warmup all --cpu-ecu2 1 --tamper 2   # esperado ok=10 abort_verify=10 (como console_e2_tamper.log)
   KEMS="ML-KEM-512 ML-KEM-768 ML-KEM-1024" SIGS="Falcon-512" ./sweep_e2_tag.sh 500 5000000 can0 e2fnm4_F1_fd_1_5 0
   ./isolate.sh --restore
   ```
   Se o smoke não der `ok=20` (ex.: timeouts só no Falcon-512): pare, volte ao I2 e me mande o `/root/fase1/e2_*.log`. Sintoma provável de problema real = `FAILED`/verify_fail só em Falcon-512 (ML-DSA-44 e ML-KEM seguem iguais ao I2); a ordem de diagnóstico está na seção 6.
3. **Coletar.** `/root/fase1/e2_trials.csv` (acumula; linhas com as tags `e2fnm4_*`) e `/root/fase1/e2_<tag>.log` para o PC; salve o CSV filtrado (cabeçalho + linhas `e2fnm4_*`) como `results\e2_mcu\e2fnm4_trials.csv`. Análise:
   ```powershell
   python -I analise_f1.py "..\..\..\results\e2_mcu\e2fnm4_trials.csv"
   ```
   (comparar `e2fnm4_F1_fd_1_5` com `e2fnm4_I2ctl_fd_1_5`; o controle deve reproduzir 14,95/15,08 ms de 16/12 para ML-KEM-512 + Falcon-512.)
4. **Se ficar perto de 14 ms** (p99 entre ~13,7 e ~14,3 ms): o veredito do artigo usa o IC de ordem do p99 com n = 10⁴ (10 execuções de 1 000, `fisico_setup.tex`). Repita só ML-KEM-512 × Falcon-512 em F1 com n maior (`KEMS="ML-KEM-512" SIGS="Falcon-512" ./sweep_e2_tag.sh 1000 5000000 can0 e2fnm4_F1_n1000_rN_fd_1_5 0`, 10 vezes com tags diferentes) e o mesmo para o I2 como controle.
5. Quando acabar, **volte a placa ao estado desejado** (regravar o hex que ela tinha, ou o Candlelight `placa-setup/weact_v2_firmware/STM32G431_Candlelight2.5_WeActStudio_0x260416.hex` para virar adaptador).

## 5. Tempo estimado (estimativa)

B1 completo (gravar + 2–3 boots + captura + análise): 20–30 min. Controle I2 + F1 (smoke, tamper, 3 KEMs × n = 500; ~15 s por combinação Falcon, `RERODAR_E2_RAPIDO.md` §7): 30–40 min com as duas gravações. n = 10⁴ no ponto crítico: +20 min por imagem.

## 6. Diagnóstico se F1 falhar (sem SWD)

O SWD está desligado (PA13). Ordem: (1) o bench B1 passa o autoteste? (se o FN-DSA falhar lá, o problema é o assembly/compilação, não o protocolo); (2) F1 com ML-DSA-44 funciona? (tem que funcionar como no I2); (3) só Falcon-512 falha → HardFault silencioso por pilha? (a pilha do wrapper é ~2,2 KB + contexto SHAKE, e a reserva é de 12 KB; o pico anterior era o ML-DSA-44 `m4f` com 8,9 KB, `RERODAR_E2_RAPIDO.md` §0); (4) compare `inner` (2 B de comprimento da assinatura) — o main aceita `inner ≤ 752`, o wrapper aceita 42..752.

## 7. O que NÃO foi verificado (limites honestos)

- O wrapper foi provado no PC contra o **PQClean falcon-512/clean**. O liboqs da Variscite deve ser o mesmo código/formato (o E2 já verifica as assinaturas dele com o PQClean `clean`, e o formato aceito é idêntico), mas a prova do formato do liboqs em si é o smoke de F1 (`sig_ok=1`).
- No PC o FN-DSA rodou em C portátil, não no assembly M4. O assembly só é validado pelo autoteste na placa.
- O microbenchmark chama o verify repetidamente: caches/ART podem estar mais quentes que no handshake (o tamanho da cache de instruções do G431 é [VERIFICAR no RM0440]; o controle PQClean do bench contra o verify do I2 mede esse viés).
- Estimativas de `hs` assumem que o resto do handshake (barramento, Variscite, encaps, decaps: ≈ 6,50 ms no I2, `hs − verify − encaps − decaps`) não muda; a assinatura no fio continua de 754 B, as frames são as mesmas.
- Registradores de `g431.h` escritos à mão (como nos demais firmwares); o bench usa o mesmo `clock_init()`.
- As imagens não foram carregadas em hardware: erros de lógica só aparecem na placa.
