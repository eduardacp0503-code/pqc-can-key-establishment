# ecu2_g0b1_fw — ECU2 (respondedora) no WeAct USB2CANFD V1 (STM32G0B1), E3 — 06/12/2026

ECU2 do handshake PQC sobre CAN FD, contra a ECU1 (`../ecu1_fw`, STM32G431, **inalterada**). A Variscite
(`../../e3_ctl.c`) só dispara (START), escuta e grava o CSV. Estado: **compilado, NÃO gravado nem testado em hardware.**

## Fluxo da ECU2 (modo quente do v4)
START (0x107) -> ACK -> keygen da assinatura de longo prazo (type 3) -> SIG_PK (0x104, até 5 tentativas, espera READY 2 s)
-> por tentativa: keygen KEM (cronometrado) -> sign sobre a PK, contexto vazio (cronometrado) -> **t0** -> PK + SIG
-> CT (ou ABORT) -> decaps (cronometrado) -> **t_fim** -> REPORT da ECU1 (fora da janela) -> compara hash -> type 2.
`hs` = t0 -> fim do decaps (ABORT: até o ABORT; timeout de 2 s sem frame: até o estouro, sem decaps; o v4 ainda tentava decaps).

## Protocolo (IDs de 11 bits, frames CAN FD de 64 B com BRS, fragmentação `NF(n)=(n+63)/64`, zero-padding)
| ID | Sentido | Conteúdo |
|---|---|---|
| 0x100 PK | ECU2->ECU1 | PK do KEM |
| 0x101 CT | ECU1->ECU2 | CT do KEM |
| 0x102 SIG | ECU2->ECU1 | `[len_hi len_lo][assinatura][zeros]`, total 2+SIG_MAX |
| 0x103 ABORT | ECU1->ECU2 | `[0x01]` |
| 0x104 SIG_PK | ECU2->ECU1 | `[len sig_pk 2B BE][sig_pk][len kem_pk 2B BE]` |
| 0x105 REPORT | ECU1->todos | type 1 READY; type 2 por tentativa (ver `ecu1_fw/main.c`) |
| **0x107 START** | controlador->ECU2 | `[kem_idx, sig_idx, trials_hi, trials_lo, tamper_n]` |
| **0x106 ECU2_REPORT** | ECU2->controlador | 64 B little-endian, abaixo |

kem_idx: 0/1/2 = ML-KEM-512/768/1024, 3 = ECDH-P256. sig_idx: 0/1/2 = ML-DSA-44/65/87, 3/4 = Falcon-512/1024, 5/6 = ECDSA-P256/P384.
tamper_n>0: inverte `wire[2 + sg_max/2]` (= `signature[2+(sig_wire_len-2)/2]` do v4) nas tentativas 0, N, 2N...

### ECU2_REPORT (0x106) — offsets em bytes
| Campo | type 0 ACK | type 3 keygen SIG | type 2 tentativa | type 9 fim |
|---|---|---|---|---|
| [0] type | 0 | 3 | 2 | 9 |
| [1] status | 0 ok / 1 combinação ausente | 0 ok / 1 falha | 0 ok / 1 comunicação / 2 abortada | 0 ok / 1 sem READY / 2 erro |
| [2] | imagem (0 mldsa, 1 falcon, 2 ecc) | keygen_ticks (u32, [2..5]) | trial (u32, [2..5]) | tentativas feitas (u32, [2..5]) |
| [3] | filtro RX ok (1/0) | | | |
| [6..9] | | | keygen_ticks (KEM) | |
| [10..13] | | | sign_ticks | |
| [14..17] | | | decaps_ticks | |
| [18..21] | | | hs_ticks | |
| [22..25] | | | ss_hash (0x7fffffff, `s=s*31+ss[k]`, k<8) | |
| [26] | | | ss_match (1 = igual ao hash da ECU1) | |
| [27..30] | ticks_hz (u32) | idem | idem | idem |
| [31] | rng_fallback (=1 sempre) | idem | idem | idem |
| [32..35] | pico de pilha usado (B) | idem | 0 | idem |
| [36..39] | pilha total (B) | | | |

## Imagens (`.\build.ps1 -Set mldsa|falcon|ecc|all`, saída em `build\ecu2_g0b1_<set>.hex`)
| Imagem | Esquemas | Flash | RAM estática | Pilha disponível | Pilha pior caso estimada |
|---|---|---|---|---|---|
| mldsa (-O2) | ML-KEM-512/768/1024 + ML-DSA-44/65/87 | 42 500 B (32,4%) | 14 436 B | 133 020 B | ~126 KB: sign ML-DSA-87 = 121 376 B de quadro (+ chamadas internas, estimado < 5 KB) |
| falcon (-Os) | ML-KEM-512/768/1024 + Falcon-512/1024 | 127 364 B (97,2%) | 9 028 B | 138 428 B | ~85 KB: `do_sign` Falcon-1024 = 82 240 B |
| ecc (-O2) | ML-KEM-512/768/1024 + ECDH-P256 + ECDSA-P256/P384 | 53 440 B (40,8%) | 31 116 B (heap mbedTLS 24 KB) | 116 340 B | < 20 KB (ML-KEM-1024 `indcpa_enc` 17 976 B) |

Falcon só cabe com `-Os` (com -O2 estoura os 128 KB): as imagens não são comparáveis em otimização (mldsa/ecc em -O2,
falcon em -Os) — registrar isso nos resultados. Uso de pilha em quadros: `build\su_<set>\*.su` (`-fstack-usage`); a pilha é pintada
em `startup.c` e o pico real vai nos relatórios type 0/3/9 (`stack_hwm`). O linker falha se a pilha restante < `__min_stack`.

## Gravação (DFU, BOOT0 no WeAct V1)
```
STM32_Programmer_CLI.exe -c port=USB1 -e all -w build\ecu2_g0b1_<set>.hex -v -s 0x08000000
```
(`-e all` apaga também o firmware de fábrica/SLCAN e o `bg_hcrl_v1`.) Esta placa também é usada como gerador de fundo (bg_fw): grave uma ou outra.

## Hardware e premissas
- Clock: HSE 16 MHz, PLL x20 = 320 MHz, SYSCLK = R/5 = **64 MHz** (máximo do G0; o bg_fw usa 60), FDCAN = Q/4 = 80 MHz, 2 WS. Mesmos tempos de bit da ECU1/bg_fw (1 Mbit/s nominal, 5 Mbit/s dados, amostragem 75%).
- Cronômetro: TIM2 32 bits a HCLK (64 MHz, `ticks_hz`); só diferenças < 67 s são válidas.
- **Sem TRNG**: o G0B1 não parece ter RNG [VERIFICAR no RM0444 — não achei RNG no dts do Zephyr do g0b1 nem na parte lida do CMSIS]. DRBG SHAKE256 semeado por UID (96 b) + TIM2, re-misturado a cada START/tentativa. **Só vale para benchmark** (chaves quase determinísticas por placa); `rng_fallback=1` em todo relatório.
- Filtro RX: faixa 0x100..0x107 -> FIFO0; o resto (tráfego HCRL) -> FIFO1, esvaziada por software, para o REPORT da ECU1 não se perder durante keygen/decaps longos. Se o filtro de hardware não casar (a ECU1 teve esse problema em 30/11), tudo cai na FIFO1, funciona do mesmo jeito, e o ACK traz `filtro RX = 0` (com tráfego de fundo, REPORTs podem se perder: vira `comm_fail`).
- TX: se a FIFO de TX ficar cheia por > 500 ms (sem ACK de ninguém), cancela e marca comunicação.
- RAM do G0B1 = 144 KB contígua em 0x20000000 [VERIFICAR]; paridade de RAM (option byte) não verificada.
- Transceptor: V1 não tem pino de habilitação (SIT1044T com STB por resistor, conforme bg_fw).
- Keccak em C (`mupq/common/keccakf1600.c`), PQClean `clean` (ML-KEM, ML-DSA com `*_signature_ctx` e ctx vazio, Falcon `crypto_sign_signature` destacada), mbedTLS 3.6.8 com `mbedtls_cfg/` (mesmo config da ECU1).
- Correção funcional (assinatura/CT interoperáveis com o ecu1_fw/liboqs) **não testada** nesta etapa.

## 14/12/2026 — imagens com otimização única (-Os)
Misturar -O2 (mldsa, ecc) com -Os (falcon) enviesa a comparação Falcon × ML-DSA, inclusive o decaps.
Por isso recompilei com `-Opt Os`. As saídas têm sufixo `_Os`; as -O2 originais continuam em `build\` e também estão copiadas em `build_antes_Os_2026-12-14\`.

| imagem | flash | ram |
|---|---|---|
| mldsa -Os | 36 876 B (28,1%) | 14 436 B |
| ecc_uecc -Os | 40 280 B (30,7%) | 6 516 B |
| falcon -Os | sem mudança (127 364 B) | |

Versões usadas:
- arm-none-eabi-gcc 13.3.1 (Arm GNU Toolchain 13.3.Rel1);
- pqm4 0dd10ee, mupq 0a7c576, PQClean 2cc6471;
- micro-ecc e mbedTLS estão sem `.git` aqui, então a versão precisa ser conferida na origem (o texto cita "micro-ecc v2.1" [VERIFICAR]).
