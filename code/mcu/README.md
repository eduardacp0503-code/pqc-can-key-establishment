# E2: firmware de ECU no STM32G431 (WeAct V2)

## Ferramentas (instaladas em 30/11/2026, sem administrador)
- Compilador Arm GNU Toolchain **13.3.rel1** (mingw-w64-i686, arm-none-eabi), baixado de developer.arm.com.
  - SHA-256 do zip conferido com o `.sha256asc` oficial: `e46fda04…1167a095`.
  - Instalado em `%LOCALAPPDATA%\pqc-tools\arm-gnu-toolchain-13.3.rel1-mingw-w64-i686-arm-none-eabi\bin` (não está no PATH do sistema).
- `make` 4.4.1: `winget install ezwinports.make --scope user`.

## pqm4 (third_party/pqm4)
- Clone raso com submódulos: `github.com/mupq/pqm4`, commit `0dd10ee5c4572bcf3abb80f46b997edc3055d48c` (2026-11-09).
  - Submódulo `mupq`: `0a7c5769`.
  - Submódulo `libopencm3`: `1f3abd43`.
- **No Windows, os links simbólicos do git viram arquivos de texto.** Foram substituídos por cópias dos arquivos reais
  (3 971 links; falhou 1, em `mayo3`, que não usamos).
  - Por isso, `git status` dentro do pqm4 mostra os arquivos como modificados. É esperado.
- O pqm4 não tem plataforma STM32G4. O firmware vai ter build próprio, usando só as pastas dos esquemas mais
  `common/keccakf1600.S` e `mupq/common/fips202.c`.

## Teste de compilação (30/11/2026)
Flags: `-mcpu=cortex-m4 -mthumb -mfloat-abi=hard -mfpu=fpv4-sp-d16 -Os -ffunction-sections -fdata-sections`.
Link: `--specs=nano.specs --specs=nosys.specs -Wl,--gc-sections`.

- ml-kem-768/m4fstack, ml-dsa-44/m4fstack e fndsa_provisional-512/m4f compilam sem erro.
- Programa de teste "ECU1" (só `crypto_kem_enc` + verify, sem driver CAN):

| Build | .text (flash) | .bss (buffers do teste) |
|---|---|---|
| ML-KEM-768 + ML-DSA-44 verify | 26 904 B | 12 664 B |
| ML-KEM-768 + FN-DSA-512 verify | 29 360 B | 12 664 B |

O FN-DSA com só o verify ocupa ~29 KB de flash, contra ~104 KB do esquema completo, e cabe com folga nos 128 KB.
A pilha não está nesses números (pqm4: 2,3–3,4 KB no encaps, 2,7–5,0 KB no verify).

## Firmware ECU1 (`ecu1_fw/`, 30/11/2026). Ainda não testado na placa.
- Bare-metal, registradores escritos à mão em `g431.h`, sem HAL/CMSIS. **Todo endereço e campo está [VERIFICAR contra o RM0440].**
- Configuração:
  - SYSCLK 160 MHz (HSE 16 MHz, PLL, modo boost); FDCAN a 80 MHz (PLLQ);
  - FDCAN1 em PB8/PB9 (AF9); nominal 1 Mbit/s; dados 2 ou 5 Mbit/s (`-Data`); amostragem em 75%; TDC ligado.
- Cripto: ML-KEM e ML-DSA do pqm4 (`m4fstack`). Medição pelo DWT (ciclos). RNG por hardware (HSI48), com
  *fallback* xorshift sinalizado no REPORT. Pilha na CCM (8 KB reservados).
- Protocolo idêntico ao v3 no fio (0x100–0x103), mais 0x104 (SIG_PK) e 0x105 (REPORT) fora da janela medida.
  Ver o cabeçalho de `code/handshake_matrix_v4.c`.
- Build: `.\build.ps1 -Kem 768 -Dsa 44 -Data 5` ou `.\build.ps1 -All` (18 imagens em `build/`).
  - Flash ~29 KB e RAM 6,7–13,1 KB, além de 8 KB de pilha na CCM.
  - Os tamanhos de PK/CT/assinatura são conferidos contra o pqm4 em tempo de compilação (`sizes_check.c`).
- Diagnóstico pelo SWD: `g_diag[4]` em `0x20000008` (etapa da inicialização, frames recebidos, tentativas, FDCAN_PSR).

### Primeiro teste (roteiro)
1. **Gravar** o V2 que hoje é o `can0` com `build/ecu1_mlkem768_mldsa44_d5M.hex`:
   - entrar em DFU segurando o BOOT0 ao plugar e usar o STM32CubeProgrammer CLI (`-e all -w <hex> -v -s`),
     como em `placa-setup/weact_v2_firmware/README.md`;
   - depois de gravado, esse V2 deixa de ser adaptador USB. Ligado à Variscite, o USB serve só de alimentação.
2. **Variscite:**
   - compilar `handshake_matrix_v4.c` como o v3;
   - só o `can1` existe: `ip link set can1 type can bitrate 1000000 dbitrate 5000000 fd on restart-ms 100`
     e `txqueuelen 1000`.
3. **Rodar:** `./handshake_matrix_v4 ML-KEM-768 ML-DSA-44 20 --remote-ecu1 --iface-ecu2 can1 --warmup all --cpu-ecu2 1`.
   - Esperado: "MCU ECU1 ready (clock 160000000 Hz)" e `Status: ok=20`.
   - `ss_ok` confirma que o ML-KEM do pqm4 e o do liboqs chegam ao mesmo segredo.
4. **Se não responder:** ler `g_diag` pelo ST-Link (SWD) e olhar o barramento no analisador
   (se o MCU não dá ACK, a Variscite fica retransmitindo o primeiro frame).
5. **Para voltar ao Candlelight:** regravar `placa-setup/weact_v2_firmware/STM32G431_Candlelight2.5_WeActStudio_0x260416.hex`.

## Pontos em aberto
- **Compatibilidade de formato com a Variscite (liboqs):**
  - O ML-KEM do pqm4 segue o FIPS 203: o keygen faz hash de d‖k (`indcpa.c`, `buf[KYBER_SYMBYTES] = KYBER_K`). O `api.h` ainda chama o esquema de "Kyber768". Testar a interoperabilidade com o liboqs na prática.
  - O FN-DSA do pqm4 (`fndsa_provisional`, assinatura de 666 B) **não é o Falcon-512 do liboqs** (assinatura de até 752 B, 754 no fio).
  - Para a ECU1 no MCU verificar assinaturas da Variscite, há duas saídas:
    - (a) a Variscite usa o mesmo FN-DSA (compilar o código de referência para aarch64);
    - (b) o MCU usa o Falcon do PQClean (mesma origem do liboqs) [VERIFICAR].
- ECDSA: não está no pqm4.
