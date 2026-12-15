# E2 — marcador GPIO no analisador lógico (13/12/2026)

- Combinação: ML-KEM-512 + Falcon-512. ECU1 = STM32G431 (V2) a 160 MHz com `ecu1_multi_d5M_uecc.hex`; ECU2 = Variscite (`handshake_matrix_v4`, `--remote-ecu1`). 1 Mbit/s nominal / 5 Mbit/s dados, sem tráfego de fundo.
- Analisador fx2lafw a 24 MHz: **D0 = CANL** (referência GND do barramento), **D1 = PA13/SWDIO** da ECU1 (alto durante verify + encaps).
- GND do analisador na trilha GND do barramento (borne G).
- Três capturas `e2_gpio_mlkem512_falcon512_24MHz_{1,2,3}.sr` (+ .vcd). O clone parou em 15 848 448 amostras (~0,66 s) em cada uma.
- Cada captura tem 31 pulsos do marcador com mediana de 12,00 ms, que é verify (7,08 ms) + encaps (4,92 ms) medidos pelo DWT no mesmo teste.
- Handshakes em laço contínuo (3000 tentativas, interrompidas por timeout): a saída do programa não foi guardada. Usar estas capturas só para a figura da linha do tempo, não como dado de latência.
- **Pinagem do P1 da V2, confirmada no analisador:** a contagem é feita a partir do furo **mais longe do USB**:
  - 1 = 3V3 (lê 1);
  - 2 = GND (lê 0);
  - **3 = SWDIO/PA13** (pulsos);
  - 4 = SWCLK (presumido).
  - A descrição "de cima para baixo: SWCLK, SWDIO, GND, 3V3" do ESTADO é essa mesma ordem, contada a partir do USB.
