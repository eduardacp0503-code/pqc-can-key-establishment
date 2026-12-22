# E1 com fundo HCRL 1×: handshake em prioridade alta × baixa — 21/12/2026

Origem: `e1lp_trials.csv` (pacote `e1lp_pack.tgz`, SHA-256 077eaa89…). Script: `code/run_e1_lowprio.sh`;
binário de prioridade baixa = `handshake_matrix_v3.c` com `-DHS_ID_BASE=0x6A0` (IDs 0x6A0–0x6A3, abaixo de
todos os IDs HCRL, máx. 0x690); alta = binário original (0x100–0x103). Blocos de 1000 em ordem ABBA,
mesma sessão, mesmo fundo (V1 `bg_hcrl_v1_d5M`, 973 121 frames em 498 s ≈ 1 954 frames/s). 1/5 Mbit/s.
24 000 handshakes, todos `ok`. p50/p99 nearest-rank; IC 95% exato do p99 (postos 3947 e 3973 de 4000).

| Combinação | Prioridade | n | p50 (ms) | p99 (ms) | IC 95% p99 | máx |
|---|---|---|---|---|---|---|
| ML-KEM-512 + ECDSA-P384 | alta  | 4000 | 12.565 | 13.665 | [13.573, 13.752] | 14.330 |
| ML-KEM-512 + ECDSA-P384 | baixa | 4000 | 13.204 | 15.802 | [15.739, 15.899] | 16.575 |
| ML-KEM-768 + ML-DSA-44  | alta  | 4000 | 12.549 | 13.797 | [13.767, 13.831] | 16.020 |
| ML-KEM-768 + ML-DSA-44  | baixa | 4000 | 15.629 | 17.255 | [17.158, 17.322] | 17.882 |
| ML-KEM-768 + ECDSA-P384 | alta  | 4000 | 14.445 | 15.566 | [15.511, 15.600] | 15.782 |
| ML-KEM-768 + ECDSA-P384 | baixa | 4000 | 15.668 | 17.952 | [17.894, 18.012] | 18.534 |

Reprodutibilidade entre sessões (alta, aqui) × tab:decisive Bg 1× de 06/12 (p99): 13.67 × 13.63; 13.80 × 13.80; 15.57 × 15.58.
Medianas por bloco estáveis (variação ≤ 0.13 ms entre blocos da mesma condição).
