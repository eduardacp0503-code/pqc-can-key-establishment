# Reteste da anomalia (ML-KEM-768 + ECDSA-P384 a 2x do fundo) — 21/12/2026

Origem: `e1lr_trials.csv` (pacote `e1lr_pack.tgz`, SHA-256 016b9d78…), tags `e1lr2_*`. Script `code/run_e1_load_recheck.sh`.
E1, 1/5 Mbit/s, handshake em prioridade alta (binário original, IDs 0x100–0x105), fundo HCRL (V1 `bg_hcrl_v1_d5M`)
a 1x e 2x alternados em blocos de 1000, ordem ABBA, mesma sessão; 24 000 handshakes, todos ok.
Taxa do fundo conferida pelo contador da V1 por bloco: 1 952 frames/s (1x) e 3 905 frames/s (2x).
p50/p99 nearest-rank; IC 95% exato do p99 (n = 4000). Valores em ms.

| Combinação | Fundo | p50 | p99 [IC 95%] | máx | p99 da tab:decisive (1x: 06/12; 2x: 13–14/12) |
|---|---|---|---|---|---|
| ML-KEM-512 + ECDSA-P384 | 1x | 12.54 | 13.67 [13.62, 13.76] | 14.12 | 13.63 |
| ML-KEM-512 + ECDSA-P384 | 2x | 13.54 | 14.82 [14.79, 14.88] | 15.24 | 14.89 |
| ML-KEM-768 + ECDSA-P384 | 1x | 14.41 | 15.55 [15.52, 15.60] | 15.84 | 15.58 |
| ML-KEM-768 + ECDSA-P384 | 2x | 15.56 | 16.71 [16.66, 16.79] | 17.34 | **19.24** (p50 17.18) |
| ML-KEM-768 + ML-DSA-44  | 1x | 12.57 | 13.78 [13.75, 13.84] | 14.16 | 13.80 |
| ML-KEM-768 + ML-DSA-44  | 2x | 12.58 | 13.81 [13.78, 13.84] | 15.81 | 13.86 |

Conclusão: cinco das seis células reproduzem a tab:decisive dentro de 0,07 ms no p99. A anomalia não se reproduz: hoje,
ML-KEM-768 + ECDSA-P384 sobe +1,15 ms (p50) e +1,16 ms (p99) de 1x para 2x, como ML-KEM-512 + ECDSA-P384
(+1,00 / +1,15), contra +2,8 / +3,7 ms na sessão da varredura de carga (13–14/12). O efeito foi específico daquela sessão (causa não identificada).
O veredito a 14 ms não muda (16,71 e 19,24 ms estão acima).

Nota: a 1ª tentativa de hoje (tags `e1lr_*`, sem o "2") ficou toda a 1x — o bg_fw ignora a escala nova se o fundo
já estiver rodando (`cmd == 1 && !running`); a resposta 0x7F1 ecoa a escala pedida mesmo sem aplicá-la. Corrigido
parando o fundo antes de cada bloco. Esses dados valem como réplica a 1x. As rodadas de 06/12 partiram do fundo parado
(resposta 0x7F1 de início com contador zerado na de 2x), então não foram afetadas.
