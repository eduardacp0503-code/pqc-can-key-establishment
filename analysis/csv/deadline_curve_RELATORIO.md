# Curva de viabilidade por deadline (E1, E2, E3), 21/12/2026

**Script:** `analysis/deadline_curve.py` (só pandas, numpy e math).
**Para reproduzir:** `python analysis/deadline_curve.py`, rodado a partir da raiz do repositório.
**Saídas:** `analysis/csv/deadline_bounds.csv` (203 linhas), `deadline_curve.csv` (pontos de degrau), `deadline_validacao.csv` (cada número das tabelas comparado com o recálculo) e `results/deadline_curve/fig_deadline_curve.tex`.
As tabelas do artigo comparadas estão em `analysis/paper_tables.tex`.

## Regra usada

- **U** é o limite superior do IC 95% do p99, calculado pela estatística de ordem e sem supor distribuição. U = X_(u), em que u é o menor posto com P(Bin(n; 0,99) ≤ u−1) ≥ 0,975.
- **L** é o limite inferior: L = X_(l), em que l é o maior posto com P(Bin ≤ l−1) ≤ 0,025.
- Conferi os postos com aritmética inteira exata:

| n | l | u |
|---|---|---|
| 10 000 | 9 880 | 9 920 |
| 8 979 | 8 870 | 8 908 |
| 500 | 490 | 500 (U = máximo) |
| 300 | 293 | não existe |
| 100 | 97 | não existe |

- U só é identificável a partir de n = 368 (e aí U = máximo). U fica abaixo do máximo só a partir de n = 555.
- Curva: número de combinações com U ≤ D. Quando U não é identificável, a curva usa o máximo amostral, e isso vem sinalizado.

## 1. Validação: todas as tabelas reproduzidas

Os números foram lidos de `analysis/paper_tables.tex` e comparados com os CSVs brutos:

| Tabela | Números reproduzidos | Fonte bruta |
|---|---|---|
| tab:phys_matrix (p50, p99, máx.) | 96/96 | `e1_fisico/e1_trials.csv`, tag `e1_fd_1_5` |
| tab:decisive (p99 e IC) | 49/49 | `e1d/e1d_*trials.csv`, `e1d_carga/e1d_*trials.csv` |
| tab:mcu (p50, p99, medianas do Mbed TLS) | 69/69 | `e2bg` (`e2_ctl`), `e2fn` (`e2fn_ctl`), `e2uc` (`e2uc_ctl`, `e2uc2_ctl`), `e2ec` (`ctl`) |
| tab:mcufast (4 colunas) | 60/60 | `e2fast_trials.csv` (I1 e I2), `e2fnm4_trials.csv` (`e2fnm4_F1_fd_1_5`) |
| tab:e3 (p50, p99) | 46/46 | `e3_mcu_mcu/Os/*.csv` (n = 300), `e3_mcu_mcu/e3_ML-KEM-*_Falcon-*.csv` (n = 100) |

As contagens do texto também batem. Com o p99 pontual e n = 500, a 1/5 Mbit/s ficam abaixo de 14 ms 19/32 combinações e abaixo de 20 ms 28/32. A 1/2 Mbit/s ficam 5/32 e 11/32.

## 2. Contagens por curva (U ≤ D)

| Curva | n combos | D = 14 ms | D = 20 ms | Primeiro degrau | Atinge o máximo em |
|---|---|---|---|---|---|
| E1 ocioso, 1/5 Mbit/s (U de n = 10⁴ nas 7 decisivas, senão n = 500) | 32 | **19** | **28** | 5,14 ms | 25,36 ms (ML-KEM-1024 + ECDSA-P521) |
| E1 com fundo 1× (só as 7 decisivas, n = 10⁴) | 7 | 2 | 7 | 13,66 ms | 16,49 ms (ECDH-P256 + ML-DSA-87) |
| E1 com fundo 2× (7 decisivas) | 7 | 1 | 7 | 13,88 ms | 19,35 ms |
| E1 com fundo 2,5× (7 decisivas) | 7 | 1 | 7 | 13,87 ms | 19,43 ms |
| E1 ocioso, só as 7 decisivas (n = 10⁴) | 7 | 4 | 7 | 12,74 ms | 15,35 ms |
| E2, imagem mais rápida medida | 28 | **1** | **2** | 12,85 ms | 124,31 ms (ML-KEM-1024 + ML-DSA-87) |
| E2, menor memória | 28 | **0** | **1** | 18,86 ms | 124,31 ms |
| E3 (máximo amostral; U não identificável) | 23 | **0** | **0** | 51,78 ms | 203,18 ms (ECDH-P256 + ECDSA-P384); 14/23 até 130 ms |
| (extra) E1 ocioso, 1/2 Mbit/s | 32 | 5 | 11 | 6,70 ms | 42,23 ms |

- **As contagens de E1 a 14 e 20 ms coincidem com as do artigo (19/32 e 28/32).** O conjunto de combinações também é o mesmo: nenhuma combinação tem p99 < 14 ms e U > 14 ms.
- Em E1, os degraus caem em 5,14; 5,92; 7,27; 7,72 (duas combinações); 9,18 ... 13,61 (19.ª combinação); 14,42; 15,14; 15,35 ... 19,53 (28.ª); 21,23; 21,45; 23,10; 25,36 ms. A lista completa está em `deadline_curve.csv`.
- **Na imagem mais rápida de E2, a 1.ª combinação é ML-KEM-512 + Falcon-512** (fast + CCM + asm), com U = 12,85 ms. A 2.ª é ML-KEM-768 + Falcon-512 (asm), com U = 16,58 ms. A 3.ª, ML-KEM-1024 + Falcon-512 (asm), com 21,55 ms.
- As imagens rápidas só cobrem 9 combinações. Nas outras 19 vale a de menor memória, e as duas curvas coincidem a partir de 58,69 ms.
- A "imagem mais rápida" é a de menor U entre: menor memória, fast, fast + CCM e + asm.
- **E3 com D = 100 ms dá 7/23**, igual ao texto ("seven combinations stay below 100 ms").

## 3. Combinações com U não identificável

Para p = 0,99 e IC de 95%, U só existe com n ≥ 368. Ficaram sem U:

- **E3:** as 23 combinações (17 com n = 300 e 6 com Falcon, n = 100). A curva de E3 usa o máximo amostral, sem garantia de 95%, e a legenda da figura diz isso ("sample maximum"). L existe para todas. Os limites inferiores, já acima de 14 e de 20 ms (L ≥ 51,77 ms), sustentam o "não cumpre" a 14 e a 20 ms.
- **E2, execuções fora das tabelas:** os controles de 16/12 (4 combinações, n = 100) e a imagem sem prefetch e sem caches (2 combinações, n = 100). Nenhuma entra nas curvas.

Também é preciso cuidado com n = 500 (todo o E2 e 25 combinações de E1). U existe, mas é o máximo amostral (u = n), de modo que um único handshake lento define o deadline. Exemplo: ECDH-P256 + ML-DSA-87 tem máximo de 17,48 ms com n = 500, mas U = 15,14 ms com n = 10⁴. Nas combinações com n = 500, a curva é conservadora e ruidosa nos degraus.

## 4. Falhas

- **Só há falhas numa célula:** E1 com fundo 2,5×, ML-KEM-512 + ECDSA-P384, bloco b02, 21 `comm_fail` em 9 000 tentativas (hs ≈ 2 s, timeout).
  - Excluindo as falhas: U = 14,880 ms (u = 8 908/8 979).
  - Contando as falhas como +∞: U = 14,912 ms (u = 8 929/9 000), +0,03 ms.
  - Com as falhas como +∞, o p99 passa de 14,83 para 14,88 ms.
  - Nenhuma contagem a 14 ou 20 ms muda. As curvas "excluded" e "as_inf" são idênticas em todos os outros casos.
- **Bloco interrompido de 2,5×:** foi descartado antes de gravar, quando o adaptador do ECU1 parou. Ele não está no CSV e não pode ser contado como falha. Isso já está no texto do artigo.
- **Todas as outras execuções usadas têm só `status = ok`.** As linhas "Status:" dos logs confirmam zero `abort_verify`, `verify_fail`, `ss_mismatch` e `comm_fail`. Conferi os logs de E1 (`e1.out`, `e1d` ocioso e com fundo), de E2 (`ctl`, `fn_ctl`, `uc_ctl`, `uc2_ctl`, `ec_ctl`, `ec2_ctl`, fast I1 e I2, F1) e de E3 (todas as 23).

## 5. Interpretação

**O que os dados mostram.**
- No E1 ocioso, a 1/5 Mbit/s, a curva sobe entre 5 e 25 ms, e 19 e 28 das 32 combinações cumprem 14 e 20 ms.
- Com o microcontrolador como iniciador (E2), a curva desloca-se para 13–124 ms.
- Com as duas ECUs em microcontrolador (E3), desloca-se para 52–203 ms.

**Possível explicação técnica.** O deslocamento acompanha o custo de computação no Cortex-M4 (E2) e a decapsulação no Cortex-M0+ (E3), já discutidos no artigo. A curva só torna visível em que deadline cada par de nós começa a ser viável.

**Ressalvas.**
- **Fundo em E1:** a curva só tem as 7 combinações decisivas, então não serve para comparar com a curva ociosa de 32.
- **E2 sem fundo:** não há curva de E2 com tráfego de fundo.
- **E3 não tem U.** Para tê-lo seriam precisos ≥ 368 handshakes por combinação, e ≥ 555 para que U não seja o próprio máximo.
- **Viés otimista na "imagem mais rápida".** Escolher o menor U entre imagens dá um pequeno viés otimista, porque é o mínimo de máximos amostrais.
- **Imagem rápida com ECC fora da curva.** `e2fast_I1ecc_fd_1_5` (ML-KEM-512 + ECDSA-P256 com U = 26,34 ms; ECDH-P256 + ECDSA-P256 com 35,09 ms) não está em nenhuma tabela do artigo e ficou fora da curva. Se entrasse, nenhuma contagem a 14 ou 20 ms mudaria.
