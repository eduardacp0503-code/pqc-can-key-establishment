# Wire-time model, protocol, and formal analysis — PQC key establishment over CAN FD / CAN XL

Companion code for the article *Post-Quantum Key Establishment for CAN FD and CAN XL*.
Every model, protocol, and formal-analysis number of the article is produced by a script in this folder.

| Folder | Content | Command |
|---|---|---|
| `wiretime/canmodel.py` | CAN FD / CAN XL wire-time model (equations in the manuscript appendix) | library |
| `wiretime/reproduce.py` | checks vs Linux `can/length.h`, Table 8 reproduced from Table 6, crossover rates, verdict robustness | `python3 wiretime/reproduce.py` |
| `wiretime/bitexact.py`, `exact_table8.py` | bit-exact dynamic stuffing on real artifacts | `python3 wiretime/exact_table8.py` |
| `wiretime/sensitivity.py` | ISO-TP/STmin, bus-load bound and Monte Carlo, envelope | `python3 wiretime/sensitivity.py` |
| `wiretime/mcu_projection.py` | Cortex-M4 projection from pqm4 cycle counts | `python3 wiretime/mcu_projection.py <pqm4 benchmarks.md>` |
| `wiretime/v2_paths.py` | frame counts, 32 combinations x {FD, XL} x {unilateral, mutual, revised path} | `python3 wiretime/v2_paths.py` |
| `tools/gen_artifacts.py` | real ML-KEM / ML-DSA / Falcon / ECDSA artifacts (liboqs 0.15.0, OpenSSL) | `python3 tools/gen_artifacts.py 200` |
| `protocol/` | reference implementation of the as-measured (v1) and revised (v2) handshakes + attack tests | `python3 protocol/attack_tests.py 100 Falcon-512` |
| `formal/` | Tamarin models of v1 and v2 (`tamarin-prover --prove <file>`) | Tamarin 1.10.0, Maude 3.2 |
| `stats/tail_stats.py` | batch-bootstrap and peaks-over-threshold tail statistics for per-trial logs | see docstring |
| `results/` | all outputs (CSV/TXT) | |

Environment used: Python 3.13, liboqs 0.15.0 (commit 97f6b86, built with `OQS_ENABLE_KEM_HQC=ON`),
liboqs-python 0.16.0, pyca/cryptography, NumPy/SciPy/Matplotlib, Tamarin 1.10.0 with Maude 3.2,
pqm4 commit 0dd10ee (benchmarks.md).

**Not included here (to be added by the authors before deposit):** the C measurement harness
(`handshake_matrix*.c`, `handshake_classical.c`), the board isolation script, the raw per-trial
logs of both campaigns (`results/campaign2*`, `hybrid_matrix_trials.csv`, attack-trace logs),
`merge_report.md` and `env.txt`. The Data Availability statement of the manuscript commits to
depositing all of them with this folder in one Zenodo record with a DOI.

Limitations: the protocol implementation is functional (Python, x86) and is not a timing
benchmark; the Cortex-M4 numbers are projections from published cycle counts measured at
24 MHz (a lower bound at higher clocks); the bus-load background set is synthetic.
