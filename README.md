# Artifact: post-quantum key establishment over CAN FD and CAN XL

Code, firmware, per-trial records, and analysis scripts of the article
"Post-Quantum Key Establishment on a Physical CAN FD Bus: Measurements from Gateway-Class to
Microcontroller ECUs and a Wire-Time Model for CAN XL" (E. C. Pissolatto, P. Branco, F. Hessel).
DOI of all versions: 10.5281/zenodo.25238568 (v1.0: 10.5281/zenodo.25238569).

### Changes in v1.1

- E2 with faster implementations: firmware images in `code/mcu/ecu1_fw_fast/` (speed-optimized pqm4
  variants, `-O3`, Keccak-f[1600] executing from CCM SRAM, and a no-cache ablation), per-trial records
  `results/e2_mcu/e2fast_trials.csv` (11 100 handshakes, with a same-day control run of the original image),
  run logs `results/e2_mcu/e2_e2fast_*.log`, and analysis `analysis/e2fast_analise.py`.
- E1 verdicts without the host latency and the hybrid ECDH-P256 + ML-KEM estimate:
  `analysis/e1_semL_hibrido.py`, outputs in `results/semL_hibrido/`.
- Corrected the Cortex-A53 clock in this README (1.3 GHz, not 1.5 GHz).

## Contents

| Folder | What it holds | Article |
|---|---|---|
| `code/` | Handshake programs for Linux/SocketCAN (`handshake_matrix_v4.c` and earlier versions), sweep and run scripts, CPU isolation, HCRL conversion and replay, E3 controller (`e3_ctl.c`) | vcan campaigns, E1, E2, E3 |
| `code/mcu/ecu1_fw/` | ECU1 firmware, STM32G431 (Cortex-M4, 160 MHz): ML-KEM/ML-DSA (pqm4), Falcon (PQClean), ECDH/ECDSA (Mbed TLS or micro-ecc) | E2, E3 |
| `code/mcu/ecu1_fw_fast/` | Faster ECU1 images built from `ecu1_fw/` by `build_fast.ps1`: pqm4 `m4fspeed`/`m4f`, `-O3`, optional code in CCM SRAM, optional cache-off ablation; prebuilt `I1_fast.hex`, `I2_ccm.hex`, `I3_nocache.hex` | E2 (faster implementations) |
| `code/mcu/ecu2_g0b1_fw/` | ECU2 firmware, STM32G0B1 (Cortex-M0+, 64 MHz), PQClean `clean` | E3 |
| `code/mcu/bg_fw/` | Background-traffic generator (HCRL attack-free trace, 27 identifiers), STM32G0B1 | E1, E2 |
| `analysis/` | Python and PowerShell scripts that produce every derived number and table | all |
| `results/` | Per-trial CSVs, run logs, and summaries | all |
| `tools_serial/` | Transfer of files between the PC and the board over the serial console (base64 with SHA-256 check) | all physical experiments |
| `model/` | Wire-time model, bit-exact stuffing encoder, Cortex-M4 projection, revised-protocol reference implementation and attack tests, Tamarin models | Sections on the model and the protocol |

Large files (per-trial CSVs over 20 MB and the logic-analyzer captures, `.sr`/`.vcd`) are not in the git
repository. They form a companion dataset, https://doi.org/10.5281/zenodo.25240184 (CC BY 4.0), and
`MANIFESTO_DADOS_GRANDES.txt` lists them. Each zip keeps the paths relative to this repository; extract it here.

| Zip in the dataset | Contents | MD5 |
|---|---|---|
| `e1_capturas_parte1_la3.zip` | E1 captures, `results/e1_fisico/analisador_logico/la3/` | `e7f1d51949f75486522b2ec3ea7dfbd8` |
| `e1_capturas_parte2_la3c.zip` | E1 captures, `.../analisador_logico/la3c/` | `16ac3a6dad8a896e5afb9bbc89a7a5a2` |
| `e1_capturas_parte3_outros.zip` | E1 captures, `.../analisador_logico/ocupacao_fundo/` and loose files | `5b0c54459b1e57aef019dba75302d17d` |
| `e2_capturas_gpio.zip` | E2 GPIO captures, `results/e2_mcu/analisador_gpio/` | `12e25cd5f367b8759f82edfa359b4fa6` |
| `e3_capturas_analisador.zip` | E3 captures, `results/e3_mcu_mcu/analisador/` | `d975a8489a203db3f9ce8821f9b4a726` |
| `hybrid_fuzzy_traces.zip` | full attack traces (`results/hybrid_fuzzy_*`, `code/fuzz_test/fuzzy_replay.csv`) | `d61f9c83f5df25e7cf1d9c66f510705b` |

The `LEIA-ME.txt` in the dataset was written before the E1 captures were split; it lists a single
`e1_capturas_analisador_logico.zip`, whose contents are the three `e1_capturas_parte*.zip` above.

## Versions

- Linux nodes: Variscite DART-MX8M (i.MX 8M Quad, Cortex-A53, 1.3 GHz), Debian Bookworm, kernel 6.6.52 (Variscite),
  liboqs 0.15.0, SocketCAN; USB CAN FD adapters with candleLight firmware (`gs_usb`).
- MCU toolchain: arm-none-eabi-gcc 13.3.1, ECU1 (STM32G431) images built with `-O2` (faster images in `ecu1_fw_fast/`: `-O3`) and ECU2 (STM32G0B1) images with `-Os`, as described in `code/mcu/*/README.md`.
- Third-party libraries (not included; fetch them into `code/mcu/third_party/`):
  - pqm4, commit `0dd10ee5c4572bcf3abb80f46b997edc3055d48c` (https://github.com/mupq/pqm4), with mupq `0a7c576` and PQClean `2cc6471`;
  - micro-ecc v2.1, release tarball `micro-ecc-v2.1.tar.gz` (https://github.com/kmackay/micro-ecc/releases/tag/v2.1), SHA-256 `8cf81b2a5c6801805c54dcdbcc6b6f1e3aa039571cd5989040ad5fef8fc39353`;
  - Mbed TLS 3.6.8, release tarball `mbedtls-3.6.8.tar.bz2` (https://github.com/Mbed-TLS/mbedtls/releases/tag/mbedtls-3.6.8), SHA-256 `bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b`.

## Datasets (not redistributed)

- HCRL Car-Hacking dataset (attack-free and attack traces): https://ocslab.hksecurity.net/Datasets/car-hacking-dataset
  (Song, Woo, and Kim, Veh. Commun., 2020). Place the files in `datasets/hcrl/` and run `code/convert_hcrl.py`.
- SynCAN: https://github.com/etas/SynCAN (Hanselmann et al., IEEE Access, 2020).

## Reproducing the numbers

Each analysis script names its inputs and outputs in its header. For example:
- `analysis/e1d_carga_analise.py`: E1 decisive combinations and background load sweep (`results/e1_fisico/e1d_carga/`);
- `analysis/e2p_analise.py`: E2 paired background experiment (`results/e2_mcu/e2p/`);
- `analysis/e3_os_resumo.py` and `analysis/e3_la_analise.py`: E3 (`results/e3_mcu_mcu/`);
- `analysis/modelo_com_latencia.py`: model verdicts with host latency (uses `model/wiretime/`);
- `model/wiretime/reproduce.py`: wire-time model validation and deadline counts.
- `analysis/e1v2_analise.py` and `analysis/e3v2_analise.py`: revised protocol (v2) on E1 and E3 (`results/e1_fisico/e1v2/`, `results/e3_mcu_mcu/e3v2/`);
- `analysis/session30_analise.py` and `analysis/plot_session30.py`: AES-GCM amortization, 30 runs per session length (`results/session30/`);
- `analysis/e2fast_analise.py`: E2 with faster implementations against the original E2 (`results/e2_mcu/e2fast_trials.csv`);
- `analysis/e1_semL_hibrido.py`: E1 verdicts without the host latency and the hybrid ECDH-P256 + ML-KEM estimate (`results/semL_hibrido/`).

Outputs that the project writes outside `analysis/` and `results/` (the manuscript figures and notes) are redirected to `results/` in this artifact.

The scripts below run only with data that is not in the git repository:
- logic-analyzer captures (`.vcd`/`.sr`, listed in `MANIFESTO_DADOS_GRANDES.txt`): `e2_gpio_timeline.py`, `la3_analise.py`, `ocupacao_fundo.py`;
- per-trial files larger than 20 MB (same manifest): `revision_stats.py`, `revision_stats2.py`;
- the HCRL and SynCAN datasets (see above): `characterize_attack_datasets.py`, `revision_stats3.py`;
- command-line tools that take a capture or CSV as argument: `la_frames.py`, `la_handshake_breakdown.py`.
All other scripts in `analysis/` run from a fresh clone (checked on 14/12/2026).

Requirements: Python 3 with numpy, pandas, and matplotlib; sigrok-cli for the logic-analyzer captures.

## License

MIT (see `.zenodo.json` and `CITATION.cff`). Third-party code keeps its own license.
