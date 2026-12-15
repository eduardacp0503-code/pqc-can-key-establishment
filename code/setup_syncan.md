# Setup SynCAN na DART

Workflow offline via pendrive (mesmo padrão das outras transferências).

## 1. No Windows: baixar o SynCAN

Visita `github.com/etas/SynCAN` e clica no botão verde **Code** → **Download ZIP**.
Ou baixa direto pelos arquivos:

- `train_1.csv` — sessão normal de condução (~110 MB)
- `train_2.csv` — outra sessão (opcional)
- `test_normal.csv` — teste normal (opcional)

Pra começar, **train_1.csv basta**.

## 2. Copiar para pendrive

Copia o arquivo `.csv` pra raiz do pendrive (ex: `D:\train_1.csv`).
Ejeta o pendrive direito.

## 3. Na DART: montar e copiar

```bash
# Verifica que o pendrive montou
lsblk

# Geralmente em /run/media/sda1
mkdir -p ~/pqc-handshake/datasets
cp /run/media/sda1/train_1.csv ~/pqc-handshake/datasets/
ls -lh ~/pqc-handshake/datasets/
```

## 4. Compilar o replayer

```bash
cd ~/pqc-handshake
gcc -O2 -o dataset_replayer dataset_replayer.c
chmod +x sweep_realistic.sh
```

## 5. Rodar

```bash
./sweep_realistic.sh datasets/train_1.csv ML-KEM-768 20
```

Saída fica em `sweep_realistic.txt`.

## 6. Comparar com o ruído sintético

Pra comparação direta:

```bash
# Sintético uniforme (do trabalho atual)
./handshake ML-KEM-768 5000 20 > sweep_synthetic_5kfps.txt

# Realista (SynCAN)
./sweep_realistic.sh datasets/train_1.csv ML-KEM-768 20
mv sweep_realistic.txt sweep_realistic_syncan.txt
```

Os dois arquivos podem ser parseados pelo `parse_results.py` (extender o parser
pra incluir um novo campo `noise_source = synthetic|realistic`).

## Notas técnicas

- **Mapeamento de IDs:** o SynCAN usa nomes simbólicos `id1..id10`. O replayer
  mapeia para `0x300..0x309` para evitar colisão com os IDs de handshake
  (`0x100` = PUBKEY, `0x101` = CIPHERTEXT).
- **Payload:** o SynCAN traz sinais decodificados, não bytes brutos. Para
  geração de carga no barramento, payload arbitrário (8 zeros) basta — o que
  importa é o **padrão temporal** e a **distribuição de IDs**.
- **Timing:** o replayer respeita os timestamps relativos do CSV via
  `clock_nanosleep`, então a taxa instantânea reproduz a captura real (não é
  uniforme como o ruído sintético).
- **Loop:** com `--loop`, o arquivo reinicia do começo ao chegar no fim. Para
  campanhas longas (handshakes em série) isso evita ter que baixar um CSV
  gigante.