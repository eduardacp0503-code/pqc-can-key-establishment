#!/bin/bash
# run_host_test.sh -- teste de interoperabilidade PQClean Falcon-512 -> FN-DSA(pqm4, modo Falcon original), no PC (WSL/Linux).
# Uso (a partir de qualquer pasta):  bash run_host_test.sh
# Nao toca em nada do pqm4: copia o diretorio m4f do FN-DSA para uma pasta temporaria e zera o archflags.h DA COPIA
# (assim o FN-DSA compila em C puro no x86). Escreve ../bench_vectors.h (vetores do bench da placa) e um log.
set -e
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PQ4="$HERE/../../third_party/pqm4"
FN="$PQ4/crypto_sign/fndsa_provisional-512/m4f"
PQC="$PQ4/mupq/pqclean"
FALC="$PQC/crypto_sign/falcon-512/clean"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
mkdir "$T/fn"; cp "$FN"/*.c "$FN"/*.h "$T/fn/"
printf '#define FNDSA_ASM_CORTEXM4 0\n' > "$T/fn/archflags.h"
FNSRC="codec.c mq.c sha3.c util.c"          # so o necessario para o verify (kgen/sign nao entram)
mkdir "$T/o_fn" "$T/o_pq"
cd "$T"
(cd o_fn && gcc -std=gnu11 -O2 -Wall -Wno-unused-function -DFNDSA_AVX2=0 -I ../fn -c $(for f in $FNSRC; do echo ../fn/$f; done))
gcc -std=gnu11 -O2 -DFNDSA_AVX2=0 -I fn -c "$HERE/../fndsa_orig_verify.c" -o o_fn/fndsa_orig_verify.o
# PQClean: o clean/ + fips202 portatil do pqclean/common; randombytes fornecido pelo teste
(cd o_pq && gcc -std=gnu11 -O2 -Wall -Wno-unused-function -I "$FALC" -I "$PQC/common" -c "$FALC"/*.c "$PQC/common/fips202.c")
gcc -std=gnu11 -O2 -I "$FALC" -I "$PQC/common" -c "$HERE/gen_vectors.c" -o gen_vectors.o
gcc -o gen_vectors gen_vectors.o o_fn/*.o o_pq/*.o -lm
./gen_vectors | tee "$HERE/host_test_log.txt"
cp bench_vectors.h "$HERE/../bench_vectors.h"
