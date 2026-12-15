#!/bin/bash
# Sweep complementary signatures: SLH-DSA (FIPS 205) + NIST round 4 candidates
# Reduced trials (10) because SLH-DSA-S sign is very slow (~2 seconds per trial)
TRIALS=10
for alg in SLH_DSA_PURE_SHA2_128S SLH_DSA_PURE_SHA2_128F \
           SLH_DSA_PURE_SHA2_192S \
           MAYO-1 MAYO-3 \
           cross-rsdpg-128-fast; do
    ./sig_bench "$alg" $TRIALS
    echo "---"
done