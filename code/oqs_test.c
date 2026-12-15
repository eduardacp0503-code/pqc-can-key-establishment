/*
 * oqs_test.c — ML-KEM-768 sanity check + first-pass benchmark
 *
 * Runs a single OQS_KEM_keypair / encaps / decaps cycle, verifies the shared
 * secret matches on both sides, and prints timing for each operation.
 * Used as the first liboqs validation after installation on the i.MX 8M Quad.
 *
 * Build:
 *   gcc -O2 -o oqs_test oqs_test.c -loqs -lcrypto
 *
 * Usage:
 *   ./oqs_test
 *
 * Author: Eduarda C. Pissolatto, PUCRS / uOttawa Mitacs
 * Phase 2A — first PQC measurement on the board
 *
 * NOTE: First crypto call in a process carries ~10 ms of liboqs lazy-init
 * cost. For accurate steady-state timings, add a warm-up call before timing.
 * (See handshake.c for the warm-up pattern.)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <oqs/oqs.h>

static long us_diff(struct timespec a, struct timespec b) {
    return (b.tv_sec - a.tv_sec) * 1000000L + (b.tv_nsec - a.tv_nsec) / 1000L;
}

int main(void) {
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!kem) { printf("KEM new failed\n"); return 1; }

    printf("Algorithm:        %s\n", kem->method_name);
    printf("Public key:       %zu bytes\n", kem->length_public_key);
    printf("Secret key:       %zu bytes\n", kem->length_secret_key);
    printf("Ciphertext:       %zu bytes\n", kem->length_ciphertext);
    printf("Shared secret:    %zu bytes\n", kem->length_shared_secret);
    printf("\n");

    uint8_t *pk = malloc(kem->length_public_key);
    uint8_t *sk = malloc(kem->length_secret_key);
    uint8_t *ct = malloc(kem->length_ciphertext);
    uint8_t *ss_a = malloc(kem->length_shared_secret);
    uint8_t *ss_b = malloc(kem->length_shared_secret);

    struct timespec t0, t1, t2, t3;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    OQS_KEM_keypair(kem, pk, sk);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    OQS_KEM_encaps(kem, ct, ss_b, pk);
    clock_gettime(CLOCK_MONOTONIC, &t2);
    OQS_KEM_decaps(kem, ss_a, ct, sk);
    clock_gettime(CLOCK_MONOTONIC, &t3);

    int ok = (memcmp(ss_a, ss_b, kem->length_shared_secret) == 0);
    printf("Shared secrets:   %s\n", ok ? "MATCH" : "MISMATCH");
    printf("\n");
    printf("Keypair time:     %ld us\n", us_diff(t0, t1));
    printf("Encaps time:      %ld us\n", us_diff(t1, t2));
    printf("Decaps time:      %ld us\n", us_diff(t2, t3));

    free(pk); free(sk); free(ct); free(ss_a); free(ss_b);
    OQS_KEM_free(kem);
    return ok ? 0 : 1;
}