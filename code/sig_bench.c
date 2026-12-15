/*
 * sig_bench.c — Phase 11: standalone benchmark for digital signatures
 *
 * Measures keypair generation, sign, and verify times for PQC and classical
 * signature schemes on a fixed 32-byte message (representative of signing
 * a hash digest, the most common automotive case).
 *
 * CLI: ./sig_bench <algorithm> [n_trials]
 *
 * PQC algorithms (via liboqs):
 *   FIPS 204 (ML-DSA):  ML-DSA-44, ML-DSA-65, ML-DSA-87
 *   NIST PQC (Falcon):  Falcon-512, Falcon-1024
 *   FIPS 205 (SLH-DSA): SLH_DSA_PURE_SHA2_128S, SLH_DSA_PURE_SHA2_128F,
 *                       SLH_DSA_PURE_SHA2_192S, etc.
 *   NIST round 4:       MAYO-1, MAYO-3, cross-rsdpg-128-fast, ...
 *
 * Classical baseline (via OpenSSL):
 *   ECDSA-P256
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <oqs/oqs.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#define MSG_LEN     32
#define MAX_TRIALS  100

static long us_diff(struct timespec a, struct timespec b) {
    return (b.tv_sec - a.tv_sec) * 1000000L + (b.tv_nsec - a.tv_nsec) / 1000L;
}

static int cmp_long(const void *a, const void *b) {
    long la = *(const long*)a, lb = *(const long*)b;
    return (la > lb) - (la < lb);
}

static void print_stats(const char *name, long *arr, int n) {
    long sorted[MAX_TRIALS];
    memcpy(sorted, arr, n * sizeof(long));
    qsort(sorted, n, sizeof(long), cmp_long);
    long sum = 0; for (int i = 0; i < n; i++) sum += sorted[i];
    long mean = sum / n;
    long var = 0; for (int i = 0; i < n; i++) { long d = arr[i] - mean; var += d*d; }
    long sd = 0;
    if (n > 1) {
        long v = var / (n - 1);
        long lo = 0, hi = 100000000;
        while (lo < hi) { long mid = (lo+hi+1)/2; if (mid*mid <= v) lo = mid; else hi = mid - 1; }
        sd = lo;
    }
    printf("%-15s n=%3d  min=%7ld  p50=%7ld  avg=%7ld  p95=%7ld  max=%7ld  sd=%6ld  (us)\n",
           name, n, sorted[0], sorted[n/2], mean,
           sorted[(int)(n*0.95)], sorted[n-1], sd);
}

static void bench_pqc(const char *alg_name, int n_trials) {
    OQS_SIG *sig = OQS_SIG_new(alg_name);
    if (!sig) {
        fprintf(stderr, "Unknown algorithm: %s\n", alg_name);
        exit(1);
    }
    size_t pk_len = sig->length_public_key;
    size_t sk_len = sig->length_secret_key;
    size_t sig_max = sig->length_signature;

    uint8_t *pk = malloc(pk_len);
    uint8_t *sk = malloc(sk_len);
    uint8_t *signature = malloc(sig_max);
    uint8_t msg[MSG_LEN];
    memset(msg, 0xAB, MSG_LEN);

    /* Warm-up */
    OQS_SIG_keypair(sig, pk, sk);

    long kp[MAX_TRIALS], sn[MAX_TRIALS], vr[MAX_TRIALS];
    long sig_lengths[MAX_TRIALS];
    int verify_ok = 0;

    for (int i = 0; i < n_trials; i++) {
        struct timespec t0, t1, t2, t3;
        size_t sig_len = sig_max;

        clock_gettime(CLOCK_MONOTONIC, &t0);
        OQS_SIG_keypair(sig, pk, sk);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        OQS_SIG_sign(sig, signature, &sig_len, msg, MSG_LEN, sk);
        clock_gettime(CLOCK_MONOTONIC, &t2);
        OQS_STATUS rv = OQS_SIG_verify(sig, msg, MSG_LEN, signature, sig_len, pk);
        clock_gettime(CLOCK_MONOTONIC, &t3);

        kp[i] = us_diff(t0, t1);
        sn[i] = us_diff(t1, t2);
        vr[i] = us_diff(t2, t3);
        sig_lengths[i] = (long)sig_len;
        if (rv == OQS_SUCCESS) verify_ok++;
    }

    long sl_min = sig_lengths[0], sl_max = sig_lengths[0];
    for (int i = 1; i < n_trials; i++) {
        if (sig_lengths[i] < sl_min) sl_min = sig_lengths[i];
        if (sig_lengths[i] > sl_max) sl_max = sig_lengths[i];
    }

    printf("=== %s ===\n", alg_name);
    printf("Public key:  %zu B\n", pk_len);
    printf("Secret key:  %zu B\n", sk_len);
    if (sl_min == sl_max)
        printf("Signature:   %zu B  (fixed)\n", (size_t)sl_min);
    else
        printf("Signature:   %ld-%ld B  (variable, max %zu B)\n", sl_min, sl_max, sig_max);

    int frames_pk = (pk_len + 63) / 64;
    int frames_sig = (sl_max + 63) / 64;
    int frames_xl_pk = (pk_len + 2047) / 2048;
    int frames_xl_sig = (sl_max + 2047) / 2048;
    printf("CAN FD frames:  PK=%d  Sig=%d\n", frames_pk, frames_sig);
    printf("CAN XL frames:  PK=%d  Sig=%d\n", frames_xl_pk, frames_xl_sig);
    printf("Verify success: %d/%d\n\n", verify_ok, n_trials);

    print_stats("Keypair gen", kp, n_trials);
    print_stats("Sign",        sn, n_trials);
    print_stats("Verify",      vr, n_trials);

    free(pk); free(sk); free(signature);
    OQS_SIG_free(sig);
}

static void bench_ecdsa(const char *label, const char *curve,
                        const EVP_MD *md, int n_trials) {
    uint8_t msg[MSG_LEN];
    memset(msg, 0xAB, MSG_LEN);

    { EVP_PKEY *w = EVP_PKEY_Q_keygen(NULL, NULL, "EC", curve); EVP_PKEY_free(w); }

    long kp[MAX_TRIALS], sn[MAX_TRIALS], vr[MAX_TRIALS];
    long sig_lens[MAX_TRIALS];
    int verify_ok = 0;

    for (int i = 0; i < n_trials; i++) {
        struct timespec t0, t1, t2, t3;
        /* P-521 DER signature is ~139 B — 512 leaves headroom for any curve. */
        uint8_t sig[512];
        size_t sig_len = sizeof(sig);

        clock_gettime(CLOCK_MONOTONIC, &t0);
        EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", curve);
        clock_gettime(CLOCK_MONOTONIC, &t1);

        EVP_MD_CTX *sctx = EVP_MD_CTX_new();
        EVP_DigestSignInit(sctx, NULL, md, NULL, key);
        EVP_DigestSign(sctx, sig, &sig_len, msg, MSG_LEN);
        EVP_MD_CTX_free(sctx);
        clock_gettime(CLOCK_MONOTONIC, &t2);

        EVP_MD_CTX *vctx = EVP_MD_CTX_new();
        EVP_DigestVerifyInit(vctx, NULL, md, NULL, key);
        int rv = EVP_DigestVerify(vctx, sig, sig_len, msg, MSG_LEN);
        EVP_MD_CTX_free(vctx);
        clock_gettime(CLOCK_MONOTONIC, &t3);

        kp[i] = us_diff(t0, t1);
        sn[i] = us_diff(t1, t2);
        vr[i] = us_diff(t2, t3);
        sig_lens[i] = (long)sig_len;
        if (rv == 1) verify_ok++;
        EVP_PKEY_free(key);
    }

    long sl_min = sig_lens[0], sl_max = sig_lens[0];
    for (int i = 1; i < n_trials; i++) {
        if (sig_lens[i] < sl_min) sl_min = sig_lens[i];
        if (sig_lens[i] > sl_max) sl_max = sig_lens[i];
    }

    printf("=== %s (classical) ===\n", label);
    printf("Signature: %ld-%ld B (ASN.1 DER, variable)\n", sl_min, sl_max);
    printf("CAN FD frames: Sig=%d  |  CAN XL frames: Sig=%d\n",
           (int)((sl_max + 63) / 64), (int)((sl_max + 2047) / 2048));
    printf("Verify success: %d/%d\n\n", verify_ok, n_trials);
    print_stats("Keypair gen", kp, n_trials);
    print_stats("Sign",        sn, n_trials);
    print_stats("Verify",      vr, n_trials);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <algorithm> [n_trials]\n", argv[0]);
        return 1;
    }
    const char *alg = argv[1];
    int n_trials = (argc > 2) ? atoi(argv[2]) : 20;
    if (n_trials > MAX_TRIALS) n_trials = MAX_TRIALS;

    if (strcmp(alg, "ECDSA-P256") == 0)
        bench_ecdsa("ECDSA-P256", "P-256", EVP_sha256(), n_trials);
    else if (strcmp(alg, "ECDSA-P384") == 0)
        bench_ecdsa("ECDSA-P384", "P-384", EVP_sha384(), n_trials);
    else if (strcmp(alg, "ECDSA-P521") == 0)
        bench_ecdsa("ECDSA-P521", "P-521", EVP_sha512(), n_trials);
    else
        bench_pqc(alg, n_trials);
    return 0;
}