/*
 * handshake_classical.c — Classical KEM baseline over vcan0
 *
 * Same methodology as handshake.c (ML-KEM) but with classical algorithms,
 * parameterised so we can compare aligned by NIST security level:
 *   Level 1 (~AES-128): RSA-2048, ECDH-P256
 *   Level 3 (~AES-192): RSA-3072, ECDH-P384
 *   Level 5 (~AES-256): RSA-15360, ECDH-P521
 *
 * RSA behaves as a KEM here: client encrypts a random 32-byte shared
 * secret with the server's RSA pubkey (PKCS#1 v1.5 padding — Bleichenbacher-
 * attackable in production but performance-equivalent to OAEP).
 *
 * ECDH: both sides generate ephemeral keys and derive a shared secret.
 *
 * OpenSSL 3.0 encrypt/decrypt require the output buffer to be at least
 * the RSA modulus size (256 B for 2048, 1920 B for 15360). We use a
 * 2048-byte internal buffer that fits every supported variant.
 *
 * CLI: ./handshake_classical [alg] [n_trials]
 *   alg = RSA-2048 | RSA-3072 | RSA-15360
 *       | ECDH-P256 | ECDH-P384 | ECDH-P521
 *   default: ECDH-P256, 20 trials
 */
#include <sys/mman.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/wait.h>
#include <time.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <linux/can.h>
#include <linux/can/raw.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/err.h>

#define CAN_ID_PK     0x100
#define CAN_ID_CT     0x101
#define FRAME_LEN     64
/* Buffers sized for the largest supported variant: RSA-15360 has a 1920-byte
 * modulus (ciphertext + pubkey encoding both grow with it). 2048 gives
 * comfortable headroom for DER wrapping on the RSA pubkey. */
#define MAX_PUB       2048
#define MAX_CT        2048
#define RSA_BIG_BUF   2048
#define SS_LEN        32
#define MAX_TRIALS    1000

typedef enum { ALG_RSA, ALG_ECDH } alg_t;

typedef struct {
    const char *name;      /* CLI-visible, e.g. "RSA-2048", "ECDH-P384" */
    alg_t       family;
    unsigned    rsa_bits;  /* nonzero only for RSA */
    const char *ec_curve;  /* nonnull only for ECDH */
} alg_spec_t;

static const alg_spec_t ALG_SPECS[] = {
    {"RSA-2048",  ALG_RSA,  2048,  NULL   },
    {"RSA-3072",  ALG_RSA,  3072,  NULL   },
    {"RSA-15360", ALG_RSA,  15360, NULL   },
    {"ECDH-P256", ALG_ECDH, 0,     "P-256"},
    {"ECDH-P384", ALG_ECDH, 0,     "P-384"},
    {"ECDH-P521", ALG_ECDH, 0,     "P-521"},
};
#define N_ALG_SPECS (sizeof(ALG_SPECS)/sizeof(ALG_SPECS[0]))

static long us_diff(struct timespec a, struct timespec b) {
    return (b.tv_sec - a.tv_sec) * 1000000L + (b.tv_nsec - a.tv_nsec) / 1000L;
}

static int cmp_long(const void *a, const void *b) {
    long la = *(const long*)a, lb = *(const long*)b;
    return (la > lb) - (la < lb);
}

static int open_can(const char *iface, uint32_t filter_id) {
    int s = socket(PF_CAN, SOCK_RAW, CAN_RAW);
    int en = 1;
    setsockopt(s, SOL_CAN_RAW, CAN_RAW_FD_FRAMES, &en, sizeof(en));
    if (filter_id) {
        struct can_filter f = {.can_id = filter_id, .can_mask = CAN_SFF_MASK};
        setsockopt(s, SOL_CAN_RAW, CAN_RAW_FILTER, &f, sizeof(f));
    }
    struct ifreq ifr; strcpy(ifr.ifr_name, iface);
    ioctl(s, SIOCGIFINDEX, &ifr);
    struct sockaddr_can addr = {0};
    addr.can_family = AF_CAN; addr.can_ifindex = ifr.ifr_ifindex;
    bind(s, (struct sockaddr*)&addr, sizeof(addr));
    return s;
}

static int send_msg(int sock, uint32_t id, const uint8_t *buf, size_t len) {
    struct canfd_frame fr;
    memset(&fr, 0, sizeof(fr));
    fr.can_id = id; fr.flags = CANFD_BRS; fr.len = FRAME_LEN;
    int frames = 0;
    for (size_t off = 0; off < len; off += FRAME_LEN, frames++) {
        size_t chunk = (len - off > FRAME_LEN) ? FRAME_LEN : (len - off);
        memset(fr.data, 0, FRAME_LEN);
        memcpy(fr.data, buf + off, chunk);
        if (write(sock, &fr, sizeof(fr)) != (int)sizeof(fr)) return -1;
    }
    return frames;
}

static int recv_msg(int sock, uint8_t *buf, size_t expected) {
    struct canfd_frame fr;
    int frames_expected = (expected + FRAME_LEN - 1) / FRAME_LEN;
    int frames = 0; size_t off = 0;
    for (int i = 0; i < frames_expected; i++) {
        if (read(sock, &fr, sizeof(fr)) <= 0) return -1;
        size_t chunk = (expected - off > FRAME_LEN) ? FRAME_LEN : (expected - off);
        memcpy(buf + off, fr.data, chunk);
        off += chunk; frames++;
    }
    return frames;
}

/* ===== Crypto helpers ===== */
static EVP_PKEY *gen_keypair_spec(const alg_spec_t *spec) {
    if (spec->family == ALG_RSA)
        return EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)spec->rsa_bits);
    return EVP_PKEY_Q_keygen(NULL, NULL, "EC", spec->ec_curve);
}

static int export_pub(alg_t alg, EVP_PKEY *key, uint8_t *out, size_t *out_len) {
    if (alg == ALG_RSA) {
        uint8_t *der = NULL;
        int n = i2d_PUBKEY(key, &der);
        if (n <= 0) return -1;
        memcpy(out, der, n);
        *out_len = n;
        OPENSSL_free(der);
        return 0;
    }
    size_t got = 0;
    if (EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY,
                                         out, MAX_PUB, &got) != 1) return -1;
    *out_len = got;
    return 0;
}

static EVP_PKEY *import_pub_spec(const alg_spec_t *spec, const uint8_t *in, size_t in_len) {
    if (spec->family == ALG_RSA) {
        const uint8_t *p = in;
        return d2i_PUBKEY(NULL, &p, in_len);
    }
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM_BLD_push_utf8_string(bld, "group", spec->ec_curve, 0);
    OSSL_PARAM_BLD_push_octet_string(bld, "pub", in, in_len);
    OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(bld);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    EVP_PKEY_fromdata_init(ctx);
    EVP_PKEY *out = NULL;
    EVP_PKEY_fromdata(ctx, &out, EVP_PKEY_PUBLIC_KEY, params);
    OSSL_PARAM_free(params); OSSL_PARAM_BLD_free(bld); EVP_PKEY_CTX_free(ctx);
    return out;
}

/* OpenSSL 3.0 requires output buffer >= RSA modulus size for both encrypt
   and decrypt operations, even if the actual data is shorter. We use a
   512-byte internal buffer and copy out the actual result. */
static int rsa_encrypt(EVP_PKEY *pub, const uint8_t *pt, size_t pt_len,
                       uint8_t *ct, size_t *ct_len) {
    uint8_t big_buf[RSA_BIG_BUF];
    size_t big_len = sizeof(big_buf);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pub, NULL);
    if (!ctx) return -1;
    if (EVP_PKEY_encrypt_init(ctx) <= 0) { EVP_PKEY_CTX_free(ctx); return -1; }
    if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) <= 0) {
        EVP_PKEY_CTX_free(ctx); return -1;
    }
    int r = EVP_PKEY_encrypt(ctx, big_buf, &big_len, pt, pt_len);
    EVP_PKEY_CTX_free(ctx);
    if (r <= 0) return -1;
    size_t copy_len = big_len < *ct_len ? big_len : *ct_len;
    memcpy(ct, big_buf, copy_len);
    *ct_len = copy_len;
    return 0;
}

static int rsa_decrypt(EVP_PKEY *priv, const uint8_t *ct, size_t ct_len,
                       uint8_t *pt, size_t *pt_len) {
    uint8_t big_buf[RSA_BIG_BUF];
    size_t big_len = sizeof(big_buf);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(priv, NULL);
    if (!ctx) return -1;
    if (EVP_PKEY_decrypt_init(ctx) <= 0) { EVP_PKEY_CTX_free(ctx); return -1; }
    if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) <= 0) {
        EVP_PKEY_CTX_free(ctx); return -1;
    }
    int r = EVP_PKEY_decrypt(ctx, big_buf, &big_len, ct, ct_len);
    EVP_PKEY_CTX_free(ctx);
    if (r <= 0) {
        fprintf(stderr, "rsa_decrypt failed\n");
        ERR_print_errors_fp(stderr);
        return -1;
    }
    size_t copy_len = big_len < *pt_len ? big_len : *pt_len;
    memcpy(pt, big_buf, copy_len);
    *pt_len = copy_len;
    return 0;
}

static int ecdh_derive(EVP_PKEY *my, EVP_PKEY *peer, uint8_t *ss, size_t *ss_len) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(my, NULL);
    EVP_PKEY_derive_init(ctx);
    EVP_PKEY_derive_set_peer(ctx, peer);
    int r = EVP_PKEY_derive(ctx, ss, ss_len);
    EVP_PKEY_CTX_free(ctx);
    return r > 0 ? 0 : -1;
}

/* ===== ECU2 (server / responder) ===== */
void ecu2(const alg_spec_t *spec, int pipe_r, int pipe_w, int n_trials,
          long *kp_t, long *crypto_t, long *hs_t, long *hs_cpu_t,
          int *ss_hash, size_t *pub_len_out, size_t *ct_len_out) {
    const alg_t alg = spec->family;
    const size_t rsa_ct_bytes = (spec->rsa_bits + 7) / 8;

    /* Warm-up */
    { EVP_PKEY *w = gen_keypair_spec(spec); EVP_PKEY_free(w); }

    int rx_ct = open_can("vcan0", CAN_ID_CT);
    int tx = open_can("vcan0", 0);

    for (int i = 0; i < n_trials; i++) {
        struct timespec t0, t1, t2, t3, t4;

        clock_gettime(CLOCK_MONOTONIC, &t0);
        EVP_PKEY *my_key = gen_keypair_spec(spec);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        kp_t[i] = us_diff(t0, t1);

        uint8_t pub[MAX_PUB]; size_t pub_len = MAX_PUB;
        export_pub(alg, my_key, pub, &pub_len);
        if (i == 0) *pub_len_out = pub_len;

        char r = 1;
        write(pipe_w, &r, 1);
        read(pipe_r, &r, 1);

        /* CPU-time counterpart: wall - cpu = contention (OS preemption, I/O wait). */
        struct timespec cpu_t2, cpu_t4;
        clock_gettime(CLOCK_MONOTONIC, &t2);
        clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu_t2);
        send_msg(tx, CAN_ID_PK, pub, pub_len);

        uint8_t ct[MAX_CT];
        size_t ct_len = (alg == ALG_RSA) ? rsa_ct_bytes : pub_len;
        if (i == 0) *ct_len_out = ct_len;
        recv_msg(rx_ct, ct, ct_len);
        clock_gettime(CLOCK_MONOTONIC, &t3);

        uint8_t ss[SS_LEN]; size_t ss_len = SS_LEN;
        if (alg == ALG_RSA) {
            rsa_decrypt(my_key, ct, ct_len, ss, &ss_len);
        } else {
            EVP_PKEY *peer = import_pub_spec(spec, ct, ct_len);
            ecdh_derive(my_key, peer, ss, &ss_len);
            EVP_PKEY_free(peer);
        }
        clock_gettime(CLOCK_MONOTONIC, &t4);
        clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu_t4);
        crypto_t[i] = us_diff(t3, t4);
        hs_t[i] = us_diff(t2, t4);
        hs_cpu_t[i] = us_diff(cpu_t2, cpu_t4);

        long h = 0; for (int k = 0; k < 8 && k < (int)ss_len; k++) h = h*31 + ss[k];
        ss_hash[i] = (int)(h & 0x7fffffff);
        EVP_PKEY_free(my_key);
    }
}

/* ===== ECU1 (client / initiator) ===== */
void ecu1(const alg_spec_t *spec, int pipe_r, int pipe_w, int n_trials,
          long *crypto_t, int *ss_hash, size_t pub_len_expected) {
    const alg_t alg = spec->family;
    const size_t rsa_ct_bytes = (spec->rsa_bits + 7) / 8;

    /* Warm-up */
    { EVP_PKEY *w = gen_keypair_spec(spec); EVP_PKEY_free(w); }

    int rx_pk = open_can("vcan0", CAN_ID_PK);
    int tx = open_can("vcan0", 0);

    for (int i = 0; i < n_trials; i++) {
        char r = 1;
        read(pipe_r, &r, 1);
        write(pipe_w, &r, 1);

        uint8_t server_pub[MAX_PUB];
        recv_msg(rx_pk, server_pub, pub_len_expected);

        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);

        uint8_t ss[SS_LEN]; size_t ss_len = SS_LEN;
        uint8_t ct[MAX_CT]; size_t ct_len = 0;

        if (alg == ALG_RSA) {
            EVP_PKEY *server = import_pub_spec(spec, server_pub, pub_len_expected);
            RAND_bytes(ss, SS_LEN);
            ct_len = rsa_ct_bytes;
            rsa_encrypt(server, ss, SS_LEN, ct, &ct_len);
            EVP_PKEY_free(server);
        } else {
            EVP_PKEY *server = import_pub_spec(spec, server_pub, pub_len_expected);
            EVP_PKEY *my = gen_keypair_spec(spec);
            size_t my_pub_len = MAX_PUB;
            export_pub(alg, my, ct, &my_pub_len);
            ct_len = my_pub_len;
            ecdh_derive(my, server, ss, &ss_len);
            EVP_PKEY_free(server);
            EVP_PKEY_free(my);
        }
        clock_gettime(CLOCK_MONOTONIC, &t1);
        crypto_t[i] = us_diff(t0, t1);

        send_msg(tx, CAN_ID_CT, ct, ct_len);

        long h = 0; for (int k = 0; k < 8 && k < (int)ss_len; k++) h = h*31 + ss[k];
        ss_hash[i] = (int)(h & 0x7fffffff);
    }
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
        long v = var / (n-1);
        long lo = 0, hi = 100000000;
        while (lo < hi) { long mid = (lo+hi+1)/2; if (mid*mid <= v) lo = mid; else hi = mid-1; }
        sd = lo;
    }
    printf("%-18s n=%3d  min=%7ld  p50=%7ld  avg=%7ld  p95=%7ld  max=%7ld  sd=%6ld  (us)\n",
           name, n, sorted[0], sorted[n/2], mean,
           sorted[(int)(n*0.95)], sorted[n-1], sd);
}

int main(int argc, char **argv) {
    const char *alg_name = (argc > 1) ? argv[1] : "ECDH-P256";
    int n_trials = (argc > 2) ? atoi(argv[2]) : 20;
    if (n_trials > MAX_TRIALS) n_trials = MAX_TRIALS;

    const alg_spec_t *spec = NULL;
    for (size_t i = 0; i < N_ALG_SPECS; i++) {
        if (strcmp(alg_name, ALG_SPECS[i].name) == 0) { spec = &ALG_SPECS[i]; break; }
    }
    if (!spec) {
        fprintf(stderr, "Unknown alg: %s\nSupported:\n", alg_name);
        for (size_t i = 0; i < N_ALG_SPECS; i++)
            fprintf(stderr, "  %s\n", ALG_SPECS[i].name);
        return 1;
    }
    const alg_t alg = spec->family;
    const size_t rsa_ct_bytes = (spec->rsa_bits + 7) / 8;

    printf("\n=== %s over CAN FD on vcan0  |  trials=%d ===\n", alg_name, n_trials);

    /* Probe pubkey size with a sample keypair */
    EVP_PKEY *probe = gen_keypair_spec(spec);
    uint8_t probe_pub[MAX_PUB]; size_t probe_pub_len = MAX_PUB;
    export_pub(alg, probe, probe_pub, &probe_pub_len);
    EVP_PKEY_free(probe);
    int pk_frames = (probe_pub_len + FRAME_LEN - 1) / FRAME_LEN;
    size_t ct_len_est = (alg == ALG_RSA) ? rsa_ct_bytes : probe_pub_len;
    int ct_frames = (ct_len_est + FRAME_LEN - 1) / FRAME_LEN;
    printf("PK %zu B (%d frames)  |  CT %zu B (%d frames)\n",
           probe_pub_len, pk_frames, ct_len_est, ct_frames);

    int p1[2], p2[2]; pipe(p1); pipe(p2);
    long *ecu2_kp  = mmap(NULL, sizeof(long)*MAX_TRIALS, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    long *ecu2_cr  = mmap(NULL, sizeof(long)*MAX_TRIALS, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    long *ecu2_hs  = mmap(NULL, sizeof(long)*MAX_TRIALS, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    long *ecu2_cpu = mmap(NULL, sizeof(long)*MAX_TRIALS, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    int  *ecu2_ss  = mmap(NULL, sizeof(int)*MAX_TRIALS,  PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    size_t *pub_l  = mmap(NULL, sizeof(size_t), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    size_t *ct_l   = mmap(NULL, sizeof(size_t), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    long *ecu1_cr  = malloc(sizeof(long)*n_trials);
    int  *ecu1_ss  = malloc(sizeof(int)*n_trials);

    pid_t ecu2_pid = fork();
    if (ecu2_pid == 0) {
        close(p1[0]); close(p2[1]);
        ecu2(spec, p2[0], p1[1], n_trials, ecu2_kp, ecu2_cr, ecu2_hs, ecu2_cpu, ecu2_ss, pub_l, ct_l);
        exit(0);
    }
    close(p1[1]); close(p2[0]);
    ecu1(spec, p1[0], p2[1], n_trials, ecu1_cr, ecu1_ss, probe_pub_len);
    waitpid(ecu2_pid, NULL, 0);

    int matches = 0;
    for (int i = 0; i < n_trials; i++) if (ecu1_ss[i] == ecu2_ss[i]) matches++;
    printf("\nSS match: %d/%d trials\n\n", matches, n_trials);

    /* Contention = wall - cpu.  Positive means the handshake window included
     * time not executing on-CPU (OS preemption, I/O wait, socket blocking). */
    long *ecu2_cont = malloc(sizeof(long)*n_trials);
    for (int i = 0; i < n_trials; i++) {
        long c = ecu2_hs[i] - ecu2_cpu[i];
        ecu2_cont[i] = (c < 0) ? 0 : c;
    }

    print_stats("Keypair gen",      ecu2_kp,   n_trials);
    print_stats("ECU2 crypto",      ecu2_cr,   n_trials);
    print_stats("ECU1 crypto",      ecu1_cr,   n_trials);
    print_stats("Handshake total",  ecu2_hs,   n_trials);
    print_stats("Handshake CPU",    ecu2_cpu,  n_trials);
    print_stats("Contention (w-c)", ecu2_cont, n_trials);

    free(ecu2_cont); free(ecu1_cr); free(ecu1_ss);
    return 0;
}