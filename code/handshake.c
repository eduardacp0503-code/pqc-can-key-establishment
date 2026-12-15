/*
 * handshake.c — PQC handshake over vcan0
 *
 * Two forked processes (ECU1 = initiator / ECU2 = key owner) perform an
 * ML-KEM (or any liboqs KEM) handshake via Linux vcan0 with CAN FD frames.
 * Optionally forks a third process generating background traffic.
 *
 * Build:
 *   gcc -O2 -o handshake handshake.c -loqs -lcrypto
 *
 * Usage:
 *   ./handshake [algorithm] [noise_fps] [trials] [nofilter]
 *
 * Defaults: ML-KEM-768, 0 noise, 1 trial, kernel filter
 *
 * Examples:
 *   ./handshake ML-KEM-768 0 20         # baseline, 20 trials
 *   ./handshake ML-KEM-768 5000 20 1    # 5000 fps noise, user-space filter
 *   ./handshake ML-KEM-1024 0 20        # ML-KEM-1024 baseline
 *
 * Author: Eduarda C. Pissolatto, PUCRS / uOttawa Mitacs
 * Phase 2C — End-to-end handshake feasibility on simulated CAN FD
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
#include <oqs/oqs.h>

#define CAN_ID_PK     0x100
#define CAN_ID_CT     0x101
#define CAN_ID_NOISE  0x300
#define FRAME_LEN     64
#define MAX_TRIALS    1000

static size_t g_pk_len, g_sk_len, g_ct_len, g_ss_len;
static char g_alg[64];
static int g_nofilter = 0;

static long us_diff(struct timespec a, struct timespec b) {
    return (b.tv_sec - a.tv_sec) * 1000000L + (b.tv_nsec - a.tv_nsec) / 1000L;
}

static int cmp_long(const void *a, const void *b) {
    long la = *(const long*)a, lb = *(const long*)b;
    return (la > lb) - (la < lb);
}

static int open_can(const char *iface, uint32_t filter_id) {
    int s = socket(PF_CAN, SOCK_RAW, CAN_RAW);
    int en_fd = 1;
    setsockopt(s, SOL_CAN_RAW, CAN_RAW_FD_FRAMES, &en_fd, sizeof(en_fd));
    if (filter_id && !g_nofilter) {
        struct can_filter f = {.can_id = filter_id, .can_mask = CAN_SFF_MASK};
        setsockopt(s, SOL_CAN_RAW, CAN_RAW_FILTER, &f, sizeof(f));
    }
    struct ifreq ifr;
    strcpy(ifr.ifr_name, iface);
    ioctl(s, SIOCGIFINDEX, &ifr);
    struct sockaddr_can addr = {0};
    addr.can_family = AF_CAN;
    addr.can_ifindex = ifr.ifr_ifindex;
    bind(s, (struct sockaddr*)&addr, sizeof(addr));
    return s;
}

static int send_msg(int sock, uint32_t id, const uint8_t *buf, size_t len) {
    struct canfd_frame fr;
    memset(&fr, 0, sizeof(fr));
    fr.can_id = id;
    fr.flags = CANFD_BRS;
    fr.len = FRAME_LEN;
    int frames = 0;
    for (size_t off = 0; off < len; off += FRAME_LEN, frames++) {
        size_t chunk = (len - off > FRAME_LEN) ? FRAME_LEN : (len - off);
        memset(fr.data, 0, FRAME_LEN);
        memcpy(fr.data, buf + off, chunk);
        if (write(sock, &fr, sizeof(fr)) != (int)sizeof(fr)) return -1;
    }
    return frames;
}

static int recv_msg(int sock, uint32_t expected_id, uint8_t *buf, size_t expected) {
    struct canfd_frame fr;
    int frames_expected = (expected + FRAME_LEN - 1) / FRAME_LEN;
    int frames = 0;
    size_t off = 0;
    while (frames < frames_expected) {
        if (read(sock, &fr, sizeof(fr)) <= 0) return -1;
        if (g_nofilter && fr.can_id != expected_id) continue;
        size_t chunk = (expected - off > FRAME_LEN) ? FRAME_LEN : (expected - off);
        memcpy(buf + off, fr.data, chunk);
        off += chunk;
        frames++;
    }
    return frames;
}

/* Background traffic generator with absolute-clock pacing.
 * Sends frames at the given rate for the requested duration. */
void noise_gen(int rate_fps, int duration_ms) {
    int s = open_can("vcan0", 0);
    struct canfd_frame fr;
    memset(&fr, 0, sizeof(fr));
    fr.flags = CANFD_BRS;
    fr.len = FRAME_LEN;
    if (rate_fps <= 0) { close(s); return; }
    long interval_ns = 1000000000L / rate_fps;
    struct timespec start, next, now;
    clock_gettime(CLOCK_MONOTONIC, &start);
    next = start;
    long elapsed_ms = 0;
    int sent = 0;
    while (elapsed_ms < duration_ms) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        long behind = (now.tv_sec - next.tv_sec) * 1000000000L + (now.tv_nsec - next.tv_nsec);
        if (behind >= 0) {
            fr.can_id = CAN_ID_NOISE + (sent % 256);
            memset(fr.data, sent & 0xff, FRAME_LEN);
            write(s, &fr, sizeof(fr));
            sent++;
            next.tv_nsec += interval_ns;
            while (next.tv_nsec >= 1000000000L) { next.tv_sec++; next.tv_nsec -= 1000000000L; }
        }
        elapsed_ms = (now.tv_sec - start.tv_sec) * 1000 + (now.tv_nsec - start.tv_nsec) / 1000000;
    }
    fprintf(stderr, "[NOISE] target %d fps -> actual %ld fps (%d frames / %ld ms)\n",
            rate_fps, sent * 1000L / (elapsed_ms ? elapsed_ms : 1), sent, elapsed_ms);
    close(s);
}

/* ECU2 = responder / key owner.
 * Generates a fresh keypair each trial, sends pubkey, receives ciphertext, decapsulates. */
void ecu2(int pipe_r, int pipe_w, int n_trials, long *hs_total, long *hs_cpu, long *dec_arr, int *ss_ok) {
    OQS_KEM *kem = OQS_KEM_new(g_alg);
    uint8_t *pk = malloc(g_pk_len), *sk = malloc(g_sk_len), *ct = malloc(g_ct_len), *ss = malloc(g_ss_len);

    /* Warm-up — liboqs lazily initializes ~10 ms on first crypto call per process */
    { uint8_t *d_pk = malloc(g_pk_len), *d_sk = malloc(g_sk_len);
      OQS_KEM_keypair(kem, d_pk, d_sk); free(d_pk); free(d_sk); }

    int rx_ct = open_can("vcan0", CAN_ID_CT);
    int tx = open_can("vcan0", 0);

    for (int i = 0; i < n_trials; i++) {
        OQS_KEM_keypair(kem, pk, sk);
        char r = 1;
        write(pipe_w, &r, 1);
        read(pipe_r, &r, 1);
        struct timespec t0, t1, t2, cpu_t0, cpu_t2;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu_t0);
        send_msg(tx, CAN_ID_PK, pk, g_pk_len);
        recv_msg(rx_ct, CAN_ID_CT, ct, g_ct_len);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        OQS_KEM_decaps(kem, ss, ct, sk);
        clock_gettime(CLOCK_MONOTONIC, &t2);
        clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu_t2);
        hs_total[i] = us_diff(t0, t2);
        hs_cpu[i]   = us_diff(cpu_t0, cpu_t2);
        dec_arr[i]  = us_diff(t1, t2);
        long s = 0; for (int k = 0; k < 8; k++) s = s*31 + ss[k];
        ss_ok[i] = (int)(s & 0x7fffffff);
    }
    free(pk); free(sk); free(ct); free(ss);
    OQS_KEM_free(kem);
}

/* ECU1 = initiator.
 * Receives pubkey, encapsulates, sends ciphertext. */
void ecu1(int pipe_r, int pipe_w, int n_trials, long *enc_arr, int *ss_ok) {
    OQS_KEM *kem = OQS_KEM_new(g_alg);
    uint8_t *pk = malloc(g_pk_len), *ct = malloc(g_ct_len), *ss = malloc(g_ss_len);

    /* Warm-up */
    { uint8_t *d_pk = malloc(g_pk_len), *d_sk = malloc(g_sk_len);
      OQS_KEM_keypair(kem, d_pk, d_sk); free(d_pk); free(d_sk); }

    int rx_pk = open_can("vcan0", CAN_ID_PK);
    int tx = open_can("vcan0", 0);

    for (int i = 0; i < n_trials; i++) {
        char r = 1;
        read(pipe_r, &r, 1);
        write(pipe_w, &r, 1);
        struct timespec t0, t1;
        recv_msg(rx_pk, CAN_ID_PK, pk, g_pk_len);
        clock_gettime(CLOCK_MONOTONIC, &t0);
        OQS_KEM_encaps(kem, ct, ss, pk);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        send_msg(tx, CAN_ID_CT, ct, g_ct_len);
        enc_arr[i] = us_diff(t0, t1);
        long s = 0; for (int k = 0; k < 8; k++) s = s*31 + ss[k];
        ss_ok[i] = (int)(s & 0x7fffffff);
    }
    free(pk); free(ct); free(ss);
    OQS_KEM_free(kem);
}

void print_stats(const char *name, long *arr, int n) {
    long sorted[MAX_TRIALS];
    memcpy(sorted, arr, n * sizeof(long));
    qsort(sorted, n, sizeof(long), cmp_long);
    long sum = 0;
    for (int i = 0; i < n; i++) sum += sorted[i];
    long mean = sum / n;
    long var = 0;
    for (int i = 0; i < n; i++) { long d = arr[i] - mean; var += d*d; }
    long sd = 0;
    if (n > 1) {
        long v = var / (n-1);
        long lo = 0, hi = 1000000;
        while (lo < hi) { long mid = (lo+hi+1)/2; if (mid*mid <= v) lo = mid; else hi = mid-1; }
        sd = lo;
    }
    printf("%-18s n=%3d  min=%5ld  p50=%5ld  avg=%5ld  p95=%5ld  max=%5ld  sd=%4ld  (us)\n",
           name, n, sorted[0], sorted[n/2], mean,
           sorted[(int)(n*0.95)], sorted[n-1], sd);
}

int main(int argc, char **argv) {
    const char *alg = (argc > 1) ? argv[1] : OQS_KEM_alg_ml_kem_768;
    int noise_rate = (argc > 2) ? atoi(argv[2]) : 0;
    int n_trials = (argc > 3) ? atoi(argv[3]) : 1;
    g_nofilter = (argc > 4) ? atoi(argv[4]) : 0;
    const char *csv_path = (argc > 5) ? argv[5] : NULL;
    if (n_trials > MAX_TRIALS) n_trials = MAX_TRIALS;
    if (n_trials < 1) n_trials = 1;

    strncpy(g_alg, alg, sizeof(g_alg)-1);
    OQS_KEM *probe = OQS_KEM_new(g_alg);
    if (!probe) { fprintf(stderr, "Unknown alg: %s\n", g_alg); return 1; }
    g_pk_len = probe->length_public_key;
    g_sk_len = probe->length_secret_key;
    g_ct_len = probe->length_ciphertext;
    g_ss_len = probe->length_shared_secret;
    int pk_frames = (g_pk_len + FRAME_LEN - 1) / FRAME_LEN;
    int ct_frames = (g_ct_len + FRAME_LEN - 1) / FRAME_LEN;
    OQS_KEM_free(probe);

    printf("\n=== %s over CAN FD on vcan0  |  noise=%d fps  |  trials=%d  |  filter=%s ===\n",
           g_alg, noise_rate, n_trials, g_nofilter ? "user-space" : "kernel");
    printf("PK %zu B (%d frames)  |  CT %zu B (%d frames)  |  payload/frame=64 B\n",
           g_pk_len, pk_frames, g_ct_len, ct_frames);

    int p1[2], p2[2];
    pipe(p1); pipe(p2);
    long *ecu2_hs  = mmap(NULL, sizeof(long)*MAX_TRIALS, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    long *ecu2_cpu = mmap(NULL, sizeof(long)*MAX_TRIALS, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    long *ecu2_dec = mmap(NULL, sizeof(long)*MAX_TRIALS, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    int  *ecu2_ss  = mmap(NULL, sizeof(int)*MAX_TRIALS,  PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    long *ecu1_enc = malloc(sizeof(long)*n_trials);
    int  *ecu1_ss  = malloc(sizeof(int)*n_trials);

    int noise_ms = 500 + n_trials * 50;
    pid_t noise_pid = -1;
    if (noise_rate > 0) {
        noise_pid = fork();
        if (noise_pid == 0) { noise_gen(noise_rate, noise_ms); exit(0); }
        usleep(200000);
    }
    pid_t ecu2_pid = fork();
    if (ecu2_pid == 0) {
        close(p1[0]); close(p2[1]);
        ecu2(p2[0], p1[1], n_trials, ecu2_hs, ecu2_cpu, ecu2_dec, ecu2_ss);
        exit(0);
    }
    close(p1[1]); close(p2[0]);
    ecu1(p1[0], p2[1], n_trials, ecu1_enc, ecu1_ss);
    waitpid(ecu2_pid, NULL, 0);
    if (noise_pid > 0) waitpid(noise_pid, NULL, 0);

    int matches = 0;
    for (int i = 0; i < n_trials; i++) if (ecu1_ss[i] == ecu2_ss[i]) matches++;
    printf("SS match: %d/%d trials\n\n", matches, n_trials);

    /* Contention = wall - cpu.  Positive means time spent not executing on-CPU
     * (OS preemption, I/O wait, socket blocking). */
    long *ecu2_cont = malloc(sizeof(long)*n_trials);
    for (int i = 0; i < n_trials; i++) {
        long c = ecu2_hs[i] - ecu2_cpu[i];
        ecu2_cont[i] = (c < 0) ? 0 : c;
    }
    print_stats("Handshake total",  ecu2_hs,   n_trials);
    print_stats("Handshake CPU",    ecu2_cpu,  n_trials);
    print_stats("Contention (w-c)", ecu2_cont, n_trials);
    print_stats("Encaps (ECU1)",    ecu1_enc,  n_trials);
    print_stats("Decaps (ECU2)",    ecu2_dec,  n_trials);
    free(ecu2_cont);

    if (csv_path) {
        FILE *f = fopen(csv_path, "a");
        if (f) {
            fseek(f, 0, SEEK_END);
            if (ftell(f) == 0) {
                fprintf(f, "alg,transport,trial,handshake_us,encaps_us,decaps_us\n");
            }
            for (int i = 0; i < n_trials; i++) {
                fprintf(f, "%s,CAN FD,%d,%ld,%ld,%ld\n",
                        g_alg, i, ecu2_hs[i], ecu1_enc[i], ecu2_dec[i]);
            }
            fclose(f);
        }
    }

    free(ecu1_enc); free(ecu1_ss);
    return 0;
}