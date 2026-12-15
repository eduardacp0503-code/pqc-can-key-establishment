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

#ifndef CAN_RAW_XL_FRAMES
#define CAN_RAW_XL_FRAMES 7
#endif
#ifndef CANXL_XLF
#define CANXL_XLF 0x80
#endif
#ifndef CANXL_HDR_SIZE
#define CANXL_HDR_SIZE 12
#endif
#ifndef CANXL_MAX_DLEN
#define CANXL_MAX_DLEN 2048
#endif

#define PRIO_PK       0x100
#define PRIO_CT       0x101
#define PRIO_NOISE    0x300
#define SDT_CYBERSEC  0x07
#define FRAME_PAYLOAD 2048
#define MAX_TRIALS    1000

static long us_diff(struct timespec a, struct timespec b) {
    return (b.tv_sec - a.tv_sec) * 1000000L + (b.tv_nsec - a.tv_nsec) / 1000L;
}

static int cmp_long(const void *a, const void *b) {
    long la = *(const long*)a, lb = *(const long*)b;
    return (la > lb) - (la < lb);
}

static int open_canxl(const char *iface) {
    int s = socket(PF_CAN, SOCK_RAW, CAN_RAW);
    int en_xl = 1;
    if (setsockopt(s, SOL_CAN_RAW, CAN_RAW_XL_FRAMES, &en_xl, sizeof(en_xl)) < 0) {
        perror("CAN_RAW_XL_FRAMES");
        fprintf(stderr, "Kernel may not support CAN XL (need >=5.18)\n");
        exit(1);
    }
    int en_fd = 1;
    setsockopt(s, SOL_CAN_RAW, CAN_RAW_FD_FRAMES, &en_fd, sizeof(en_fd));
    struct ifreq ifr;
    strcpy(ifr.ifr_name, iface);
    ioctl(s, SIOCGIFINDEX, &ifr);
    struct sockaddr_can addr = {0};
    addr.can_family = AF_CAN;
    addr.can_ifindex = ifr.ifr_ifindex;
    bind(s, (struct sockaddr*)&addr, sizeof(addr));
    return s;
}

struct canxl_local {
    uint32_t prio;
    uint8_t  flags;
    uint8_t  sdt;
    uint16_t len;
    uint32_t af;
    uint8_t  data[CANXL_MAX_DLEN];
};

static int send_msg_xl(int sock, uint32_t prio, const uint8_t *buf, size_t len) {
    struct canxl_local fr;
    int frames = 0;
    for (size_t off = 0; off < len; off += FRAME_PAYLOAD, frames++) {
        size_t chunk = (len - off > FRAME_PAYLOAD) ? FRAME_PAYLOAD : (len - off);
        memset(&fr, 0, sizeof(fr));
        fr.prio  = prio;
        fr.flags = CANXL_XLF;
        fr.sdt   = SDT_CYBERSEC;
        fr.len   = chunk;
        fr.af    = 0;
        memcpy(fr.data, buf + off, chunk);
        ssize_t wlen = CANXL_HDR_SIZE + chunk;
        if (write(sock, &fr, wlen) != wlen) {
            perror("write XL");
            return -1;
        }
    }
    return frames;
}

static int recv_msg_xl(int sock, uint32_t expected_prio, uint8_t *buf, size_t expected) {
    struct canxl_local fr;
    int frames = 0;
    size_t off = 0;
    while (off < expected) {
        ssize_t r = read(sock, &fr, sizeof(fr));
        if (r <= 0) return -1;
        if (!(fr.flags & CANXL_XLF)) continue;
        if (fr.prio != expected_prio) continue;
        size_t chunk = fr.len;
        if (off + chunk > expected) chunk = expected - off;
        memcpy(buf + off, fr.data, chunk);
        off += chunk;
        frames++;
    }
    return frames;
}

void noise_gen_xl(int rate_fps, int duration_ms) {
    int s = open_canxl("vcan0");
    struct canxl_local fr;
    memset(&fr, 0, sizeof(fr));
    fr.flags = CANXL_XLF;
    fr.sdt   = SDT_CYBERSEC;
    fr.len   = FRAME_PAYLOAD;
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
            fr.prio = PRIO_NOISE + (sent % 256);
            memset(fr.data, sent & 0xff, FRAME_PAYLOAD);
            write(s, &fr, CANXL_HDR_SIZE + FRAME_PAYLOAD);
            sent++;
            next.tv_nsec += interval_ns;
            while (next.tv_nsec >= 1000000000L) { next.tv_sec++; next.tv_nsec -= 1000000000L; }
        }
        elapsed_ms = (now.tv_sec - start.tv_sec) * 1000 + (now.tv_nsec - start.tv_nsec) / 1000000;
    }
    fprintf(stderr, "[NOISE XL] target %d fps -> actual %ld fps (%d frames / %ld ms)\n",
            rate_fps, sent * 1000L / (elapsed_ms ? elapsed_ms : 1), sent, elapsed_ms);
    close(s);
}

void ecu2_xl(const char *alg, int pipe_r, int pipe_w, int n_trials,
             long *hs_total, long *dec_arr, int *ss_ok, int *pk_frames, int *ct_frames) {
    OQS_KEM *kem = OQS_KEM_new(alg);
    if (!kem) { fprintf(stderr, "Unknown alg: %s\n", alg); exit(1); }
    size_t PK = kem->length_public_key;
    size_t CT = kem->length_ciphertext;
    size_t SK = kem->length_secret_key;
    uint8_t *pk = malloc(PK), *sk = malloc(SK), *ct = malloc(CT), ss[64];
    { uint8_t *d_pk = malloc(PK), *d_sk = malloc(SK);
      OQS_KEM_keypair(kem, d_pk, d_sk); free(d_pk); free(d_sk); }
    int rx_ct = open_canxl("vcan0");
    int tx = open_canxl("vcan0");
    for (int i = 0; i < n_trials; i++) {
        OQS_KEM_keypair(kem, pk, sk);
        char r = 1;
        write(pipe_w, &r, 1);
        read(pipe_r, &r, 1);
        struct timespec t0, t1, t2;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        int sent = send_msg_xl(tx, PRIO_PK, pk, PK);
        int recvd = recv_msg_xl(rx_ct, PRIO_CT, ct, CT);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        OQS_KEM_decaps(kem, ss, ct, sk);
        clock_gettime(CLOCK_MONOTONIC, &t2);
        hs_total[i] = us_diff(t0, t2);
        dec_arr[i]  = us_diff(t1, t2);
        if (i == 0) { *pk_frames = sent; *ct_frames = recvd; }
        long s = 0; for (int k = 0; k < 8; k++) s = s*31 + ss[k];
        ss_ok[i] = (int)(s & 0x7fffffff);
    }
    free(pk); free(sk); free(ct);
    OQS_KEM_free(kem);
}

void ecu1_xl(const char *alg, int pipe_r, int pipe_w, int n_trials, long *enc_arr, int *ss_ok) {
    OQS_KEM *kem = OQS_KEM_new(alg);
    if (!kem) { fprintf(stderr, "Unknown alg: %s\n", alg); exit(1); }
    size_t PK = kem->length_public_key;
    size_t CT = kem->length_ciphertext;
    uint8_t *pk = malloc(PK), *ct = malloc(CT), ss[64];
    { uint8_t *d_pk = malloc(PK), *d_sk = malloc(kem->length_secret_key);
      OQS_KEM_keypair(kem, d_pk, d_sk); free(d_pk); free(d_sk); }
    int rx_pk = open_canxl("vcan0");
    int tx = open_canxl("vcan0");
    for (int i = 0; i < n_trials; i++) {
        char r = 1;
        read(pipe_r, &r, 1);
        write(pipe_w, &r, 1);
        struct timespec t0, t1;
        recv_msg_xl(rx_pk, PRIO_PK, pk, PK);
        clock_gettime(CLOCK_MONOTONIC, &t0);
        OQS_KEM_encaps(kem, ct, ss, pk);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        send_msg_xl(tx, PRIO_CT, ct, CT);
        enc_arr[i] = us_diff(t0, t1);
        long s = 0; for (int k = 0; k < 8; k++) s = s*31 + ss[k];
        ss_ok[i] = (int)(s & 0x7fffffff);
    }
    free(pk); free(ct);
    OQS_KEM_free(kem);
}

void print_stats(const char *name, long *arr, int n) {
    long sorted[MAX_TRIALS];
    memcpy(sorted, arr, n * sizeof(long));
    qsort(sorted, n, sizeof(long), cmp_long);
    long sum = 0; for (int i = 0; i < n; i++) sum += sorted[i];
    long mean = sum / n;
    long var = 0; for (int i = 0; i < n; i++) { long d = arr[i] - mean; var += d*d; }
    long sd = 0;
    if (n > 1) {
        long v = var / (n-1);
        long lo = 0, hi = 10000000;
        while (lo < hi) { long mid = (lo+hi+1)/2; if (mid*mid <= v) lo = mid; else hi = mid-1; }
        sd = lo;
    }
    printf("%-18s n=%3d  min=%6ld  p50=%6ld  avg=%6ld  p95=%6ld  max=%6ld  sd=%5ld  (us)\n",
           name, n, sorted[0], sorted[n/2], mean, sorted[(int)(n*0.95)], sorted[n-1], sd);
}

int main(int argc, char **argv) {
    const char *alg = (argc > 1) ? argv[1] : "ML-KEM-768";
    int noise_rate  = (argc > 2) ? atoi(argv[2]) : 0;
    int n_trials    = (argc > 3) ? atoi(argv[3]) : 1;
    const char *csv_path = (argc > 4) ? argv[4] : NULL;
    if (n_trials > MAX_TRIALS) n_trials = MAX_TRIALS;
    if (n_trials < 1) n_trials = 1;

    OQS_KEM *tmp = OQS_KEM_new(alg);
    if (!tmp) { fprintf(stderr, "Unknown alg: %s\n", alg); return 1; }
    size_t PK = tmp->length_public_key;
    size_t CT = tmp->length_ciphertext;
    int pk_frames_calc = (PK + FRAME_PAYLOAD - 1) / FRAME_PAYLOAD;
    int ct_frames_calc = (CT + FRAME_PAYLOAD - 1) / FRAME_PAYLOAD;
    OQS_KEM_free(tmp);

    printf("\n=== %s over CAN XL on vcan0  |  noise=%d fps  |  trials=%d ===\n", alg, noise_rate, n_trials);
    printf("PK %zu B (%d frames)  |  CT %zu B (%d frames)  |  payload/frame=%d B\n",
           PK, pk_frames_calc, CT, ct_frames_calc, FRAME_PAYLOAD);

    int p1[2], p2[2];
    pipe(p1); pipe(p2);
    long *ecu2_hs   = mmap(NULL, sizeof(long)*MAX_TRIALS, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    long *ecu2_dec  = mmap(NULL, sizeof(long)*MAX_TRIALS, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    int  *ecu2_ss   = mmap(NULL, sizeof(int)*MAX_TRIALS,  PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    int  *pk_count  = mmap(NULL, sizeof(int), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    int  *ct_count  = mmap(NULL, sizeof(int), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    long *ecu1_enc  = malloc(sizeof(long)*n_trials);
    int  *ecu1_ss   = malloc(sizeof(int)*n_trials);

    int noise_ms = 500 + n_trials * 50;
    pid_t noise_pid = -1;
    if (noise_rate > 0) {
        noise_pid = fork();
        if (noise_pid == 0) { noise_gen_xl(noise_rate, noise_ms); exit(0); }
        usleep(200000);
    }
    pid_t ecu2_pid = fork();
    if (ecu2_pid == 0) {
        close(p1[0]); close(p2[1]);
        ecu2_xl(alg, p2[0], p1[1], n_trials, ecu2_hs, ecu2_dec, ecu2_ss, pk_count, ct_count);
        exit(0);
    }
    close(p1[1]); close(p2[0]);
    ecu1_xl(alg, p1[0], p2[1], n_trials, ecu1_enc, ecu1_ss);
    waitpid(ecu2_pid, NULL, 0);
    if (noise_pid > 0) waitpid(noise_pid, NULL, 0);

    int matches = 0;
    for (int i = 0; i < n_trials; i++) if (ecu1_ss[i] == ecu2_ss[i]) matches++;
    printf("SS match: %d/%d trials  |  PK sent in %d frames, CT in %d frames\n\n",
           matches, n_trials, *pk_count, *ct_count);

    print_stats("Handshake total", ecu2_hs,  n_trials);
    print_stats("Encaps (ECU1)",   ecu1_enc, n_trials);
    print_stats("Decaps (ECU2)",   ecu2_dec, n_trials);

    if (csv_path) {
        FILE *f = fopen(csv_path, "a");
        if (f) {
            fseek(f, 0, SEEK_END);
            if (ftell(f) == 0) {
                fprintf(f, "alg,transport,trial,handshake_us,encaps_us,decaps_us\n");
            }
            for (int i = 0; i < n_trials; i++) {
                fprintf(f, "%s,CAN XL,%d,%ld,%ld,%ld\n",
                        alg, i, ecu2_hs[i], ecu1_enc[i], ecu2_dec[i]);
            }
            fclose(f);
        }
    }

    free(ecu1_enc); free(ecu1_ss);
    return 0;
}