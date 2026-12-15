/*
 * vcan_bench.c — Baseline benchmark for vcan0 (CAN FD virtual interface)
 *
 * Measures pure-channel throughput and latency on the Linux vcan0 interface
 * without any cryptographic load. Used to characterize the simulation channel
 * before introducing PQC overhead.
 *
 * Build:
 *   gcc -O2 -o vcan_bench vcan_bench.c
 *
 * Usage:
 *   ./vcan_bench
 *
 * Output: throughput in frames/sec and Mbps, plus latency percentiles
 * (min, p50, avg, p95, p99, max) measured over 1000 single-frame round-trips.
 *
 * Author: Eduarda C. Pissolatto, PUCRS / uOttawa Mitacs
 * Phase 2A — vcan baseline characterization
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <linux/can.h>
#include <linux/can/raw.h>

#define N_THROUGHPUT 100000
#define N_LATENCY    1000
#define PAYLOAD      64

static long us_diff(struct timespec a, struct timespec b) {
    return (b.tv_sec - a.tv_sec) * 1000000L + (b.tv_nsec - a.tv_nsec) / 1000L;
}

static int cmp_long(const void *a, const void *b) {
    long la = *(const long*)a, lb = *(const long*)b;
    return (la > lb) - (la < lb);
}

static int open_can_socket(const char *iface) {
    int s = socket(PF_CAN, SOCK_RAW, CAN_RAW);
    if (s < 0) { perror("socket"); return -1; }

    int enable_fd = 1;
    setsockopt(s, SOL_CAN_RAW, CAN_RAW_FD_FRAMES, &enable_fd, sizeof(enable_fd));

    struct ifreq ifr;
    strcpy(ifr.ifr_name, iface);
    if (ioctl(s, SIOCGIFINDEX, &ifr) < 0) { perror("ioctl"); return -1; }

    struct sockaddr_can addr = {0};
    addr.can_family = AF_CAN;
    addr.can_ifindex = ifr.ifr_ifindex;
    if (bind(s, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        perror("bind"); return -1;
    }
    return s;
}

int main(void) {
    int tx = open_can_socket("vcan0");
    int rx = open_can_socket("vcan0");
    if (tx < 0 || rx < 0) return 1;

    struct canfd_frame fr;
    memset(&fr, 0, sizeof(fr));
    fr.can_id = 0x123;
    fr.len = PAYLOAD;
    fr.flags = CANFD_BRS;
    for (int i = 0; i < PAYLOAD; i++) fr.data[i] = (uint8_t)i;

    struct canfd_frame rfr;
    struct timespec t0, t1;

    /* Throughput test: blast frames through vcan0, drain receiver */
    printf("=== Throughput: %d frames CAN FD de %d B ===\n", N_THROUGHPUT, PAYLOAD);
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int i = 0; i < N_THROUGHPUT; i++) {
        if (write(tx, &fr, sizeof(fr)) != sizeof(fr)) { perror("write"); break; }
        read(rx, &rfr, sizeof(rfr));
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long us = us_diff(t0, t1);
    double fps = N_THROUGHPUT * 1e6 / us;

    printf("Tempo total:     %ld us\n", us);
    printf("Frames/segundo:  %.0f\n", fps);
    printf("Payload bps:     %.2f Mbps\n", fps * PAYLOAD * 8 / 1e6);
    printf("Tempo medio/frame: %.2f us\n\n", (double)us / N_THROUGHPUT);

    /* Latency test: single-frame round-trip, kernel write -> read on another socket */
    printf("=== Latencia: %d amostras write->read no kernel ===\n", N_LATENCY);
    long lat[N_LATENCY];
    for (int i = 0; i < N_LATENCY; i++) {
        clock_gettime(CLOCK_MONOTONIC, &t0);
        write(tx, &fr, sizeof(fr));
        read(rx, &rfr, sizeof(rfr));
        clock_gettime(CLOCK_MONOTONIC, &t1);
        lat[i] = us_diff(t0, t1);
    }
    qsort(lat, N_LATENCY, sizeof(long), cmp_long);
    long sum = 0;
    for (int i = 0; i < N_LATENCY; i++) sum += lat[i];

    printf("Min:    %4ld us\n", lat[0]);
    printf("p50:    %4ld us\n", lat[N_LATENCY/2]);
    printf("Avg:    %4ld us\n", sum / N_LATENCY);
    printf("p95:    %4ld us\n", lat[(int)(N_LATENCY*0.95)]);
    printf("p99:    %4ld us\n", lat[(int)(N_LATENCY*0.99)]);
    printf("Max:    %4ld us\n", lat[N_LATENCY-1]);

    close(tx); close(rx);
    return 0;
}