/*
 * dataset_replayer.c
 *
 * Replays a SynCAN CSV file onto vcan0 as realistic background load.
 *
 * SynCAN format (from github.com/etas/SynCAN):
 *   Label,Time,ID,Signal1_of_ID,Signal2_of_ID,Signal3_of_ID,Signal4_of_ID
 *
 *   - Label: ignored (only relevant for IDS evaluation)
 *   - Time: float seconds from session start
 *   - ID: symbolic name "id1".."id10" mapped to CAN IDs 0x300..0x309
 *         (0x300 range avoids colliding with handshake IDs 0x100/0x101)
 *   - Signals: ignored; we transmit 8 zero bytes as payload
 *
 * Usage:
 *   ./dataset_replayer <csv> [--loop] [--duration_ms N] [--speed K]
 *
 *   --loop           repeat file from start when EOF reached
 *   --duration_ms N  stop after N ms of wall-clock time
 *   --speed K        multiply timing intervals by K (0.5 = 2x faster)
 *
 * Example:
 *   ./dataset_replayer datasets/train_1.csv --loop --duration_ms 5000
 *
 * Build: gcc -O2 -o dataset_replayer dataset_replayer.c
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <linux/can.h>
#include <linux/can/raw.h>

#define DEFAULT_IFNAME "vcan0"
#define MAX_LINE       512
#define ID_BASE        0x300

static int parse_id(const char *s) {
    /* SynCAN symbolic: "id1" -> 0x300, "id2" -> 0x301, ..., "id16" -> 0x30F */
    if (s[0] == 'i' && s[1] == 'd') {
        int n = atoi(s + 2);
        if (n < 1 || n > 16) return -1;
        return ID_BASE + (n - 1);
    }
    /* HCRL / raw CAN: hex string "0350" or "0x350" */
    int can_id = (int)strtol(s, NULL, 16);
    if (can_id <= 0 || can_id > 0x7FF) return -1;
    return can_id;
}

static long ns_diff(struct timespec a, struct timespec b) {
    return (long)(b.tv_sec - a.tv_sec) * 1000000000L + (b.tv_nsec - a.tv_nsec);
}

static void sleep_until(struct timespec target) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    long delta_ns = ns_diff(now, target);
    if (delta_ns <= 0) return;
    struct timespec ts = {
        .tv_sec  = delta_ns / 1000000000L,
        .tv_nsec = delta_ns % 1000000000L,
    };
    clock_nanosleep(CLOCK_MONOTONIC, 0, &ts, NULL);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <csv> [--loop] [--duration_ms N] [--speed K]\n", argv[0]);
        return 1;
    }

    const char *csv_path = argv[1];
    int loop = 0;
    long duration_ms = -1;
    double speed = 1.0;

    for (int i = 2; i < argc; i++) {
        if (!strcmp(argv[i], "--loop")) loop = 1;
        else if (!strcmp(argv[i], "--duration_ms") && i + 1 < argc) duration_ms = atol(argv[++i]);
        else if (!strcmp(argv[i], "--speed") && i + 1 < argc) speed = atof(argv[++i]);
    }

    /* Open CAN socket */
    int sock = socket(PF_CAN, SOCK_RAW, CAN_RAW);
    if (sock < 0) { perror("socket"); return 1; }

    struct ifreq ifr;
    strcpy(ifr.ifr_name, DEFAULT_IFNAME);
    if (ioctl(sock, SIOCGIFINDEX, &ifr) < 0) { perror("SIOCGIFINDEX"); return 1; }

    struct sockaddr_can addr = { .can_family = AF_CAN, .can_ifindex = ifr.ifr_ifindex };
    if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind"); return 1;
    }

    /* Replay loop */
    struct timespec wall_start;
    clock_gettime(CLOCK_MONOTONIC, &wall_start);

    long frames_sent = 0;
    long frames_dropped = 0;
    int loop_iter = 0;

    while (1) {
        FILE *f = fopen(csv_path, "r");
        if (!f) { perror("fopen"); return 1; }

        char line[MAX_LINE];
        int header_skipped = 0;
        double t0 = -1.0;  /* relative-time anchor for this file pass */

        while (fgets(line, sizeof(line), f)) {
            if (!header_skipped) { header_skipped = 1; continue; }

            /* SynCAN CSV: Label,Time,ID,Signal1,Signal2,Signal3,Signal4 */
            char *label = strtok(line, ",");
            char *time_str = strtok(NULL, ",");
            char *id_str = strtok(NULL, ",");
            if (!label || !time_str || !id_str) { frames_dropped++; continue; }

            double t = atof(time_str);
            int can_id = parse_id(id_str);
            if (can_id < 0) { frames_dropped++; continue; }

            if (t0 < 0) t0 = t;
            double rel_t = (t - t0) * speed;

            /* Target time = wall_start + rel_t + (loop_iter * loop_duration_so_far) */
            /* For simplicity: schedule relative to (now of this iteration), reset per loop */
            struct timespec target = wall_start;
            target.tv_sec  += (long)rel_t;
            target.tv_nsec += (long)((rel_t - (long)rel_t) * 1e9);
            while (target.tv_nsec >= 1000000000L) { target.tv_sec++; target.tv_nsec -= 1000000000L; }

            sleep_until(target);

            /* Check duration */
            if (duration_ms > 0) {
                struct timespec now;
                clock_gettime(CLOCK_MONOTONIC, &now);
                long elapsed_ms = ns_diff(wall_start, now) / 1000000L;
                if (elapsed_ms >= duration_ms) {
                    fclose(f);
                    goto done;
                }
            }

            /* Send frame */
            struct can_frame frame = {
                .can_id = can_id,
                .can_dlc = 8,
                .data = {0, 0, 0, 0, 0, 0, 0, 0},
            };
            if (write(sock, &frame, sizeof(frame)) == sizeof(frame)) {
                frames_sent++;
            } else {
                frames_dropped++;
            }
        }
        fclose(f);

        if (!loop) break;

        /* Restart loop: shift wall_start so next pass continues smoothly */
        loop_iter++;
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        wall_start = now;  /* simple restart; replay continues at full timing */
    }

done:
    close(sock);
    fprintf(stderr, "[replayer] sent=%ld dropped=%ld loops=%d\n",
            frames_sent, frames_dropped, loop_iter + 1);
    return 0;
}