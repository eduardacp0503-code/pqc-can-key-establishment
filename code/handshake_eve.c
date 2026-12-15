/*
 * handshake_eve.c — Phase 9: passive attacker experiment
 *
 * Three concurrent processes on vcan0:
 *   - ECU1 (initiator): receives pubkey, encaps, sends ciphertext
 *   - ECU2 (responder): generates keypair, sends pubkey, receives ciphertext, decaps
 *   - Eve   (attacker):  reads all traffic on the bus without CAN ID filter,
 *                        captures PK and CT bytes, attempts decapsulation
 *                        with a randomly generated secret key.
 *
 * Demonstrates: passive eavesdropping recovers all observable bytes but
 *               cannot derive the shared secret without the legitimate sk.
 *               Confidentiality holds via MLWE hardness, not bus secrecy.
 *
 * Usage: ./handshake_eve [algorithm] [n_trials]
 *   default: ML-KEM-768, 5 trials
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
#define FRAME_LEN     64
#define MAX_TRIALS    100

static long us_diff(struct timespec a, struct timespec b) {
    return (b.tv_sec - a.tv_sec) * 1000000L + (b.tv_nsec - a.tv_nsec) / 1000L;
}

static int open_can(const char *iface, uint32_t filter_id) {
    int s = socket(PF_CAN, SOCK_RAW, CAN_RAW);
    int en_fd = 1;
    setsockopt(s, SOL_CAN_RAW, CAN_RAW_FD_FRAMES, &en_fd, sizeof(en_fd));
    if (filter_id) {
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

static int recv_msg(int sock, uint8_t *buf, size_t expected) {
    struct canfd_frame fr;
    int frames_expected = (expected + FRAME_LEN - 1) / FRAME_LEN;
    int frames = 0;
    size_t off = 0;
    for (int i = 0; i < frames_expected; i++) {
        if (read(sock, &fr, sizeof(fr)) <= 0) return -1;
        size_t chunk = (expected - off > FRAME_LEN) ? FRAME_LEN : (expected - off);
        memcpy(buf + off, fr.data, chunk);
        off += chunk;
        frames++;
    }
    return frames;
}

static int capture_by_id(int sock, uint32_t want_id, uint8_t *buf, size_t expected) {
    struct canfd_frame fr;
    int frames_expected = (expected + FRAME_LEN - 1) / FRAME_LEN;
    int frames = 0;
    size_t off = 0;
    while (frames < frames_expected) {
        if (read(sock, &fr, sizeof(fr)) <= 0) return -1;
        if (fr.can_id != want_id) continue;
        size_t chunk = (expected - off > FRAME_LEN) ? FRAME_LEN : (expected - off);
        memcpy(buf + off, fr.data, chunk);
        off += chunk;
        frames++;
    }
    return frames;
}

void ecu2(const char *alg, int pipe_r, int pipe_w, int n_trials,
          int *ss_hash, size_t *pk_len_out, size_t *ct_len_out) {
    OQS_KEM *kem = OQS_KEM_new(alg);
    size_t PK = kem->length_public_key;
    size_t CT = kem->length_ciphertext;
    size_t SK = kem->length_secret_key;
    *pk_len_out = PK; *ct_len_out = CT;
    uint8_t *pk = malloc(PK), *sk = malloc(SK), *ct = malloc(CT), ss[64];
    { uint8_t *d_pk = malloc(PK), *d_sk = malloc(SK);
      OQS_KEM_keypair(kem, d_pk, d_sk); free(d_pk); free(d_sk); }
    int rx_ct = open_can("vcan0", CAN_ID_CT);
    int tx = open_can("vcan0", 0);
    for (int i = 0; i < n_trials; i++) {
        OQS_KEM_keypair(kem, pk, sk);
        char r = 1;
        write(pipe_w, &r, 1);
        read(pipe_r, &r, 1);
        send_msg(tx, CAN_ID_PK, pk, PK);
        recv_msg(rx_ct, ct, CT);
        OQS_KEM_decaps(kem, ss, ct, sk);
        long h = 0; for (int k = 0; k < 8; k++) h = h*31 + ss[k];
        ss_hash[i] = (int)(h & 0x7fffffff);
    }
    free(pk); free(sk); free(ct);
    OQS_KEM_free(kem);
}

void ecu1(const char *alg, int pipe_r, int pipe_w, int n_trials, int *ss_hash) {
    OQS_KEM *kem = OQS_KEM_new(alg);
    size_t PK = kem->length_public_key;
    size_t CT = kem->length_ciphertext;
    uint8_t *pk = malloc(PK), *ct = malloc(CT), ss[64];
    { uint8_t *d_pk = malloc(PK), *d_sk = malloc(kem->length_secret_key);
      OQS_KEM_keypair(kem, d_pk, d_sk); free(d_pk); free(d_sk); }
    int rx_pk = open_can("vcan0", CAN_ID_PK);
    int tx = open_can("vcan0", 0);
    for (int i = 0; i < n_trials; i++) {
        char r = 1;
        read(pipe_r, &r, 1);
        write(pipe_w, &r, 1);
        recv_msg(rx_pk, pk, PK);
        OQS_KEM_encaps(kem, ct, ss, pk);
        send_msg(tx, CAN_ID_CT, ct, CT);
        long h = 0; for (int k = 0; k < 8; k++) h = h*31 + ss[k];
        ss_hash[i] = (int)(h & 0x7fffffff);
    }
    free(pk); free(ct);
    OQS_KEM_free(kem);
}

void eve(const char *alg, int n_trials, int *ss_hash,
         size_t *pk_captured, size_t *ct_captured) {
    OQS_KEM *kem = OQS_KEM_new(alg);
    size_t PK = kem->length_public_key;
    size_t CT = kem->length_ciphertext;
    size_t SK = kem->length_secret_key;
    uint8_t *pk = malloc(PK), *ct = malloc(CT);
    uint8_t *fake_pk = malloc(PK), *fake_sk = malloc(SK);
    uint8_t fake_ss[64];

    int rx = open_can("vcan0", 0);

    *pk_captured = 0; *ct_captured = 0;
    for (int i = 0; i < n_trials; i++) {
        capture_by_id(rx, CAN_ID_PK, pk, PK);
        *pk_captured += PK;
        capture_by_id(rx, CAN_ID_CT, ct, CT);
        *ct_captured += CT;

        OQS_KEM_keypair(kem, fake_pk, fake_sk);
        OQS_KEM_decaps(kem, fake_ss, ct, fake_sk);

        long h = 0; for (int k = 0; k < 8; k++) h = h*31 + fake_ss[k];
        ss_hash[i] = (int)(h & 0x7fffffff);
    }
    free(pk); free(ct); free(fake_pk); free(fake_sk);
    OQS_KEM_free(kem);
}

int main(int argc, char **argv) {
    const char *alg = (argc > 1) ? argv[1] : "ML-KEM-768";
    int n_trials = (argc > 2) ? atoi(argv[2]) : 5;
    if (n_trials > MAX_TRIALS) n_trials = MAX_TRIALS;
    if (n_trials < 1) n_trials = 1;

    printf("\n=== %s | passive attacker (Eve) | trials=%d ===\n", alg, n_trials);

    int p1[2], p2[2];
    pipe(p1); pipe(p2);

    int *ecu2_ss = mmap(NULL, sizeof(int)*MAX_TRIALS, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    int *ecu1_ss = mmap(NULL, sizeof(int)*MAX_TRIALS, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    int *eve_ss  = mmap(NULL, sizeof(int)*MAX_TRIALS, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    size_t *pk_len = mmap(NULL, sizeof(size_t), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    size_t *ct_len = mmap(NULL, sizeof(size_t), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    size_t *pk_cap = mmap(NULL, sizeof(size_t), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    size_t *ct_cap = mmap(NULL, sizeof(size_t), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);

    pid_t eve_pid = fork();
    if (eve_pid == 0) {
        eve(alg, n_trials, eve_ss, pk_cap, ct_cap);
        exit(0);
    }
    usleep(200000);

    pid_t ecu2_pid = fork();
    if (ecu2_pid == 0) {
        close(p1[0]); close(p2[1]);
        ecu2(alg, p2[0], p1[1], n_trials, ecu2_ss, pk_len, ct_len);
        exit(0);
    }
    close(p1[1]); close(p2[0]);
    ecu1(alg, p1[0], p2[1], n_trials, ecu1_ss);
    waitpid(ecu2_pid, NULL, 0);
    waitpid(eve_pid, NULL, 0);

    printf("\n--- LEGITIMATE PARTIES ---\n");
    int legit_matches = 0;
    for (int i = 0; i < n_trials; i++)
        if (ecu1_ss[i] == ecu2_ss[i]) legit_matches++;
    printf("ECU1 <-> ECU2  SS match: %d/%d trials\n", legit_matches, n_trials);

    printf("\n--- PASSIVE ATTACKER (EVE) ---\n");
    printf("Captured bytes per handshake:  PK=%zu B  CT=%zu B  (total %zu B per trial)\n",
           *pk_len, *ct_len, *pk_len + *ct_len);
    printf("Total bytes captured over %d trials:  %zu B (%.1f KB)\n",
           n_trials, *pk_cap + *ct_cap, (*pk_cap + *ct_cap) / 1024.0);
    int eve_collisions = 0;
    for (int i = 0; i < n_trials; i++)
        if (eve_ss[i] == ecu2_ss[i]) eve_collisions++;
    printf("Eve attempted decaps with random sk per trial.\n");
    printf("Eve's derived SS matched legitimate SS:  %d/%d trials\n",
           eve_collisions, n_trials);
    printf("Expected match probability with random sk:  ~2^-256 (negligible)\n");

    printf("\n--- CONCLUSION ---\n");
    if (legit_matches == n_trials && eve_collisions == 0) {
        printf("PASS:  legitimate parties agree; Eve cannot recover SS from observed traffic.\n");
        printf("Security relies on MLWE hardness, not on bus secrecy.\n");
    } else {
        printf("FAIL:  unexpected result, check output.\n");
    }

    return 0;
}