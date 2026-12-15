/* e3_ctl.c — controlador/registrador da E3 (Variscite, SocketCAN). 06/12/2026.
 *
 * Nesta experimentação as DUAS ECUs são MCUs no barramento CAN FD (ECU1 = STM32G431, ecu1_fw; ECU2 = STM32G0B1,
 * e2_mcu/ecu2_g0b1_fw). A Variscite só dispara a execução (0x107 START), escuta os relatórios
 * (0x105 REPORT da ECU1, 0x106 ECU2_REPORT) e grava o CSV. Não transmite nada além do START.
 *
 * Uso:  ./e3_ctl <KEM> <SIG> <trials> [--iface can0] [--dump <csv>] [--tag <tag>] [--tamper N] [--timeout S]
 *   KEM: ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 | ECDH-P256
 *   SIG: ML-DSA-44 | ML-DSA-65 | ML-DSA-87 | Falcon-512 | Falcon-1024 | ECDSA-P256 | ECDSA-P384
 *   --timeout S: segundos sem NENHUM relatório novo antes de desistir (padrão 300; o sign do ML-DSA-87 e o
 *                keygen/sign do Falcon-1024 num Cortex-M0+ podem levar segundos).
 * O CAN precisa estar em modo FD (ip link set can0 type can bitrate 1000000 dbitrate 5000000 fd on).
 * Cada imagem do ECU2 só tem parte das combinações (mldsa / falcon / ecc): combinação ausente => ACK com
 * status 1 e saída com erro.
 *
 * Saída: linha "Status: ok=… abort_verify=… verify_fail=… ss_mismatch=… comm_fail=… (of N)" idêntica à do
 * handshake_matrix_v4, e CSV com as colunas de dump_trials_csv do v4:
 *   tag,kem,sig,transport,cold,warmup,cpu_ecu1,cpu_ecu2,trial,hs_us,keygen_us,sign_us,verify_us,encaps_us,
 *   decaps_us,ss_ok,sig_ok,iface,status
 * Semântica (espelha o v4): transport = FD; cold = 0; warmup = keygen (keygen+sign antes da janela); cpu_* = -1;
 *   iface = "mcu/mcu" (as duas ECUs são MCUs; o v4 remoto grava "mcu/<iface>"); sig_ok = ECU1 não abortou (status != 2);
 *   ss_ok = 1 só se os hashes do segredo da ECU1 e da ECU2 coincidem e a tentativa não foi abortada/falhou
 *   (no v4 uma linha comm_fail podia sair com ss_ok=1 por acaso; aqui é sempre 0);
 *   status: precedência abort_verify > comm_fail > verify_fail > ss_mismatch > ok.
 * Tempos: ECU2 em ticks do TIM2 (ticks_hz do relatório, 64 MHz), ECU1 em ciclos do DWT (cpu_hz do REPORT).
 *
 * Layout dos relatórios: ver cabeçalho de e2_mcu/ecu2_g0b1_fw/main.c e ecu1_fw/main.c (report()).
 * Compilar:  gcc -O2 -std=gnu99 -Wall -o e3_ctl e3_ctl.c
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <linux/can.h>
#include <linux/can/raw.h>

#define ID_REPORT1 0x105   /* ECU1 -> todos */
#define ID_E2REP   0x106   /* ECU2 -> controlador */
#define ID_START   0x107   /* controlador -> ECU2 */

static const char *KEM_NAMES[] = {"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ECDH-P256"};
static const char *SIG_NAMES[] = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "Falcon-512", "Falcon-1024",
                                  "ECDSA-P256", "ECDSA-P384"};
#define NKEM 4
#define NSIG 7
#define MAX_TRIALS 65535

static uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static double now_s(void) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}
static int find_name(const char *const *tab, int n, const char *s) {
    for (int i = 0; i < n; i++) if (strcmp(tab[i], s) == 0) return i;
    return -1;
}

static int open_can(const char *iface) {
    int s = socket(PF_CAN, SOCK_RAW, CAN_RAW);
    if (s < 0) { perror("socket"); return -1; }
    int on = 1;
    if (setsockopt(s, SOL_CAN_RAW, CAN_RAW_FD_FRAMES, &on, sizeof on) < 0) { perror("CAN_RAW_FD_FRAMES"); close(s); return -1; }
    struct can_filter flt[2] = {{.can_id = ID_REPORT1, .can_mask = CAN_SFF_MASK},
                                {.can_id = ID_E2REP,   .can_mask = CAN_SFF_MASK}};
    if (setsockopt(s, SOL_CAN_RAW, CAN_RAW_FILTER, flt, sizeof flt) < 0) { perror("CAN_RAW_FILTER"); close(s); return -1; }
    struct ifreq ifr; memset(&ifr, 0, sizeof ifr);
    strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);
    if (ioctl(s, SIOCGIFINDEX, &ifr) < 0) { fprintf(stderr, "interface '%s': %s\n", iface, strerror(errno)); close(s); return -1; }
    struct sockaddr_can addr; memset(&addr, 0, sizeof addr);
    addr.can_family = AF_CAN; addr.can_ifindex = ifr.ifr_ifindex;
    if (bind(s, (struct sockaddr *)&addr, sizeof addr) < 0) { perror("bind"); close(s); return -1; }
    return s;
}
/* descarta o que já estiver na fila do socket */
static void flush_rx(int s) {
    struct canfd_frame fr;
    int fl = fcntl(s, F_GETFL, 0);
    fcntl(s, F_SETFL, fl | O_NONBLOCK);
    while (read(s, &fr, sizeof fr) > 0) {}
    fcntl(s, F_SETFL, fl);
}
/* 1 = frame lido; 0 = timeout; -1 = erro */
static int rx_frame(int s, struct canfd_frame *fr, double timeout_s) {
    struct pollfd p = {.fd = s, .events = POLLIN};
    int ms = (int)(timeout_s * 1000.0); if (ms < 0) ms = 0;
    int r = poll(&p, 1, ms);
    if (r < 0) return (errno == EINTR) ? 0 : -1;
    if (r == 0) return 0;
    ssize_t n = read(s, fr, sizeof *fr);
    return n > 0 ? 1 : -1;
}

typedef struct { int have; uint8_t d[64]; } rep_t;

static int cmp_long(const void *a, const void *b) {
    long la = *(const long *)a, lb = *(const long *)b;
    return (la > lb) - (la < lb);
}
static int pct_idx(int n, int p) {
    int idx = (p * n + 99) / 100 - 1;
    if (idx < 0) idx = 0;
    if (idx > n - 1) idx = n - 1;
    return idx;
}
static void print_stats(const char *name, const long *arr, int n) {
    if (n <= 0) { printf("%-18s n=   0  (no successful trial)\n", name); return; }
    long *sorted = malloc(n * sizeof(long));
    if (!sorted) return;
    memcpy(sorted, arr, n * sizeof(long));
    qsort(sorted, n, sizeof(long), cmp_long);
    long sum = 0;
    for (int i = 0; i < n; i++) sum += sorted[i];
    long mean = sum / n;
    double var = 0;
    for (int i = 0; i < n; i++) { double d = (double)(arr[i] - mean); var += d * d; }
    long sd = 0;
    if (n > 1) { double v = var / (n - 1), x = v > 0 ? v : 0, g = x > 1 ? x / 2 : 1;
                 for (int it = 0; it < 60 && x > 0; it++) g = 0.5 * (g + x / g);
                 sd = (long)(x > 0 ? g : 0); }
    printf("%-18s n=%4d  min=%6ld  p50=%6ld  avg=%6ld  p95=%6ld  p99=%6ld  max=%6ld  sd=%5ld  (us)\n",
           name, n, sorted[0], sorted[n / 2], mean, sorted[pct_idx(n, 95)], sorted[pct_idx(n, 99)],
           sorted[n - 1], sd);
    free(sorted);
}

static void usage(const char *p) {
    fprintf(stderr, "Usage: %s <KEM> <SIG> <trials> [--iface can0] [--dump <csv>] [--tag <tag>] [--tamper N] [--timeout S]\n", p);
    fprintf(stderr, "KEMs: ML-KEM-512 ML-KEM-768 ML-KEM-1024 ECDH-P256\n");
    fprintf(stderr, "SIGs: ML-DSA-44 ML-DSA-65 ML-DSA-87 Falcon-512 Falcon-1024 ECDSA-P256 ECDSA-P384\n");
}

int main(int argc, char **argv) {
    if (argc < 4) { usage(argv[0]); return 1; }
    int ki = find_name(KEM_NAMES, NKEM, argv[1]), si = find_name(SIG_NAMES, NSIG, argv[2]);
    if (ki < 0) { fprintf(stderr, "Unknown KEM: %s\n", argv[1]); usage(argv[0]); return 1; }
    if (si < 0) { fprintf(stderr, "Unknown SIG: %s\n", argv[2]); usage(argv[0]); return 1; }
    int n = atoi(argv[3]);
    if (n < 1) n = 1;
    if (n > MAX_TRIALS) n = MAX_TRIALS;
    const char *iface = "can0", *dump = NULL;
    char tag[128] = "none";
    int tamper = 0;
    double inact = 300.0;
    for (int i = 4; i < argc; i++) {
        int hv = (i + 1 < argc);
        if (!strcmp(argv[i], "--iface") && hv) iface = argv[++i];
        else if (!strcmp(argv[i], "--dump") && hv) dump = argv[++i];
        else if (!strcmp(argv[i], "--tag") && hv) {
            strncpy(tag, argv[++i], sizeof tag - 1); tag[sizeof tag - 1] = 0;
            for (char *c = tag; *c; c++) if (*c == ',' || *c == '\n' || *c == '\r') *c = '_';
        }
        else if (!strcmp(argv[i], "--tamper") && hv) tamper = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--timeout") && hv) inact = atof(argv[++i]);
        else { fprintf(stderr, "unknown or incomplete option: %s\n", argv[i]); usage(argv[0]); return 1; }
    }
    if (tamper < 0) tamper = 0;
    if (tamper > 255) tamper = 255;

    printf("\n=== E3 (ECU1 = G431, ECU2 = G0B1): KEM=%s + SIG=%s | transport=FD on %s | warm (keygen+sign fora da janela) | trials=%d | tamper=%d | tag=%s ===\n",
           KEM_NAMES[ki], SIG_NAMES[si], iface, n, tamper, tag);
    fflush(stdout);

    int s = open_can(iface);
    if (s < 0) return 1;
    flush_rx(s);

    /* START + ACK */
    struct canfd_frame st; memset(&st, 0, sizeof st);
    st.can_id = ID_START; st.len = 5; st.flags = CANFD_BRS;
    st.data[0] = (uint8_t)ki; st.data[1] = (uint8_t)si;
    st.data[2] = (uint8_t)(n >> 8); st.data[3] = (uint8_t)n; st.data[4] = (uint8_t)tamper;
    if (write(s, &st, CANFD_MTU) != CANFD_MTU) { perror("write START"); return 1; }
    uint32_t hz2 = 64000000u, hz1 = 160000000u;
    {
        double t0 = now_s(); int acked = 0;
        while (!acked && now_s() - t0 < 5.0) {
            struct canfd_frame fr;
            if (rx_frame(s, &fr, 5.0 - (now_s() - t0)) != 1) continue;
            if ((fr.can_id & CAN_SFF_MASK) == ID_E2REP && fr.len >= 40 && fr.data[0] == 0) {
                acked = 1;
                if (fr.data[1] != 0) {
                    fprintf(stderr, "ECU2: combination %s + %s is NOT in this image (image set %u: 0=mldsa 1=falcon 2=ecc)\n",
                            KEM_NAMES[ki], SIG_NAMES[si], fr.data[2]);
                    return 2;
                }
                if (le32(fr.data + 27)) hz2 = le32(fr.data + 27);
                printf("ECU2 ACK: image set %u (0=mldsa 1=falcon 2=ecc), timer %u Hz, RX filter %s, stack %u B\n",
                       fr.data[2], hz2, fr.data[3] ? "ok" : "NOT matching (all frames via FIFO1: REPORTs may be lost under background traffic)",
                       le32(fr.data + 36));
                fflush(stdout);
            }
        }
        if (!acked) { fprintf(stderr, "ECU2 did not ACK START within 5 s (board off? image flashed? bus/bitrate?)\n"); return 3; }
    }

    /* coleta */
    rep_t *r1 = calloc(n, sizeof(rep_t)), *r2 = calloc(n, sizeof(rep_t));
    if (!r1 || !r2) { perror("calloc"); return 1; }
    int ended = 0, end_status = 0, got2 = 0, step = (n > 100) ? n / 50 : 1;
    uint32_t sig_kg_ticks = 0; int have_kg = 0, ready_seen = 0, rng_fb = 0;
    uint32_t stack_hwm = 0;
    double last_rx = now_s();
    printf("Waiting for %d trials (inactivity timeout %.0f s)...\n", n, inact); fflush(stdout);
    while (!ended && now_s() - last_rx < inact) {
        struct canfd_frame fr;
        int rc = rx_frame(s, &fr, 1.0);
        if (rc < 0) { perror("read"); break; }
        if (rc == 0) continue;
        last_rx = now_s();
        uint32_t id = fr.can_id & CAN_SFF_MASK;
        if (fr.len < 6) continue;
        if (id == ID_REPORT1) {
            if (fr.data[0] == 1 && !ready_seen) {
                ready_seen = 1;
                if (fr.len >= 22 && le32(fr.data + 18)) hz1 = le32(fr.data + 18);
                printf("ECU1 READY (cpu %u Hz)\n", hz1); fflush(stdout);
            } else if (fr.data[0] == 2 && fr.len >= 27) {
                uint32_t t = le32(fr.data + 2);
                if (t < (uint32_t)n && !r1[t].have) { r1[t].have = 1; memcpy(r1[t].d, fr.data, 64); }
                if (le32(fr.data + 18)) hz1 = le32(fr.data + 18);
            }
        } else if (id == ID_E2REP && fr.len >= 32) {
            uint8_t ty = fr.data[0];
            if (ty == 3) {
                have_kg = 1; sig_kg_ticks = le32(fr.data + 2);
                printf("ECU2 long-term %s keygen: %.3f ms%s\n", SIG_NAMES[si], sig_kg_ticks * 1e3 / hz2,
                       fr.data[1] ? "  (FAILED)" : ""); fflush(stdout);
                stack_hwm = le32(fr.data + 32);
            } else if (ty == 2) {
                uint32_t t = le32(fr.data + 2);
                if (t < (uint32_t)n && !r2[t].have) {
                    r2[t].have = 1; memcpy(r2[t].d, fr.data, 64); got2++;
                    if (fr.data[31]) rng_fb++;
                    if (got2 % step == 0 || got2 == n)
                        printf("  trial %u/%d  status=%u  hs=%.1f ms\n", t + 1, n, fr.data[1],
                               le32(fr.data + 18) * 1e3 / hz2); fflush(stdout);
                }
            } else if (ty == 9) {
                ended = 1; end_status = fr.data[1]; stack_hwm = le32(fr.data + 32);
            }
        }
    }
    if (!ended) fprintf(stderr, "warning: no end-of-run report from ECU2 (timeout or interrupted); %d/%d trials received\n", got2, n);
    if (end_status == 1) fprintf(stderr, "warning: ECU2 got no READY from ECU1 after 5 SIG_PK attempts (ECU1 flashed? wrong combination for ECU1?)\n");
    if (end_status == 2) fprintf(stderr, "warning: ECU2 reported a long-term keygen failure\n");

    /* avaliação (espelha o v4) */
    long *hs = calloc(n, sizeof(long)), *kg = calloc(n, sizeof(long)), *sg = calloc(n, sizeof(long));
    long *vf = calloc(n, sizeof(long)), *en = calloc(n, sizeof(long)), *dc = calloc(n, sizeof(long));
    int *ss_ok = calloc(n, sizeof(int)), *sig_ok = calloc(n, sizeof(int));
    const char **status = calloc(n, sizeof(char *));
    if (!hs || !kg || !sg || !vf || !en || !dc || !ss_ok || !sig_ok || !status) { perror("calloc"); return 1; }
    double c2 = hz2 / 1e6, c1 = hz1 / 1e6;
    int n_ok = 0, n_abort = 0, n_vfail = 0, n_ssmm = 0, n_comm = 0, ss_match = 0, sig_pass = 0, flag_disagree = 0;
    for (int t = 0; t < n; t++) {
        int e2 = 1, e1 = 1; long ss1 = 0, ss2 = -1;
        sig_ok[t] = 0;
        if (r2[t].have) {
            const uint8_t *d = r2[t].d;
            e2 = d[1];
            kg[t] = (long)(le32(d + 6) / c2 + 0.5);
            sg[t] = (long)(le32(d + 10) / c2 + 0.5);
            dc[t] = (long)(le32(d + 14) / c2 + 0.5);
            hs[t] = (long)(le32(d + 18) / c2 + 0.5);
            ss2 = (e2 == 0) ? (long)le32(d + 22) : -1;
        }
        if (r1[t].have) {
            const uint8_t *d = r1[t].d;
            e1 = d[1];
            sig_ok[t] = (e1 != 2);
            vf[t] = (long)(le32(d + 6) / c1 + 0.5);
            en[t] = (long)(le32(d + 10) / c1 + 0.5);
            ss1 = (e1 == 0) ? (long)le32(d + 14) : -1;
        } else {
            e1 = 1;                                   /* sem REPORT da ECU1: comunicação (v4: g_r_st = 1, sig_ok = 0) */
            ss1 = 0;
        }
        int aborted = (e1 == 2 || e2 == 2);
        ss_ok[t] = (!aborted && e1 == 0 && e2 == 0 && ss1 == ss2) ? 1 : 0;
        if (r2[t].have && e2 == 0 && e1 == 0 && ((r2[t].d[26] == 1) != (ss_ok[t] == 1))) flag_disagree++;
        if (ss_ok[t]) ss_match++;
        if (sig_ok[t]) sig_pass++;
        if (aborted)                  { status[t] = "abort_verify"; n_abort++; }
        else if (e1 == 1 || e2 == 1)  { status[t] = "comm_fail";    n_comm++; }
        else if (!sig_ok[t])          { status[t] = "verify_fail";  n_vfail++; }
        else if (!ss_ok[t])           { status[t] = "ss_mismatch";  n_ssmm++; }
        else                          { status[t] = "ok";           n_ok++; }
    }
    printf("Status: ok=%d abort_verify=%d verify_fail=%d ss_mismatch=%d comm_fail=%d (of %d)\n",
           n_ok, n_abort, n_vfail, n_ssmm, n_comm, n);
    printf("SS match: %d/%d trials  |  Signature verify: %d/%d trials\n", ss_match, n, sig_pass, n);
    printf("MCU ECU1: clock %u Hz | MCU ECU2: timer %u Hz, RNG fallback (SHAKE256 DRBG, no TRNG) in %d trials | ECU2 stack high-water %u B\n",
           hz1, hz2, rng_fb, stack_hwm);
    if (flag_disagree) printf("note: ECU2's own ss_match flag disagreed with the hash comparison in %d trials\n", flag_disagree);
    if (have_kg) printf("Long-term %s keygen (ECU2, once): %.3f ms\n", SIG_NAMES[si], sig_kg_ticks * 1e3 / hz2);
    printf("\n");
    {
        long *f[6]; int k = 0, ka = 0;
        for (int j = 0; j < 6; j++) { f[j] = calloc(n, sizeof(long)); if (!f[j]) return 1; }
        long *a_hs = calloc(n, sizeof(long));
        if (!a_hs) return 1;
        for (int t = 0; t < n; t++) {
            if (!strcmp(status[t], "ok")) {
                f[0][k] = hs[t]; f[1][k] = kg[t]; f[2][k] = sg[t]; f[3][k] = vf[t]; f[4][k] = en[t]; f[5][k] = dc[t]; k++;
            } else if (!strcmp(status[t], "abort_verify")) a_hs[ka++] = hs[t];
        }
        printf("-- successful trials (status=ok) --\n");
        print_stats("Handshake total", f[0], k);
        print_stats("Keygen (ECU2)",   f[1], k);
        print_stats("Sign (ECU2)",     f[2], k);
        print_stats("Verify (ECU1)",   f[3], k);
        print_stats("Encaps (ECU1)",   f[4], k);
        print_stats("Decaps (ECU2)",   f[5], k);
        if (ka > 0) {
            printf("-- aborted trials (status=abort_verify): time from t0 to ABORT received --\n");
            print_stats("Time to abort", a_hs, ka);
        }
        for (int j = 0; j < 6; j++) free(f[j]);
        free(a_hs);
    }

    if (dump) {
        FILE *f = fopen(dump, "a");
        if (!f) fprintf(stderr, "warning: could not open dump file '%s'\n", dump);
        else {
            fseek(f, 0, SEEK_END);
            if (ftell(f) == 0)
                fprintf(f, "tag,kem,sig,transport,cold,warmup,cpu_ecu1,cpu_ecu2,trial,"
                           "hs_us,keygen_us,sign_us,verify_us,encaps_us,decaps_us,ss_ok,sig_ok,iface,status\n");
            for (int t = 0; t < n; t++)
                fprintf(f, "%s,%s,%s,%s,%d,%s,%d,%d,%d,%ld,%ld,%ld,%ld,%ld,%ld,%d,%d,%s/%s,%s\n",
                        tag, KEM_NAMES[ki], SIG_NAMES[si], "FD", 0, "keygen", -1, -1, t,
                        hs[t], kg[t], sg[t], vf[t], en[t], dc[t], ss_ok[t], sig_ok[t], "mcu", "mcu", status[t]);
            fclose(f);
            printf("Dumped %d trials to %s\n", n, dump);
        }
    }
    close(s);
    free(r1); free(r2); free(hs); free(kg); free(sg); free(vf); free(en); free(dc); free(ss_ok); free(sig_ok); free(status);
    return 0;
}
