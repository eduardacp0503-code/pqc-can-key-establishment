/*
 * handshake_classical_xl.c — RSA-2048 / ECDH-P256 over CAN XL on vcan0
 *
 * Mirrors handshake_classical.c (CAN FD) but uses CAN XL frames (up to 2048 B payload).
 * Lets us measure the effect of CAN XL on classical key exchange, completing
 * the apples-to-apples comparison table CAN FD vs CAN XL across algorithms.
 *
 * Requires vcan0 with MTU 2060 (CAN XL-capable):
 *   sudo ip link set vcan0 down
 *   sudo ip link set vcan0 mtu 2060
 *   sudo ip link set vcan0 up
 *
 * CLI: ./handshake_classical_xl [RSA-2048|ECDH-P256] [n_trials]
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
#define SDT_CYBERSEC  0x07
#define FRAME_PAYLOAD 2048
#define MAX_PUB       1024
#define MAX_CT        1024
#define SS_LEN        32
#define MAX_TRIALS    1000

typedef enum { ALG_RSA, ALG_ECDH } alg_t;

struct canxl_local {
    uint32_t prio;
    uint8_t  flags;
    uint8_t  sdt;
    uint16_t len;
    uint32_t af;
    uint8_t  data[CANXL_MAX_DLEN];
};

static long us_diff(struct timespec a, struct timespec b) {
    return (b.tv_sec - a.tv_sec) * 1000000L + (b.tv_nsec - a.tv_nsec) / 1000L;
}
static int cmp_long(const void *a, const void *b) {
    long la = *(const long*)a, lb = *(const long*)b;
    return (la > lb) - (la < lb);
}

static int open_canxl(const char *iface) {
    int s = socket(PF_CAN, SOCK_RAW, CAN_RAW);
    int en = 1;
    if (setsockopt(s, SOL_CAN_RAW, CAN_RAW_XL_FRAMES, &en, sizeof(en)) < 0) {
        perror("CAN_RAW_XL_FRAMES"); exit(1);
    }
    setsockopt(s, SOL_CAN_RAW, CAN_RAW_FD_FRAMES, &en, sizeof(en));
    struct ifreq ifr; strcpy(ifr.ifr_name, iface);
    ioctl(s, SIOCGIFINDEX, &ifr);
    struct sockaddr_can addr = {0};
    addr.can_family = AF_CAN; addr.can_ifindex = ifr.ifr_ifindex;
    bind(s, (struct sockaddr*)&addr, sizeof(addr));
    return s;
}

static int send_msg_xl(int sock, uint32_t prio, const uint8_t *buf, size_t len) {
    struct canxl_local fr;
    int frames = 0;
    for (size_t off = 0; off < len; off += FRAME_PAYLOAD, frames++) {
        size_t chunk = (len - off > FRAME_PAYLOAD) ? FRAME_PAYLOAD : (len - off);
        memset(&fr, 0, sizeof(fr));
        fr.prio = prio; fr.flags = CANXL_XLF; fr.sdt = SDT_CYBERSEC;
        fr.len = chunk; fr.af = 0;
        memcpy(fr.data, buf + off, chunk);
        ssize_t wlen = CANXL_HDR_SIZE + chunk;
        if (write(sock, &fr, wlen) != wlen) return -1;
    }
    return frames;
}

static int recv_msg_xl(int sock, uint32_t want_prio, uint8_t *buf, size_t expected) {
    struct canxl_local fr;
    int frames = 0; size_t off = 0;
    while (off < expected) {
        ssize_t r = read(sock, &fr, sizeof(fr));
        if (r <= 0) return -1;
        if (!(fr.flags & CANXL_XLF)) continue;
        if (fr.prio != want_prio) continue;
        size_t chunk = fr.len;
        if (off + chunk > expected) chunk = expected - off;
        memcpy(buf + off, fr.data, chunk);
        off += chunk; frames++;
    }
    return frames;
}

static EVP_PKEY *gen_keypair(alg_t alg) {
    return (alg == ALG_RSA)
        ? EVP_PKEY_Q_keygen(NULL, NULL, "RSA", 2048UL)
        : EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
}

static int export_pub(alg_t alg, EVP_PKEY *key, uint8_t *out, size_t *out_len) {
    if (alg == ALG_RSA) {
        uint8_t *der = NULL;
        int n = i2d_PUBKEY(key, &der);
        if (n <= 0) return -1;
        memcpy(out, der, n); *out_len = n;
        OPENSSL_free(der); return 0;
    }
    size_t got = 0;
    if (EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY,
                                         out, MAX_PUB, &got) != 1) return -1;
    *out_len = got; return 0;
}

static EVP_PKEY *import_pub(alg_t alg, const uint8_t *in, size_t in_len) {
    if (alg == ALG_RSA) {
        const uint8_t *p = in;
        return d2i_PUBKEY(NULL, &p, in_len);
    }
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM_BLD_push_utf8_string(bld, "group", "P-256", 0);
    OSSL_PARAM_BLD_push_octet_string(bld, "pub", in, in_len);
    OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(bld);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    EVP_PKEY_fromdata_init(ctx);
    EVP_PKEY *out = NULL;
    EVP_PKEY_fromdata(ctx, &out, EVP_PKEY_PUBLIC_KEY, params);
    OSSL_PARAM_free(params); OSSL_PARAM_BLD_free(bld); EVP_PKEY_CTX_free(ctx);
    return out;
}

static int rsa_encrypt(EVP_PKEY *pub, const uint8_t *pt, size_t pt_len,
                       uint8_t *ct, size_t *ct_len) {
    uint8_t big[512]; size_t blen = sizeof(big);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pub, NULL);
    if (!ctx) return -1;
    if (EVP_PKEY_encrypt_init(ctx) <= 0) { EVP_PKEY_CTX_free(ctx); return -1; }
    if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) <= 0) { EVP_PKEY_CTX_free(ctx); return -1; }
    int r = EVP_PKEY_encrypt(ctx, big, &blen, pt, pt_len);
    EVP_PKEY_CTX_free(ctx);
    if (r <= 0) return -1;
    size_t cl = blen < *ct_len ? blen : *ct_len;
    memcpy(ct, big, cl); *ct_len = cl;
    return 0;
}

static int rsa_decrypt(EVP_PKEY *priv, const uint8_t *ct, size_t ct_len,
                       uint8_t *pt, size_t *pt_len) {
    uint8_t big[512]; size_t blen = sizeof(big);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(priv, NULL);
    if (!ctx) return -1;
    if (EVP_PKEY_decrypt_init(ctx) <= 0) { EVP_PKEY_CTX_free(ctx); return -1; }
    if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) <= 0) { EVP_PKEY_CTX_free(ctx); return -1; }
    int r = EVP_PKEY_decrypt(ctx, big, &blen, ct, ct_len);
    EVP_PKEY_CTX_free(ctx);
    if (r <= 0) { ERR_print_errors_fp(stderr); return -1; }
    size_t cl = blen < *pt_len ? blen : *pt_len;
    memcpy(pt, big, cl); *pt_len = cl;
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

void ecu2(alg_t alg, int pipe_r, int pipe_w, int n_trials,
          long *kp_t, long *crypto_t, long *hs_t,
          int *ss_hash, size_t *pub_len_out, size_t *ct_len_out) {
    { EVP_PKEY *w = gen_keypair(alg); EVP_PKEY_free(w); }
    int rx = open_canxl("vcan0");
    int tx = open_canxl("vcan0");

    for (int i = 0; i < n_trials; i++) {
        struct timespec t0,t1,t2,t3,t4;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        EVP_PKEY *my_key = gen_keypair(alg);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        kp_t[i] = us_diff(t0, t1);

        uint8_t pub[MAX_PUB]; size_t pub_len = MAX_PUB;
        export_pub(alg, my_key, pub, &pub_len);
        if (i == 0) *pub_len_out = pub_len;

        char r=1; write(pipe_w,&r,1); read(pipe_r,&r,1);

        clock_gettime(CLOCK_MONOTONIC, &t2);
        send_msg_xl(tx, PRIO_PK, pub, pub_len);

        uint8_t ct[MAX_CT];
        size_t ct_len = (alg == ALG_RSA) ? 256 : pub_len;
        if (i == 0) *ct_len_out = ct_len;
        recv_msg_xl(rx, PRIO_CT, ct, ct_len);
        clock_gettime(CLOCK_MONOTONIC, &t3);

        uint8_t ss[SS_LEN]; size_t ss_len = SS_LEN;
        if (alg == ALG_RSA) {
            rsa_decrypt(my_key, ct, ct_len, ss, &ss_len);
        } else {
            EVP_PKEY *peer = import_pub(alg, ct, ct_len);
            ecdh_derive(my_key, peer, ss, &ss_len);
            EVP_PKEY_free(peer);
        }
        clock_gettime(CLOCK_MONOTONIC, &t4);
        crypto_t[i] = us_diff(t3,t4);
        hs_t[i] = us_diff(t2,t4);
        long h=0; for(int k=0;k<8&&k<(int)ss_len;k++) h=h*31+ss[k];
        ss_hash[i] = (int)(h & 0x7fffffff);
        EVP_PKEY_free(my_key);
    }
}

void ecu1(alg_t alg, int pipe_r, int pipe_w, int n_trials,
          long *crypto_t, int *ss_hash, size_t pub_len_expected) {
    { EVP_PKEY *w = gen_keypair(alg); EVP_PKEY_free(w); }
    int rx = open_canxl("vcan0");
    int tx = open_canxl("vcan0");

    for (int i = 0; i < n_trials; i++) {
        char r=1; read(pipe_r,&r,1); write(pipe_w,&r,1);
        uint8_t server_pub[MAX_PUB];
        recv_msg_xl(rx, PRIO_PK, server_pub, pub_len_expected);

        struct timespec t0,t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        uint8_t ss[SS_LEN]; size_t ss_len = SS_LEN;
        uint8_t ct[MAX_CT]; size_t ct_len = 0;
        if (alg == ALG_RSA) {
            EVP_PKEY *server = import_pub(alg, server_pub, pub_len_expected);
            RAND_bytes(ss, SS_LEN);
            ct_len = 256;
            rsa_encrypt(server, ss, SS_LEN, ct, &ct_len);
            EVP_PKEY_free(server);
        } else {
            EVP_PKEY *server = import_pub(alg, server_pub, pub_len_expected);
            EVP_PKEY *my = gen_keypair(alg);
            size_t my_pub_len = MAX_PUB;
            export_pub(alg, my, ct, &my_pub_len);
            ct_len = my_pub_len;
            ecdh_derive(my, server, ss, &ss_len);
            EVP_PKEY_free(server); EVP_PKEY_free(my);
        }
        clock_gettime(CLOCK_MONOTONIC, &t1);
        crypto_t[i] = us_diff(t0,t1);
        send_msg_xl(tx, PRIO_CT, ct, ct_len);
        long h=0; for(int k=0;k<8&&k<(int)ss_len;k++) h=h*31+ss[k];
        ss_hash[i] = (int)(h & 0x7fffffff);
    }
}

static void print_stats(const char *name, long *arr, int n) {
    long sorted[MAX_TRIALS];
    memcpy(sorted, arr, n*sizeof(long));
    qsort(sorted, n, sizeof(long), cmp_long);
    long sum=0; for(int i=0;i<n;i++) sum+=sorted[i];
    long mean=sum/n;
    long var=0; for(int i=0;i<n;i++){long d=arr[i]-mean; var+=d*d;}
    long sd=0;
    if(n>1){long v=var/(n-1); long lo=0,hi=100000000;
        while(lo<hi){long mid=(lo+hi+1)/2; if(mid*mid<=v) lo=mid; else hi=mid-1;} sd=lo;}
    printf("%-18s n=%3d  min=%7ld  p50=%7ld  avg=%7ld  p95=%7ld  max=%7ld  sd=%6ld  (us)\n",
        name, n, sorted[0], sorted[n/2], mean, sorted[(int)(n*0.95)], sorted[n-1], sd);
}

int main(int argc, char **argv) {
    const char *alg_name = (argc>1) ? argv[1] : "ECDH-P256";
    int n_trials = (argc>2) ? atoi(argv[2]) : 20;
    if (n_trials > MAX_TRIALS) n_trials = MAX_TRIALS;

    alg_t alg;
    if (strcmp(alg_name,"RSA-2048")==0) alg=ALG_RSA;
    else if (strcmp(alg_name,"ECDH-P256")==0) alg=ALG_ECDH;
    else { fprintf(stderr,"Unknown alg: %s\n", alg_name); return 1; }

    printf("\n=== %s over CAN XL on vcan0  |  trials=%d ===\n", alg_name, n_trials);

    EVP_PKEY *probe = gen_keypair(alg);
    uint8_t probe_pub[MAX_PUB]; size_t probe_pub_len = MAX_PUB;
    export_pub(alg, probe, probe_pub, &probe_pub_len);
    EVP_PKEY_free(probe);
    int pk_frames = (probe_pub_len + FRAME_PAYLOAD - 1) / FRAME_PAYLOAD;
    size_t ct_len_est = (alg == ALG_RSA) ? 256 : probe_pub_len;
    int ct_frames = (ct_len_est + FRAME_PAYLOAD - 1) / FRAME_PAYLOAD;
    printf("PK %zu B (%d frames)  |  CT %zu B (%d frames)  |  payload/frame=%d B\n",
        probe_pub_len, pk_frames, ct_len_est, ct_frames, FRAME_PAYLOAD);

    int p1[2],p2[2]; pipe(p1); pipe(p2);
    long *ecu2_kp = mmap(NULL, sizeof(long)*MAX_TRIALS, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    long *ecu2_cr = mmap(NULL, sizeof(long)*MAX_TRIALS, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    long *ecu2_hs = mmap(NULL, sizeof(long)*MAX_TRIALS, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    int  *ecu2_ss = mmap(NULL, sizeof(int)*MAX_TRIALS,  PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    size_t *pub_l = mmap(NULL, sizeof(size_t), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    size_t *ct_l  = mmap(NULL, sizeof(size_t), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    long *ecu1_cr = malloc(sizeof(long)*n_trials);
    int  *ecu1_ss = malloc(sizeof(int)*n_trials);

    pid_t ecu2_pid = fork();
    if (ecu2_pid == 0) { close(p1[0]); close(p2[1]);
        ecu2(alg, p2[0], p1[1], n_trials, ecu2_kp, ecu2_cr, ecu2_hs, ecu2_ss, pub_l, ct_l);
        exit(0);
    }
    close(p1[1]); close(p2[0]);
    ecu1(alg, p1[0], p2[1], n_trials, ecu1_cr, ecu1_ss, probe_pub_len);
    waitpid(ecu2_pid, NULL, 0);

    int matches = 0;
    for (int i = 0; i < n_trials; i++) if (ecu1_ss[i] == ecu2_ss[i]) matches++;
    printf("\nSS match: %d/%d trials\n\n", matches, n_trials);

    print_stats("Keypair gen",     ecu2_kp, n_trials);
    print_stats("ECU2 crypto",     ecu2_cr, n_trials);
    print_stats("ECU1 crypto",     ecu1_cr, n_trials);
    print_stats("Handshake total", ecu2_hs, n_trials);

    free(ecu1_cr); free(ecu1_ss);
    return 0;
}