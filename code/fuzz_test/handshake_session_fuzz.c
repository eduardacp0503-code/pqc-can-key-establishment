/*
 * handshake_session_fuzz.c
 *
 * Copia instrumentada de handshake_session.c para o TESTE DE DISPONIBILIDADE
 * (liveness) sob ataque Fuzzy do HCRL. NAO detecta ataque: serve para observar
 * SE o handshake PQC trava e EM QUE MOMENTO.
 *
 * Diferencas em relacao ao original:
 *   - MARK(): imprime em stderr um marker com timestamp monotonico + papel
 *     (ecu1/ecu2), com fflush. Impresso ANTES de cada read bloqueante, de modo
 *     que, se travar, o ULTIMO marker aponta o frame/fase exatos.
 *   - send_msg agora checa o retorno de write() e loga ENOBUFS (o original
 *     ignorava a falha — causa (b) do travamento sob flood).
 *   - Comportamento de controle preservado (read continua BLOQUEANTE, sem
 *     timeout): o travamento acontece de verdade e e' capturado por um
 *     `timeout` externo (ver run_fuzz_test.sh).
 *
 * Build:
 *   gcc -O2 -o handshake_session_fuzz handshake_session_fuzz.c -loqs -lcrypto
 */
#include <sys/mman.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <sys/wait.h>
#include <time.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <linux/can.h>
#include <linux/can/raw.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <oqs/oqs.h>

#define CAN_ID_PK     0x100
#define CAN_ID_CT     0x101
#define CAN_ID_DATA   0x200
#define FRAME_LEN     64
#define NONCE_LEN     12
#define TAG_LEN       16
#define PAYLOAD_LEN   (FRAME_LEN - NONCE_LEN - TAG_LEN)
#define PK_LEN        1184
#define CT_LEN        1088
#define SS_LEN        32
#define SK_LEN        2400

#define MARK(who, ...) do {                                                 \
    struct timespec _mts; clock_gettime(CLOCK_MONOTONIC, &_mts);            \
    fprintf(stderr, "[%ld.%06ld][%s] ",                                     \
            (long)_mts.tv_sec, _mts.tv_nsec / 1000L, (who));                \
    fprintf(stderr, __VA_ARGS__);                                           \
    fputc('\n', stderr); fflush(stderr);                                    \
} while (0)

static long us_diff(struct timespec a, struct timespec b) {
    return (b.tv_sec - a.tv_sec) * 1000000L + (b.tv_nsec - a.tv_nsec) / 1000L;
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

static int send_msg(int sock, uint32_t id, const uint8_t *buf, size_t len,
                    const char *who) {
    struct canfd_frame fr;
    memset(&fr, 0, sizeof(fr));
    fr.can_id = id; fr.flags = CANFD_BRS; fr.len = FRAME_LEN;
    int idx = 0, total = (int)((len + FRAME_LEN - 1) / FRAME_LEN);
    for (size_t off = 0; off < len; off += FRAME_LEN, ++idx) {
        size_t chunk = (len - off > FRAME_LEN) ? FRAME_LEN : (len - off);
        memset(fr.data, 0, FRAME_LEN);
        memcpy(fr.data, buf + off, chunk);
        if (write(sock, &fr, sizeof(fr)) != (int)sizeof(fr)) {
            /* causa (b): frame do handshake NAO foi pra o barramento */
            MARK(who, "send FAIL id 0x%03x frame %d/%d (%s)",
                 id, idx + 1, total, strerror(errno));
            return -1;
        }
    }
    return 0;
}

static int recv_msg(int sock, uint8_t *buf, size_t expected,
                    const char *who, uint32_t id) {
    struct canfd_frame fr;
    int frames_expected = (expected + FRAME_LEN - 1) / FRAME_LEN;
    size_t off = 0;
    for (int i = 0; i < frames_expected; i++) {
        /* marker ANTES do read bloqueante: se travar, este e' o momento */
        MARK(who, "recv WAIT id 0x%03x frame %d/%d", id, i + 1, frames_expected);
        if (read(sock, &fr, sizeof(fr)) <= 0) {
            MARK(who, "recv ERROR id 0x%03x frame %d/%d (%s)",
                 id, i + 1, frames_expected, strerror(errno));
            return -1;
        }
        MARK(who, "recv GOT  id 0x%03x frame %d/%d", id, i + 1, frames_expected);
        size_t chunk = (expected - off > FRAME_LEN) ? FRAME_LEN : (expected - off);
        memcpy(buf + off, fr.data, chunk);
        off += chunk;
    }
    return 0;
}

static int aes_gcm_encrypt(const uint8_t *key, const uint8_t *nonce,
                           const uint8_t *pt, int pt_len,
                           uint8_t *ct, uint8_t *tag) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outlen;
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, nonce);
    EVP_EncryptUpdate(ctx, ct, &outlen, pt, pt_len);
    EVP_EncryptFinal_ex(ctx, ct + outlen, &outlen);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, tag);
    EVP_CIPHER_CTX_free(ctx);
    return 0;
}

static int aes_gcm_decrypt(const uint8_t *key, const uint8_t *nonce,
                           const uint8_t *ct, int ct_len,
                           const uint8_t *tag, uint8_t *pt) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outlen;
    EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, nonce);
    EVP_DecryptUpdate(ctx, pt, &outlen, ct, ct_len);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_LEN, (void*)tag);
    int rv = EVP_DecryptFinal_ex(ctx, pt + outlen, &outlen);
    EVP_CIPHER_CTX_free(ctx);
    return rv > 0 ? 0 : -1;
}

static int derive_aes_key(const uint8_t *ss, size_t ss_len, uint8_t *aes_key) {
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (!kdf) return -1;
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!kctx) return -1;
    OSSL_PARAM params[5]; int i = 0;
    params[i++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA256", 0);
    params[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (uint8_t*)ss, ss_len);
    params[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, "can-aes-key", 11);
    params[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, "can-hs-salt", 11);
    params[i] = OSSL_PARAM_construct_end();
    int r = EVP_KDF_derive(kctx, aes_key, 32, params);
    EVP_KDF_CTX_free(kctx);
    return r > 0 ? 0 : -1;
}

void ecu2(int aes_only, int n_frames, int pipe_r, int pipe_w,
          long *t_handshake_out, long *t_data_out, int *tag_failures_out) {
    const char *WHO = "ecu2";
    uint8_t aes_key[32];

    /* Warm-up */
    { uint8_t k[32], n[12], p[16], c[16], t[16];
      memset(k,1,32); memset(n,2,12); memset(p,3,16);
      aes_gcm_encrypt(k, n, p, 16, c, t); }
    if (!aes_only) {
        OQS_KEM *w = OQS_KEM_new("ML-KEM-768");
        uint8_t pk[PK_LEN], sk[SK_LEN];
        OQS_KEM_keypair(w, pk, sk); OQS_KEM_free(w);
    }

    int rx_ct = open_can("vcan0", CAN_ID_CT);
    int tx = open_can("vcan0", 0);
    int rx_data = open_can("vcan0", CAN_ID_DATA);

    long t_hs = 0;
    if (aes_only) {
        memset(aes_key, 0x42, 32);
        char r = 1; write(pipe_w, &r, 1); read(pipe_r, &r, 1);
    } else {
        OQS_KEM *kem = OQS_KEM_new("ML-KEM-768");
        uint8_t pk[PK_LEN], sk[SK_LEN], ct_kem[CT_LEN], ss[SS_LEN];
        OQS_KEM_keypair(kem, pk, sk);
        MARK(WHO, "handshake: keypair pronto, barreira");
        char r = 1; write(pipe_w, &r, 1); read(pipe_r, &r, 1);
        MARK(WHO, "handshake: barreira liberada");
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        MARK(WHO, "handshake: enviando PK (id 0x%03x, %d B)", CAN_ID_PK, PK_LEN);
        if (send_msg(tx, CAN_ID_PK, pk, PK_LEN, WHO) < 0)
            MARK(WHO, "handshake: envio de PK INCOMPLETO (peer pode travar no recv)");
        MARK(WHO, "handshake: aguardando CT (id 0x%03x, %d B)", CAN_ID_CT, CT_LEN);
        if (recv_msg(rx_ct, ct_kem, CT_LEN, WHO, CAN_ID_CT) < 0)
            MARK(WHO, "handshake: recv CT falhou");
        OQS_KEM_decaps(kem, ss, ct_kem, sk);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        t_hs = us_diff(t0, t1);
        MARK(WHO, "handshake: DONE (%ld us)", t_hs);
        derive_aes_key(ss, SS_LEN, aes_key);
        OQS_KEM_free(kem);
    }
    *t_handshake_out = t_hs;

    char r = 1; write(pipe_w, &r, 1); read(pipe_r, &r, 1);
    MARK(WHO, "data: inicio (%d frames)", n_frames);

    struct timespec td0, td1;
    int failures = 0;
    uint8_t frame[FRAME_LEN], pt[PAYLOAD_LEN];

    clock_gettime(CLOCK_MONOTONIC, &td0);
    for (int i = 0; i < n_frames; i++) {
        struct canfd_frame fr;
        if (read(rx_data, &fr, sizeof(fr)) <= 0) { failures++; continue; }
        memcpy(frame, fr.data, FRAME_LEN);
        uint8_t *nonce = frame;
        uint8_t *ct    = frame + NONCE_LEN;
        uint8_t *tag   = frame + NONCE_LEN + PAYLOAD_LEN;
        if (aes_gcm_decrypt(aes_key, nonce, ct, PAYLOAD_LEN, tag, pt) < 0)
            failures++;
    }
    clock_gettime(CLOCK_MONOTONIC, &td1);
    *t_data_out = us_diff(td0, td1);
    *tag_failures_out = failures;
    MARK(WHO, "data: fim (%d falhas de tag)", failures);
}

void ecu1(int aes_only, int n_frames, int pipe_r, int pipe_w) {
    const char *WHO = "ecu1";
    uint8_t aes_key[32];

    { uint8_t k[32], n[12], p[16], c[16], t[16];
      memset(k,1,32); memset(n,2,12); memset(p,3,16);
      aes_gcm_encrypt(k, n, p, 16, c, t); }
    if (!aes_only) {
        OQS_KEM *w = OQS_KEM_new("ML-KEM-768");
        uint8_t pk[PK_LEN], sk[SK_LEN];
        OQS_KEM_keypair(w, pk, sk); OQS_KEM_free(w);
    }

    int rx_pk = open_can("vcan0", CAN_ID_PK);
    int tx = open_can("vcan0", 0);

    if (aes_only) {
        memset(aes_key, 0x42, 32);
        char r = 1; read(pipe_r, &r, 1); write(pipe_w, &r, 1);
    } else {
        OQS_KEM *kem = OQS_KEM_new("ML-KEM-768");
        uint8_t pk[PK_LEN], ct_kem[CT_LEN], ss[SS_LEN];
        MARK(WHO, "handshake: barreira");
        char r = 1; read(pipe_r, &r, 1); write(pipe_w, &r, 1);
        MARK(WHO, "handshake: aguardando PK (id 0x%03x, %d B)", CAN_ID_PK, PK_LEN);
        if (recv_msg(rx_pk, pk, PK_LEN, WHO, CAN_ID_PK) < 0)
            MARK(WHO, "handshake: recv PK falhou");
        OQS_KEM_encaps(kem, ct_kem, ss, pk);
        MARK(WHO, "handshake: enviando CT (id 0x%03x, %d B)", CAN_ID_CT, CT_LEN);
        if (send_msg(tx, CAN_ID_CT, ct_kem, CT_LEN, WHO) < 0)
            MARK(WHO, "handshake: envio de CT INCOMPLETO (peer pode travar no recv)");
        derive_aes_key(ss, SS_LEN, aes_key);
        OQS_KEM_free(kem);
    }

    char r = 1; read(pipe_r, &r, 1); write(pipe_w, &r, 1);
    MARK(WHO, "data: inicio, enviando %d frames", n_frames);

    uint8_t plaintext[PAYLOAD_LEN], nonce[NONCE_LEN], ct[PAYLOAD_LEN], tag[TAG_LEN];
    uint8_t frame[FRAME_LEN];
    for (int i = 0; i < n_frames; i++) {
        memset(plaintext, i & 0xff, PAYLOAD_LEN);
        RAND_bytes(nonce, NONCE_LEN);
        aes_gcm_encrypt(aes_key, nonce, plaintext, PAYLOAD_LEN, ct, tag);
        memcpy(frame, nonce, NONCE_LEN);
        memcpy(frame + NONCE_LEN, ct, PAYLOAD_LEN);
        memcpy(frame + NONCE_LEN + PAYLOAD_LEN, tag, TAG_LEN);
        send_msg(tx, CAN_ID_DATA, frame, FRAME_LEN, WHO);
    }
    MARK(WHO, "data: fim");
}

int main(int argc, char **argv) {
    const char *mode_str = (argc > 1) ? argv[1] : "mlkem-aes";
    int n_frames = (argc > 2) ? atoi(argv[2]) : 100;
    int aes_only;
    if (strcmp(mode_str, "aes-only") == 0) aes_only = 1;
    else if (strcmp(mode_str, "mlkem-aes") == 0) aes_only = 0;
    else { fprintf(stderr, "mode = aes-only or mlkem-aes\n"); return 1; }

    printf("\n=== %s  |  N frames = %d ===\n", mode_str, n_frames);
    MARK("main", "start mode=%s N=%d", mode_str, n_frames);

    int p1[2], p2[2]; pipe(p1); pipe(p2);
    long *t_hs   = mmap(NULL, sizeof(long), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    long *t_data = mmap(NULL, sizeof(long), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    int  *fails  = mmap(NULL, sizeof(int),  PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);

    pid_t pid = fork();
    if (pid == 0) {
        close(p1[0]); close(p2[1]);
        ecu2(aes_only, n_frames, p2[0], p1[1], t_hs, t_data, fails);
        exit(0);
    }
    close(p1[1]); close(p2[0]);
    ecu1(aes_only, n_frames, p1[0], p2[1]);
    waitpid(pid, NULL, 0);

    double per_frame = (double)*t_data / (double)n_frames;
    printf("Handshake time:    %6ld us\n", *t_hs);
    printf("Data phase total:  %6ld us  (%d frames)\n", *t_data, n_frames);
    printf("Per-frame data:    %6.2f us\n", per_frame);
    printf("Session total:     %6ld us\n", *t_hs + *t_data);
    printf("Tag failures:      %6d / %d\n", *fails, n_frames);
    MARK("main", "fim (rc=0)");
    return 0;
}
