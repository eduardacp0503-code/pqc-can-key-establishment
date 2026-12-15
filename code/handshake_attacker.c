/*
 * handshake_attacker.c — Phase 10 complete: active attacker
 *
 * Three concurrent processes on vcan0:
 *   ECU1 (sender)    -> ML-KEM-768 handshake + sends N legitimate authenticated frames
 *   ECU2 (receiver)  -> validates each frame (counter + GCM tag)
 *   Eve  (attacker)  -> captures legit frames, then attempts:
 *                        - replay: resend captured frames (same counter)
 *                        - forgery: send frames with attacker's own key
 *                        - tamper: modify ciphertext byte, resend with new counter
 *
 * Frame format (CAN ID 0x200):
 *   [4 B counter][12 B nonce][32 B ciphertext][16 B GCM tag] = 64 B
 *   Counter is authenticated via AAD (so tampering with it fails verification).
 *
 * Defense layers tested:
 *   - Anti-replay: monotonic counter on receiver; rejects counter <= last_seen
 *   - Forgery:     GCM tag verification; attacker without legitimate key fails
 *   - Tamper:      GCM tag verification; modified ciphertext breaks tag
 *
 * Expected result: 100 legitimate accepted, 10 rejected by counter (replay),
 *                  20 rejected by tag (forgery + tamper).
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
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <oqs/oqs.h>

#define CAN_ID_PK     0x100
#define CAN_ID_CT     0x101
#define CAN_ID_DATA   0x200
#define FRAME_LEN     64
#define COUNTER_LEN   4
#define NONCE_LEN     12
#define TAG_LEN       16
#define PAYLOAD_LEN   (FRAME_LEN - COUNTER_LEN - NONCE_LEN - TAG_LEN)
#define PK_LEN        1184
#define CT_LEN        1088
#define SS_LEN        32
#define SK_LEN        2400
#define N_LEGIT       100
#define N_REPLAY      10
#define N_FORGERY     10
#define N_TAMPER      10
#define N_TOTAL       (N_LEGIT + N_REPLAY + N_FORGERY + N_TAMPER)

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
    for (size_t off = 0; off < len; off += FRAME_LEN) {
        size_t chunk = (len - off > FRAME_LEN) ? FRAME_LEN : (len - off);
        memset(fr.data, 0, FRAME_LEN);
        memcpy(fr.data, buf + off, chunk);
        if (write(sock, &fr, sizeof(fr)) != (int)sizeof(fr)) return -1;
    }
    return 0;
}

static int recv_msg(int sock, uint8_t *buf, size_t expected) {
    struct canfd_frame fr;
    int n = (expected + FRAME_LEN - 1) / FRAME_LEN;
    size_t off = 0;
    for (int i = 0; i < n; i++) {
        if (read(sock, &fr, sizeof(fr)) <= 0) return -1;
        size_t chunk = (expected - off > FRAME_LEN) ? FRAME_LEN : (expected - off);
        memcpy(buf + off, fr.data, chunk);
        off += chunk;
    }
    return 0;
}

static int aes_gcm_encrypt_aad(const uint8_t *key, const uint8_t *nonce,
                                const uint8_t *aad, int aad_len,
                                const uint8_t *pt, int pt_len,
                                uint8_t *ct, uint8_t *tag) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outlen;
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, nonce);
    EVP_EncryptUpdate(ctx, NULL, &outlen, aad, aad_len);
    EVP_EncryptUpdate(ctx, ct, &outlen, pt, pt_len);
    EVP_EncryptFinal_ex(ctx, ct + outlen, &outlen);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, tag);
    EVP_CIPHER_CTX_free(ctx);
    return 0;
}

static int aes_gcm_decrypt_aad(const uint8_t *key, const uint8_t *nonce,
                                const uint8_t *aad, int aad_len,
                                const uint8_t *ct, int ct_len,
                                const uint8_t *tag, uint8_t *pt) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outlen;
    EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, nonce);
    EVP_DecryptUpdate(ctx, NULL, &outlen, aad, aad_len);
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

static void build_frame(uint32_t counter, const uint8_t *nonce,
                        const uint8_t *ct, const uint8_t *tag, uint8_t *frame) {
    memcpy(frame, &counter, COUNTER_LEN);
    memcpy(frame + COUNTER_LEN, nonce, NONCE_LEN);
    memcpy(frame + COUNTER_LEN + NONCE_LEN, ct, PAYLOAD_LEN);
    memcpy(frame + COUNTER_LEN + NONCE_LEN + PAYLOAD_LEN, tag, TAG_LEN);
}

void ecu2(int pipe_r, int pipe_w,
          int *out_accepted, int *out_rej_replay, int *out_rej_tag) {
    OQS_KEM *kem = OQS_KEM_new("ML-KEM-768");
    uint8_t pk[PK_LEN], sk[SK_LEN], ct_kem[CT_LEN], ss[SS_LEN];
    OQS_KEM_keypair(kem, pk, sk);

    int rx_ct = open_can("vcan0", CAN_ID_CT);
    int tx = open_can("vcan0", 0);
    int rx_data = open_can("vcan0", CAN_ID_DATA);

    char r = 1; write(pipe_w, &r, 1); read(pipe_r, &r, 1);
    send_msg(tx, CAN_ID_PK, pk, PK_LEN);
    recv_msg(rx_ct, ct_kem, CT_LEN);
    OQS_KEM_decaps(kem, ss, ct_kem, sk);
    OQS_KEM_free(kem);

    uint8_t aes_key[32];
    derive_aes_key(ss, SS_LEN, aes_key);

    write(pipe_w, &r, 1); read(pipe_r, &r, 1);

    uint32_t last_counter = 0;
    int accepted = 0, rej_replay = 0, rej_tag = 0;

    for (int i = 0; i < N_TOTAL; i++) {
        struct canfd_frame fr;
        if (read(rx_data, &fr, sizeof(fr)) <= 0) break;
        uint32_t counter;
        memcpy(&counter, fr.data, COUNTER_LEN);
        uint8_t *nonce = fr.data + COUNTER_LEN;
        uint8_t *ct    = fr.data + COUNTER_LEN + NONCE_LEN;
        uint8_t *tag   = fr.data + COUNTER_LEN + NONCE_LEN + PAYLOAD_LEN;

        if (counter <= last_counter) { rej_replay++; continue; }

        uint8_t pt[PAYLOAD_LEN];
        if (aes_gcm_decrypt_aad(aes_key, nonce, (uint8_t*)&counter, COUNTER_LEN,
                                ct, PAYLOAD_LEN, tag, pt) < 0) {
            rej_tag++; continue;
        }
        accepted++;
        last_counter = counter;
    }
    *out_accepted = accepted;
    *out_rej_replay = rej_replay;
    *out_rej_tag = rej_tag;
}

void ecu1(int pipe_r, int pipe_w, int pipe_eve_w) {
    OQS_KEM *kem = OQS_KEM_new("ML-KEM-768");
    uint8_t pk[PK_LEN], ct_kem[CT_LEN], ss[SS_LEN];

    int rx_pk = open_can("vcan0", CAN_ID_PK);
    int tx = open_can("vcan0", 0);

    char r = 1; read(pipe_r, &r, 1); write(pipe_w, &r, 1);
    recv_msg(rx_pk, pk, PK_LEN);
    OQS_KEM_encaps(kem, ct_kem, ss, pk);
    send_msg(tx, CAN_ID_CT, ct_kem, CT_LEN);
    OQS_KEM_free(kem);

    uint8_t aes_key[32];
    derive_aes_key(ss, SS_LEN, aes_key);

    read(pipe_r, &r, 1); write(pipe_w, &r, 1);

    uint8_t plaintext[PAYLOAD_LEN], nonce[NONCE_LEN], ct[PAYLOAD_LEN], tag[TAG_LEN];
    uint8_t frame[FRAME_LEN];
    for (int i = 1; i <= N_LEGIT; i++) {
        uint32_t counter = (uint32_t)i;
        memset(plaintext, i & 0xff, PAYLOAD_LEN);
        RAND_bytes(nonce, NONCE_LEN);
        aes_gcm_encrypt_aad(aes_key, nonce, (uint8_t*)&counter, COUNTER_LEN,
                            plaintext, PAYLOAD_LEN, ct, tag);
        build_frame(counter, nonce, ct, tag, frame);
        send_msg(tx, CAN_ID_DATA, frame, FRAME_LEN);
    }
    write(pipe_eve_w, &r, 1);
}

void eve(int pipe_r) {
    int rx = open_can("vcan0", CAN_ID_DATA);
    int tx = open_can("vcan0", 0);

    uint8_t captured[N_LEGIT][FRAME_LEN];
    int caps = 0;
    while (caps < N_LEGIT) {
        struct canfd_frame fr;
        if (read(rx, &fr, sizeof(fr)) <= 0) break;
        memcpy(captured[caps++], fr.data, FRAME_LEN);
    }

    char r; read(pipe_r, &r, 1);

    /* Replay: resend with original counter */
    for (int i = 0; i < N_REPLAY; i++) {
        send_msg(tx, CAN_ID_DATA, captured[i], FRAME_LEN);
    }

    /* Forgery: attacker's own key, fresh counter */
    uint8_t fake_key[32];
    RAND_bytes(fake_key, 32);
    uint32_t fake_counter = 10000;
    for (int i = 0; i < N_FORGERY; i++) {
        uint8_t pt[PAYLOAD_LEN], nonce[NONCE_LEN], ct[PAYLOAD_LEN], tag[TAG_LEN];
        uint8_t frame[FRAME_LEN];
        uint32_t c = fake_counter++;
        RAND_bytes(pt, PAYLOAD_LEN);
        RAND_bytes(nonce, NONCE_LEN);
        aes_gcm_encrypt_aad(fake_key, nonce, (uint8_t*)&c, COUNTER_LEN,
                            pt, PAYLOAD_LEN, ct, tag);
        build_frame(c, nonce, ct, tag, frame);
        send_msg(tx, CAN_ID_DATA, frame, FRAME_LEN);
    }

    /* Tamper: flip a byte in captured ciphertext, new counter */
    for (int i = 0; i < N_TAMPER; i++) {
        uint8_t frame[FRAME_LEN];
        memcpy(frame, captured[i], FRAME_LEN);
        uint32_t c = fake_counter++;
        memcpy(frame, &c, COUNTER_LEN);
        frame[COUNTER_LEN + NONCE_LEN] ^= 0xFF;
        send_msg(tx, CAN_ID_DATA, frame, FRAME_LEN);
    }
}

int main(void) {
    printf("\n=== Active attacker experiment (ML-KEM + AES-GCM with anti-replay) ===\n");
    printf("Legitimate frames: %d  |  Attacks: %d replay + %d forgery + %d tamper\n",
           N_LEGIT, N_REPLAY, N_FORGERY, N_TAMPER);

    int p1[2], p2[2], p_eve[2];
    pipe(p1); pipe(p2); pipe(p_eve);

    int *acc = mmap(NULL, sizeof(int), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    int *rrr = mmap(NULL, sizeof(int), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    int *rtg = mmap(NULL, sizeof(int), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);

    pid_t eve_pid = fork();
    if (eve_pid == 0) { close(p_eve[1]); eve(p_eve[0]); exit(0); }
    close(p_eve[0]);
    usleep(100000);

    pid_t ecu2_pid = fork();
    if (ecu2_pid == 0) {
        close(p1[0]); close(p2[1]); close(p_eve[1]);
        ecu2(p2[0], p1[1], acc, rrr, rtg);
        exit(0);
    }
    close(p1[1]); close(p2[0]);
    ecu1(p1[0], p2[1], p_eve[1]);
    waitpid(ecu2_pid, NULL, 0);
    waitpid(eve_pid, NULL, 0);

    printf("\n--- RESULTS ---\n");
    printf("Accepted (legitimate):       %d / %d\n", *acc, N_LEGIT);
    printf("Rejected — replay counter:   %d / %d  (expected: %d)\n", *rrr, N_REPLAY, N_REPLAY);
    printf("Rejected — GCM tag failure:  %d / %d  (expected: %d)\n",
           *rtg, N_FORGERY + N_TAMPER, N_FORGERY + N_TAMPER);

    int pass = (*acc == N_LEGIT) && (*rrr == N_REPLAY) && (*rtg == N_FORGERY + N_TAMPER);
    printf("\n--- CONCLUSION ---\n");
    if (pass) {
        printf("PASS: all legitimate frames accepted; all attacks rejected.\n");
        printf("Protocol resists: replay (counter), forgery (tag), tamper (tag).\n");
    } else {
        printf("FAIL: unexpected result, check output.\n");
    }
    return 0;
}