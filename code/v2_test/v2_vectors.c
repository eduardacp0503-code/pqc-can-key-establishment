/* v2_vectors.c — expõe o pqcan_v2.c para o teste de compatibilidade com o pqcan.py (test_v2_compat.py).
 * 14/12/2026. Só para o PC (gcc nativo); não entra em nenhuma imagem.
 *
 *   v2_vectors selftest
 *   v2_vectors sha  <msg>                         -> SHA-256
 *   v2_vectors hmac <key> <msg>                   -> HMAC-SHA256
 *   v2_vectors hkdf <ikm> <salt> <info> <L>       -> HKDF-SHA256 (L bytes)
 *   v2_vectors hs <ecu2> <kem> <sig> <epoch> <ecu1> <pk> <sigma> <nonce> <ct> <ss>
 *        monta ANN, REQ e RSP como as ECUs v2 (handshake_v2.c / main_v2.c) e imprime:
 *        ann_body, frames ANN/REQ/RSP (um por linha), tr, kc1, kc2, ks, e o resultado das remontagens
 *   v2_vectors rx <tag|-1> <max_len>   (frames em hex pela entrada padrão, um por linha)
 *        -> "done <msg>" | "abort" | "incomplete"
 * Argumentos binários em hexadecimal ("-" = vazio). Compilar: gcc -O2 -I.. -o v2_vectors v2_vectors.c ../pqcan_v2.c
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pqcan_v2.h"

static size_t unhex(const char *s, uint8_t **out) {
    if (!strcmp(s, "-")) { *out = malloc(1); return 0; }
    size_t n = strlen(s) / 2;
    *out = malloc(n ? n : 1);
    for (size_t i = 0; i < n; i++) { unsigned v; sscanf(s + 2 * i, "%2x", &v); (*out)[i] = (uint8_t)v; }
    return n;
}
static void phex(const char *label, const uint8_t *b, size_t n) {
    printf("%s ", label);
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *m = argv[1];
    if (!strcmp(m, "selftest")) { printf("selftest %d\n", v2_selftest()); return 0; }
    if (!strcmp(m, "sha") && argc == 3) {
        uint8_t *a, o[32]; size_t n = unhex(argv[2], &a); v2_sha256(a, n, o); phex("sha", o, 32); return 0;
    }
    if (!strcmp(m, "hmac") && argc == 4) {
        uint8_t *k, *a, o[32]; size_t kl = unhex(argv[2], &k), n = unhex(argv[3], &a);
        v2_hmac_sha256(k, kl, a, n, o); phex("hmac", o, 32); return 0;
    }
    if (!strcmp(m, "hkdf") && argc == 6) {
        uint8_t *i, *s, *f; size_t il = unhex(argv[2], &i), sl = unhex(argv[3], &s), fl = unhex(argv[4], &f);
        size_t L = (size_t)atoi(argv[5]); uint8_t *o = malloc(L ? L : 1);
        if (v2_hkdf_sha256(i, il, s, sl, f, fl, o, L)) { printf("hkdf error\n"); return 0; }
        phex("hkdf", o, L); return 0;
    }
    if (!strcmp(m, "hs") && argc == 12) {
        const char *ecu2 = argv[2], *kem = argv[3], *sig = argv[4], *ecu1 = argv[6];
        uint32_t epoch = (uint32_t)strtoul(argv[5], NULL, 10);
        uint8_t *pk, *sg, *n1, *ct, *ss;
        size_t pkl = unhex(argv[7], &pk), sgl = unhex(argv[8], &sg), nl = unhex(argv[9], &n1);
        size_t ctl = unhex(argv[10], &ct), ssl = unhex(argv[11], &ss);
        if (nl != V2_NONCE) { printf("bad nonce\n"); return 1; }
        uint8_t tag = (uint8_t)epoch, fr[64];

        /* ann_body = prefixo | pk (como o ECU2 monta antes de assinar) */
        size_t P = V2_PREFIX_LEN(strlen(ecu2), strlen(kem), strlen(sig));
        uint8_t *ab = malloc(P + pkl);
        if (v2_ann_prefix(ab, ecu2, kem, sig, epoch) != P) { printf("prefix len mismatch\n"); return 1; }
        memcpy(ab + P, pk, pkl);
        phex("ann_body", ab, P + pkl);

        /* ANN = epoch | len(pk) | pk | sig */
        size_t al = 6 + pkl + sgl; uint8_t *ann = malloc(al);
        v2_put_be32(ann, epoch); ann[4] = (uint8_t)(pkl >> 8); ann[5] = (uint8_t)pkl;
        memcpy(ann + 6, pk, pkl); memcpy(ann + 6 + pkl, sg, sgl);
        for (unsigned k = 0; k < V2_NFRAMES(al); k++) { v2_frame(fr, ann, al, tag, k); phex("ANN", fr, 64); }

        /* ECU1: remonta o ANN (tag travada), transcrito, chaves, REQ */
        size_t cap = V2_NFRAMES(al) * V2_PAYLOAD; uint8_t *rb = malloc(cap); v2_rx_t rx;
        v2_rx_init(&rx, rb, cap, -1, 8192); int rc = 0;
        for (unsigned k = 0; k < V2_NFRAMES(al) && rc != 1; k++) { v2_frame(fr, ann, al, tag, k); rc = v2_rx_push(&rx, fr); }
        printf("ecu1_ann_reassembly %d %d\n", rc, (int)(rc == 1 && V2_RX_LEN(&rx) == al && !memcmp(V2_RX_MSG(&rx), ann, al)));

        v2_sha256_ctx c, c2; uint8_t tr[32], kc1[32], kc2[32], ks[32], t1[16], t2[16];
        v2_sha256_init(&c); v2_sha256_update(&c, ab, P + pkl); v2_sha256_update(&c, sg, sgl);
        c2 = c;                                                     /* pré-hash do anúncio (fora da janela) */
        size_t l1 = strlen(ecu1);
        v2_sha256_update(&c, ecu1, l1); v2_sha256_update(&c, n1, 16); v2_sha256_update(&c, ct, ctl);
        v2_sha256_final(&c, tr);
        v2_derive(ss, ssl, tr, kc1, kc2, ks); v2_mac16(kc1, tr, t1); v2_mac16(kc2, tr, t2);
        phex("tr", tr, 32); phex("kc1", kc1, 32); phex("kc2", kc2, 32); phex("ks", ks, 32);
        size_t rl = V2_REQ_LEN(l1, ctl); uint8_t *req = malloc(rl), *q = req;
        v2_put_be32(q, epoch); q += 4; *q++ = (uint8_t)l1; memcpy(q, ecu1, l1); q += l1;
        memcpy(q, n1, 16); q += 16; memcpy(q, ct, ctl); q += ctl; memcpy(q, t1, 16);
        for (unsigned k = 0; k < V2_NFRAMES(rl); k++) { v2_frame(fr, req, rl, tag, k); phex("REQ", fr, 64); }

        /* ECU2: remonta o REQ (tag = época), confere tag1 sobre o próprio transcrito, RSP */
        cap = V2_NFRAMES(rl) * V2_PAYLOAD; uint8_t *qb = malloc(cap);
        v2_rx_init(&rx, qb, cap, tag, 8192); rc = 0;
        for (unsigned k = 0; k < V2_NFRAMES(rl) && rc != 1; k++) { v2_frame(fr, req, rl, tag, k); rc = v2_rx_push(&rx, fr); }
        const uint8_t *r = V2_RX_MSG(&rx); size_t il = r[4];
        const uint8_t *rct = r + 21 + il; size_t rctl = V2_RX_LEN(&rx) - 21 - il - 16;
        uint8_t tr2[32], a[32], b[32], ks2[32], t1b[16];
        v2_sha256_update(&c2, r + 5, il); v2_sha256_update(&c2, r + 5 + il, 16); v2_sha256_update(&c2, rct, rctl);
        v2_sha256_final(&c2, tr2);
        v2_derive(ss, ssl, tr2, a, b, ks2); v2_mac16(a, tr2, t1b);
        printf("ecu2_req %d epoch_ok %d kc_ok %d ks_eq %d\n", rc, (int)(v2_be32(r) == epoch),
               v2_eq(t1b, r + V2_RX_LEN(&rx) - 16, 16), (int)!memcmp(ks, ks2, 32));
        v2_frame(fr, t2, 16, tag, 0); phex("RSP", fr, 64);
        return 0;
    }
    if (!strcmp(m, "rx") && argc == 4) {
        int tag = atoi(argv[2]); size_t ml = (size_t)atoi(argv[3]);
        size_t cap = V2_NFRAMES(ml) * V2_PAYLOAD + V2_PAYLOAD; uint8_t *b = malloc(cap); v2_rx_t rx;
        v2_rx_init(&rx, b, cap, tag, ml);
        char line[256]; int rc = 0;
        while (fgets(line, sizeof line, stdin)) {
            uint8_t *f; line[strcspn(line, "\r\n")] = 0;
            if (unhex(line, &f) != 64) { free(f); continue; }
            rc = v2_rx_push(&rx, f); free(f);
            if (rc == 1 || rc == -2) break;
        }
        if (rc == 1) phex("done", V2_RX_MSG(&rx), V2_RX_LEN(&rx));
        else if (rc == -2) printf("abort\n");
        else printf("incomplete\n");
        return 0;
    }
    fprintf(stderr, "uso: ver o cabeçalho\n");
    return 2;
}
