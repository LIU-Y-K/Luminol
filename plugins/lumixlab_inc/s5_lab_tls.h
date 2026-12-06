#ifndef S5_LAB_TLS_H
#define S5_LAB_TLS_H

/* ============================================================================
 * s5_lab_tls.h — Zero-Heap, Zero-FPU TLS 1.2 Server for LUMIX Lab Route C
 *
 * Cipher Suite : TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 (0xCCA8, RFC 7905)
 * Key Exchange : X25519 (named_curve 0x001D, RFC 7748)
 * Auth / Cert  : Self-signed RSA-2048 X.509 v3 (SAN IP:192.168.54.1),
 *                signed with rsa_pkcs1_sha256 (0x0401) via 1024-bit Mont CRT
 * Compatibility: Android Conscrypt/OkHttp (API 24+), iOS NSURLSession,
 *                OpenSSL 1.1/3.x, Python ssl, curl
 *
 * Stack Discipline: All multi-limb crypto & record scratch buffers live in
 * `LabTlsCtx` / `LabTlsConn` (single-threaded uiTSK) so every function stays
 * well below Luminol Gate 3's 1024 B stack limit.
 * ============================================================================ */

#include <stdint.h>
#include "s5_net_abi.h"
#include "s5_lab_cert.h"

#define LAB_TLS_RX_RAW_CAP   5120u  /* >= 5 + 4608 + 16 B */
#define LAB_TLS_TX_RAW_CAP   4096u  /* Exact 1:1 fit into 1 s5_net 4096 B IPC frame */
#define LAB_TLS_MAX_PT_TX    3840u  /* 3840 + 5 hdr + 16 tag = 3861 B <= 4096 B */
#define LAB_TLS_MAX_PT_DMA   16384u /* RFC 5246 max TLS 1.2 record plaintext for Plan B SEND_PHYS */

#define LAB_TLS_REC_CCS      20u
#define LAB_TLS_REC_ALERT    21u
#define LAB_TLS_REC_HS       22u
#define LAB_TLS_REC_APP      23u

#define LAB_TLS_ST_CLOSED    0u
#define LAB_TLS_ST_WAIT_CH   1u     /* Waiting for ClientHello */
#define LAB_TLS_ST_SEND_SH   2u     /* Flushing ServerHello..ServerHelloDone */
#define LAB_TLS_ST_WAIT_CKE  3u     /* Waiting for ClientKeyExchange */
#define LAB_TLS_ST_WAIT_CCS  4u     /* Waiting for ChangeCipherSpec */
#define LAB_TLS_ST_WAIT_FIN  5u     /* Waiting for encrypted client Finished */
#define LAB_TLS_ST_SEND_FIN  6u     /* Flushing server CCS + Finished */
#define LAB_TLS_ST_APP       7u     /* Established: Application Data */

/* ========================= Portable SHA-256 ============================== */

typedef struct {
    uint32_t h[8];
    uint32_t total_lo;
    uint32_t total_hi;
    uint8_t  buf[64];
    uint32_t buf_len;
} LabSha256;

static inline uint32_t ltls_rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}
static inline uint32_t ltls_rotl32(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32u - n));
}
static inline uint16_t ltls_rd16be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}
static inline uint32_t ltls_rd24be(const uint8_t *p) {
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
}
static inline uint32_t ltls_rd32be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static inline uint32_t ltls_rd32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline void ltls_wr16be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)(v & 0xFFu);
}
static inline void ltls_wr24be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 16) & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)(v & 0xFFu);
}
static inline void ltls_wr32be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu); p[3] = (uint8_t)(v & 0xFFu);
}
static inline void ltls_wr32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu); p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu); p[3] = (uint8_t)(v >> 24);
}
static inline void ltls_wr64be(uint8_t *p, uint64_t v) {
    ltls_wr32be(p, (uint32_t)(v >> 32));
    ltls_wr32be(p + 4, (uint32_t)(v & 0xFFFFFFFFu));
}

static void ltls_memcpy(void *dst, const void *src, uint32_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n--) *d++ = *s++;
}
static void ltls_memmove(void *dst, const void *src, uint32_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d < s) {
        while (n--) *d++ = *s++;
    } else if (d > s) {
        d += n; s += n;
        while (n--) *--d = *--s;
    }
}
static void ltls_memset(void *dst, uint8_t v, uint32_t n) {
    uint8_t *d = (uint8_t *)dst;
    while (n--) *d++ = v;
}

static const uint32_t k_ltls_sha256_k[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

/* Shared single-threaded crypto scratch (keeps every stack frame < 256 B!) */
typedef struct {
    uint32_t sha_w[64];
    int64_t  x_a[16], x_b[16], x_c[16], x_d[16], x_e[16], x_f[16], x_x[16];
    int64_t  x_t[32];
    uint32_t rsa_m[64];
    uint32_t rsa_a[32], rsa_b[32], rsa_e[32], rsa_m1[32], rsa_m2[32], rsa_h[32];
    uint32_t rsa_t[66];
    uint8_t  hs_buf[1600];  /* Builds ServerHello + Certificate + ServerKeyExchange + SHD */
    uint32_t hs_len;
} LabTlsScratch;

static LabTlsScratch s_ltls_sc;

static void ltls_sha256_compress(LabSha256 *c, const uint8_t blk[64]) {
    uint32_t *w = s_ltls_sc.sha_w;
    for (uint32_t i = 0u; i < 16u; ++i) w[i] = ltls_rd32be(blk + i * 4u);
    for (uint32_t i = 16u; i < 64u; ++i) {
        uint32_t s0 = ltls_rotr32(w[i - 15u], 7u) ^ ltls_rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
        uint32_t s1 = ltls_rotr32(w[i - 2u], 17u) ^ ltls_rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }
    uint32_t a = c->h[0], b = c->h[1], cc = c->h[2], d = c->h[3];
    uint32_t e = c->h[4], f = c->h[5], g = c->h[6], h = c->h[7];
    for (uint32_t i = 0u; i < 64u; ++i) {
        uint32_t S1 = ltls_rotr32(e, 6u) ^ ltls_rotr32(e, 11u) ^ ltls_rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + k_ltls_sha256_k[i] + w[i];
        uint32_t S0 = ltls_rotr32(a, 2u) ^ ltls_rotr32(a, 13u) ^ ltls_rotr32(a, 22u);
        uint32_t mj = (a & b) ^ (a & cc) ^ (b & cc);
        uint32_t t2 = S0 + mj;
        h = g; g = f; f = e; e = d + t1;
        d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
    c->h[4] += e; c->h[5] += f; c->h[6] += g;  c->h[7] += h;
}

static void ltls_sha256_init(LabSha256 *c) {
    c->h[0] = 0x6a09e667u; c->h[1] = 0xbb67ae85u; c->h[2] = 0x3c6ef372u; c->h[3] = 0xa54ff53au;
    c->h[4] = 0x510e527fu; c->h[5] = 0x9b05688cu; c->h[6] = 0x1f83d9abu; c->h[7] = 0x5be0cd19u;
    c->total_lo = 0u; c->total_hi = 0u; c->buf_len = 0u;
}

static void ltls_sha256_update(LabSha256 *c, const uint8_t *data, uint32_t len) {
    uint32_t prev = c->total_lo;
    c->total_lo += len;
    if (c->total_lo < prev) c->total_hi++;
    while (len > 0u) {
        if (c->buf_len == 0u && len >= 64u) {
            ltls_sha256_compress(c, data);
            data += 64u; len -= 64u;
        } else {
            uint32_t take = 64u - c->buf_len;
            if (take > len) take = len;
            ltls_memcpy(c->buf + c->buf_len, data, take);
            c->buf_len += take;
            data += take; len -= take;
            if (c->buf_len == 64u) {
                ltls_sha256_compress(c, c->buf);
                c->buf_len = 0u;
            }
        }
    }
}

static void ltls_sha256_final(const LabSha256 *orig, uint8_t out[32]) {
    LabSha256 c = *orig;
    uint64_t bits = (((uint64_t)c.total_hi << 32) | c.total_lo) << 3;
    uint8_t pad = 0x80u;
    ltls_sha256_update(&c, &pad, 1u);
    uint8_t zero = 0u;
    while (c.buf_len != 56u) ltls_sha256_update(&c, &zero, 1u);
    uint8_t lb[8];
    ltls_wr64be(lb, bits);
    ltls_sha256_update(&c, lb, 8u);
    for (uint32_t i = 0u; i < 8u; ++i) ltls_wr32be(out + i * 4u, c.h[i]);
}

static void ltls_hmac_sha256(const uint8_t *key, uint32_t klen,
                             const uint8_t *m1, uint32_t m1len,
                             const uint8_t *m2, uint32_t m2len,
                             uint8_t out[32]) {
    uint8_t kb[64];
    ltls_memset(kb, 0u, 64u);
    if (klen > 64u) {
        LabSha256 tk; ltls_sha256_init(&tk); ltls_sha256_update(&tk, key, klen); ltls_sha256_final(&tk, kb);
    } else {
        ltls_memcpy(kb, key, klen);
    }
    uint8_t pad[64];
    for (uint32_t i = 0u; i < 64u; ++i) pad[i] = (uint8_t)(kb[i] ^ 0x36u);
    LabSha256 c;
    ltls_sha256_init(&c);
    ltls_sha256_update(&c, pad, 64u);
    if (m1len) ltls_sha256_update(&c, m1, m1len);
    if (m2len) ltls_sha256_update(&c, m2, m2len);
    uint8_t inner[32];
    ltls_sha256_final(&c, inner);

    for (uint32_t i = 0u; i < 64u; ++i) pad[i] = (uint8_t)(kb[i] ^ 0x5Cu);
    ltls_sha256_init(&c);
    ltls_sha256_update(&c, pad, 64u);
    ltls_sha256_update(&c, inner, 32u);
    ltls_sha256_final(&c, out);
}

/* TLS 1.2 PRF_SHA256(secret, label, seed) -> out[out_len] */
static void ltls_prf_sha256(const uint8_t *sec, uint32_t slen,
                            const char *label,
                            const uint8_t *seed, uint32_t seed_len,
                            uint8_t *out, uint32_t out_len) {
    uint8_t lseed[96];
    uint32_t llen = 0u;
    while (label[llen] && llen < 32u) { lseed[llen] = (uint8_t)label[llen]; llen++; }
    if (llen + seed_len > sizeof(lseed)) return;
    ltls_memcpy(lseed + llen, seed, seed_len);
    uint32_t tot = llen + seed_len;

    uint8_t A[32];
    ltls_hmac_sha256(sec, slen, lseed, tot, 0, 0u, A); /* A(1) = HMAC(sec, label+seed) */
    uint32_t pos = 0u;
    while (pos < out_len) {
        uint8_t blk[32];
        ltls_hmac_sha256(sec, slen, A, 32u, lseed, tot, blk);
        uint32_t take = out_len - pos;
        if (take > 32u) take = 32u;
        ltls_memcpy(out + pos, blk, take);
        pos += take;
        if (pos < out_len) {
            uint8_t Anext[32];
            ltls_hmac_sha256(sec, slen, A, 32u, 0, 0u, Anext);
            ltls_memcpy(A, Anext, 32u);
        }
    }
}

/* ====================== ChaCha20-Poly1305 (RFC 8439/7905) ================ */

#define LTLS_QR(a, b, c, d) do { \
    a += b; d ^= a; d = ltls_rotl32(d, 16u); \
    c += d; b ^= c; b = ltls_rotl32(b, 12u); \
    a += b; d ^= a; d = ltls_rotl32(d, 8u);  \
    c += d; b ^= c; b = ltls_rotl32(b, 7u);  \
} while (0)

static void ltls_chacha20_block(const uint8_t key[32], uint32_t ctr, const uint8_t nonce[12], uint8_t out[64]) {
    uint32_t st[16], x[16];
    st[0] = 0x61707865u; st[1] = 0x3320646eu; st[2] = 0x79622d32u; st[3] = 0x6b206574u;
    for (uint32_t i = 0u; i < 8u; ++i) st[4u + i] = ltls_rd32le(key + i * 4u);
    st[12] = ctr;
    st[13] = ltls_rd32le(nonce + 0u);
    st[14] = ltls_rd32le(nonce + 4u);
    st[15] = ltls_rd32le(nonce + 8u);
    for (uint32_t i = 0u; i < 16u; ++i) x[i] = st[i];
    for (uint32_t r = 0u; r < 10u; ++r) {
        LTLS_QR(x[0], x[4], x[8],  x[12]);
        LTLS_QR(x[1], x[5], x[9],  x[13]);
        LTLS_QR(x[2], x[6], x[10], x[14]);
        LTLS_QR(x[3], x[7], x[11], x[15]);
        LTLS_QR(x[0], x[5], x[10], x[15]);
        LTLS_QR(x[1], x[6], x[11], x[12]);
        LTLS_QR(x[2], x[7], x[8],  x[13]);
        LTLS_QR(x[3], x[4], x[9],  x[14]);
    }
    for (uint32_t i = 0u; i < 16u; ++i) ltls_wr32le(out + i * 4u, x[i] + st[i]);
}

static void ltls_chacha20_xor(const uint8_t key[32], uint32_t ctr, const uint8_t nonce[12],
                              const uint8_t *in, uint8_t *out, uint32_t len) {
    uint32_t st[16];
    st[0] = 0x61707865u; st[1] = 0x3320646eu; st[2] = 0x79622d32u; st[3] = 0x6b206574u;
    for (uint32_t i = 0u; i < 8u; ++i) st[4u + i] = ltls_rd32le(key + i * 4u);
    st[12] = ctr;
    st[13] = ltls_rd32le(nonce + 0u);
    st[14] = ltls_rd32le(nonce + 4u);
    st[15] = ltls_rd32le(nonce + 8u);

    uint32_t off = 0u;
    while (off < len) {
        uint32_t x[16];
        for (uint32_t i = 0u; i < 16u; ++i) x[i] = st[i];
        for (uint32_t r = 0u; r < 10u; ++r) {
            LTLS_QR(x[0], x[4], x[8],  x[12]);
            LTLS_QR(x[1], x[5], x[9],  x[13]);
            LTLS_QR(x[2], x[6], x[10], x[14]);
            LTLS_QR(x[3], x[7], x[11], x[15]);
            LTLS_QR(x[0], x[5], x[10], x[15]);
            LTLS_QR(x[1], x[6], x[11], x[12]);
            LTLS_QR(x[2], x[7], x[8],  x[13]);
            LTLS_QR(x[3], x[4], x[9],  x[14]);
        }
        uint32_t rem = len - off;
        if (rem >= 64u) {
            const uint8_t *ip = in + off;
            uint8_t *op = out + off;
            for (uint32_t i = 0u; i < 16u; ++i)
                ltls_wr32le(op + i * 4u, ltls_rd32le(ip + i * 4u) ^ (x[i] + st[i]));
            off += 64u;
        } else {
            uint8_t ks[64];
            for (uint32_t i = 0u; i < 16u; ++i) ltls_wr32le(ks + i * 4u, x[i] + st[i]);
            for (uint32_t i = 0u; i < rem; ++i) out[off + i] = (uint8_t)(in[off + i] ^ ks[i]);
            off += rem;
        }
        st[12]++;
    }
}

typedef struct {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
    uint8_t  buf[16];
    uint32_t buf_len;
} LabPoly1305;

static void ltls_poly_init(LabPoly1305 *st, const uint8_t key[32]) {
    uint32_t t0 = ltls_rd32le(key + 0u)  & 0x0fffffffu;
    uint32_t t1 = ltls_rd32le(key + 4u)  & 0x0ffffffcu;
    uint32_t t2 = ltls_rd32le(key + 8u)  & 0x0ffffffcu;
    uint32_t t3 = ltls_rd32le(key + 12u) & 0x0ffffffcu;
    st->r[0] = t0 & 0x3ffffffu;
    st->r[1] = ((t0 >> 26) | (t1 << 6)) & 0x3ffffffu;
    st->r[2] = ((t1 >> 20) | (t2 << 12)) & 0x3ffffffu;
    st->r[3] = ((t2 >> 14) | (t3 << 18)) & 0x3ffffffu;
    st->r[4] = (t3 >> 8);
    st->h[0] = st->h[1] = st->h[2] = st->h[3] = st->h[4] = 0u;
    st->pad[0] = ltls_rd32le(key + 16u);
    st->pad[1] = ltls_rd32le(key + 20u);
    st->pad[2] = ltls_rd32le(key + 24u);
    st->pad[3] = ltls_rd32le(key + 28u);
    st->buf_len = 0u;
}

static void ltls_poly_block(LabPoly1305 *st, const uint8_t m[16], uint32_t hibit) {
    uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
    uint32_t s1 = r1 * 5u, s2 = r2 * 5u, s3 = r3 * 5u, s4 = r4 * 5u;
    uint32_t t0 = ltls_rd32le(m + 0u), t1 = ltls_rd32le(m + 4u);
    uint32_t t2 = ltls_rd32le(m + 8u), t3 = ltls_rd32le(m + 12u);
    uint32_t h0 = st->h[0] + (t0 & 0x3ffffffu);
    uint32_t h1 = st->h[1] + (((t0 >> 26) | (t1 << 6)) & 0x3ffffffu);
    uint32_t h2 = st->h[2] + (((t1 >> 20) | (t2 << 12)) & 0x3ffffffu);
    uint32_t h3 = st->h[3] + (((t2 >> 14) | (t3 << 18)) & 0x3ffffffu);
    uint32_t h4 = st->h[4] + ((t3 >> 8) | hibit);

    uint64_t d0 = (uint64_t)h0*r0 + (uint64_t)h1*s4 + (uint64_t)h2*s3 + (uint64_t)h3*s2 + (uint64_t)h4*s1;
    uint64_t d1 = (uint64_t)h0*r1 + (uint64_t)h1*r0 + (uint64_t)h2*s4 + (uint64_t)h3*s3 + (uint64_t)h4*s2;
    uint64_t d2 = (uint64_t)h0*r2 + (uint64_t)h1*r1 + (uint64_t)h2*r0 + (uint64_t)h3*s4 + (uint64_t)h4*s3;
    uint64_t d3 = (uint64_t)h0*r3 + (uint64_t)h1*r2 + (uint64_t)h2*r1 + (uint64_t)h3*r0 + (uint64_t)h4*s4;
    uint64_t d4 = (uint64_t)h0*r4 + (uint64_t)h1*r3 + (uint64_t)h2*r2 + (uint64_t)h3*r1 + (uint64_t)h4*r0;

    uint32_t c;
    c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffffu;
    d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffffu;
    d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffffu;
    d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffffu;
    d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffffu;
    h0 += c * 5u; c = h0 >> 26; h0 &= 0x3ffffffu; h1 += c;
    st->h[0] = h0; st->h[1] = h1; st->h[2] = h2; st->h[3] = h3; st->h[4] = h4;
}

static void ltls_poly_update(LabPoly1305 *st, const uint8_t *m, uint32_t len) {
    if (st->buf_len > 0u && len > 0u) {
        uint32_t take = 16u - st->buf_len;
        if (take > len) take = len;
        ltls_memcpy(st->buf + st->buf_len, m, take);
        st->buf_len += take; m += take; len -= take;
        if (st->buf_len == 16u) {
            ltls_poly_block(st, st->buf, (1u << 24));
            st->buf_len = 0u;
        }
    }
    if (len >= 16u) {
        uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
        uint32_t s1 = r1 * 5u, s2 = r2 * 5u, s3 = r3 * 5u, s4 = r4 * 5u;
        uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
        while (len >= 16u) {
            uint32_t t0 = ltls_rd32le(m + 0u), t1 = ltls_rd32le(m + 4u);
            uint32_t t2 = ltls_rd32le(m + 8u), t3 = ltls_rd32le(m + 12u);
            h0 += (t0 & 0x3ffffffu);
            h1 += (((t0 >> 26) | (t1 << 6)) & 0x3ffffffu);
            h2 += (((t1 >> 20) | (t2 << 12)) & 0x3ffffffu);
            h3 += (((t2 >> 14) | (t3 << 18)) & 0x3ffffffu);
            h4 += ((t3 >> 8) | (1u << 24));

            uint64_t d0 = (uint64_t)h0*r0 + (uint64_t)h1*s4 + (uint64_t)h2*s3 + (uint64_t)h3*s2 + (uint64_t)h4*s1;
            uint64_t d1 = (uint64_t)h0*r1 + (uint64_t)h1*r0 + (uint64_t)h2*s4 + (uint64_t)h3*s3 + (uint64_t)h4*s2;
            uint64_t d2 = (uint64_t)h0*r2 + (uint64_t)h1*r1 + (uint64_t)h2*r0 + (uint64_t)h3*s4 + (uint64_t)h4*s3;
            uint64_t d3 = (uint64_t)h0*r3 + (uint64_t)h1*r2 + (uint64_t)h2*r1 + (uint64_t)h3*r0 + (uint64_t)h4*s4;
            uint64_t d4 = (uint64_t)h0*r4 + (uint64_t)h1*r3 + (uint64_t)h2*r2 + (uint64_t)h3*r1 + (uint64_t)h4*r0;

            uint32_t c;
            c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffffu;
            d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffffu;
            d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffffu;
            d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffffu;
            d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffffu;
            h0 += c * 5u; c = h0 >> 26; h0 &= 0x3ffffffu; h1 += c;

            m += 16u; len -= 16u;
        }
        st->h[0] = h0; st->h[1] = h1; st->h[2] = h2; st->h[3] = h3; st->h[4] = h4;
    }
    if (len > 0u) {
        ltls_memcpy(st->buf, m, len);
        st->buf_len = len;
    }
}

static void ltls_poly_pad16(LabPoly1305 *st) {
    if (st->buf_len > 0u) {
        uint8_t z[16];
        ltls_memset(z, 0u, 16u);
        ltls_poly_update(st, z, 16u - st->buf_len);
    }
}

static void ltls_poly_finish(LabPoly1305 *st, uint8_t tag[16]) {
    if (st->buf_len > 0u) {
        st->buf[st->buf_len] = 1u;
        for (uint32_t i = st->buf_len + 1u; i < 16u; ++i) st->buf[i] = 0u;
        ltls_poly_block(st, st->buf, 0u);
    }
    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
    uint32_t c;
    c = h1 >> 26; h1 &= 0x3ffffffu; h2 += c;
    c = h2 >> 26; h2 &= 0x3ffffffu; h3 += c;
    c = h3 >> 26; h3 &= 0x3ffffffu; h4 += c;
    c = h4 >> 26; h4 &= 0x3ffffffu; h0 += c * 5u;
    c = h0 >> 26; h0 &= 0x3ffffffu; h1 += c;

    uint32_t g0 = h0 + 5u; c = g0 >> 26; g0 &= 0x3ffffffu;
    uint32_t g1 = h1 + c;  c = g1 >> 26; g1 &= 0x3ffffffu;
    uint32_t g2 = h2 + c;  c = g2 >> 26; g2 &= 0x3ffffffu;
    uint32_t g3 = h3 + c;  c = g3 >> 26; g3 &= 0x3ffffffu;
    uint32_t g4 = h4 + c - (1u << 26);
    uint32_t mask = (g4 >> 31) - 1u;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0; h1 = (h1 & mask) | g1; h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3; h4 = (h4 & mask) | g4;

    uint64_t f;
    uint32_t w0 = (h0) | (h1 << 26);
    uint32_t w1 = (h1 >> 6) | (h2 << 20);
    uint32_t w2 = (h2 >> 12) | (h3 << 14);
    uint32_t w3 = (h3 >> 18) | (h4 << 8);
    f = (uint64_t)w0 + st->pad[0];                  w0 = (uint32_t)f;
    f = (uint64_t)w1 + st->pad[1] + (f >> 32);      w1 = (uint32_t)f;
    f = (uint64_t)w2 + st->pad[2] + (f >> 32);      w2 = (uint32_t)f;
    f = (uint64_t)w3 + st->pad[3] + (f >> 32);      w3 = (uint32_t)f;
    ltls_wr32le(tag + 0u, w0); ltls_wr32le(tag + 4u, w1);
    ltls_wr32le(tag + 8u, w2); ltls_wr32le(tag + 12u, w3);
}

/* RFC 7905 nonce = iv[12] XOR (0x00000000 || seq_be64) */
static void ltls_make_nonce(const uint8_t iv[12], uint64_t seq, uint8_t out[12]) {
    ltls_memcpy(out, iv, 12u);
    uint8_t sb[8];
    ltls_wr64be(sb, seq);
    for (uint32_t i = 0u; i < 8u; ++i) out[4u + i] ^= sb[i];
}

static void ltls_aead_tag(const uint8_t key[32], const uint8_t nonce[12],
                          const uint8_t aad[13], const uint8_t *ct, uint32_t ct_len,
                          uint8_t tag[16]) {
    uint8_t otk[64];
    ltls_chacha20_block(key, 0u, nonce, otk);
    LabPoly1305 p;
    ltls_poly_init(&p, otk);
    ltls_poly_update(&p, aad, 13u);
    ltls_poly_pad16(&p);
    ltls_poly_update(&p, ct, ct_len);
    ltls_poly_pad16(&p);
    uint8_t lens[16];
    ltls_wr32le(lens + 0u, 13u);     ltls_wr32le(lens + 4u, 0u);
    ltls_wr32le(lens + 8u, ct_len);  ltls_wr32le(lens + 12u, 0u);
    ltls_poly_update(&p, lens, 16u);
    ltls_poly_finish(&p, tag);
}

/* =========================== X25519 (RFC 7748) =========================== */

static void ltls_gf_car(int64_t o[16]) {
    for (int i = 0; i < 16; ++i) {
        o[i] += (1LL << 16);
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= (int64_t)((uint64_t)c << 16);
    }
}

static void ltls_gf_sel(int64_t p[16], int64_t q[16], int b) {
    int64_t c = ~(b - 1);
    for (int i = 0; i < 16; ++i) {
        int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t; q[i] ^= t;
    }
}

static void ltls_gf_add(int64_t o[16], const int64_t a[16], const int64_t b[16]) {
    for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i];
}
static void ltls_gf_sub(int64_t o[16], const int64_t a[16], const int64_t b[16]) {
    for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i];
}
static void ltls_gf_mul(int64_t o[16], const int64_t a[16], const int64_t b[16]) {
    int64_t *t = s_ltls_sc.x_t;
    for (int i = 0; i < 31; ++i) t[i] = 0;
    for (int i = 0; i < 16; ++i)
        for (int j = 0; j < 16; ++j)
            t[i + j] += a[i] * b[j];
    for (int i = 0; i < 15; ++i) t[i] += 38 * t[i + 16];
    for (int i = 0; i < 16; ++i) o[i] = t[i];
    ltls_gf_car(o);
    ltls_gf_car(o);
}

static void ltls_gf_inv(int64_t o[16], const int64_t i_in[16]) {
    int64_t *c = s_ltls_sc.x_e;
    for (int i = 0; i < 16; ++i) c[i] = i_in[i];
    for (int a = 253; a >= 0; --a) {
        ltls_gf_mul(c, c, c);
        if (a != 2 && a != 4) ltls_gf_mul(c, c, i_in);
    }
    for (int i = 0; i < 16; ++i) o[i] = c[i];
}

static void ltls_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]) {
    uint8_t z[32];
    ltls_memcpy(z, scalar, 32u);
    z[0] &= 248u;
    z[31] = (uint8_t)((z[31] & 127u) | 64u);

    int64_t *a = s_ltls_sc.x_a, *b = s_ltls_sc.x_b, *c = s_ltls_sc.x_c;
    int64_t *d = s_ltls_sc.x_d, *e = s_ltls_sc.x_e, *f = s_ltls_sc.x_f, *x = s_ltls_sc.x_x;
    static const int64_t k_121665[16] = { 0xdb41, 1, 0,0,0,0,0,0,0,0,0,0,0,0,0,0 };

    for (int i = 0; i < 16; ++i) {
        x[i] = (int64_t)point[2 * i] + ((int64_t)point[2 * i + 1] << 8);
        a[i] = 0; b[i] = x[i]; c[i] = 0; d[i] = 0;
    }
    x[15] &= 0x7FFF;
    b[15] &= 0x7FFF;
    a[0] = 1; d[0] = 1;

    for (int i = 254; i >= 0; --i) {
        int r = (z[i >> 3] >> (i & 7)) & 1;
        ltls_gf_sel(a, b, r);
        ltls_gf_sel(c, d, r);
        ltls_gf_add(e, a, c);
        ltls_gf_sub(a, a, c);
        ltls_gf_add(c, b, d);
        ltls_gf_sub(b, b, d);
        ltls_gf_mul(d, e, e);
        ltls_gf_mul(f, a, a);
        ltls_gf_mul(a, c, a);
        ltls_gf_mul(c, b, e);
        ltls_gf_add(e, a, c);
        ltls_gf_sub(a, a, c);
        ltls_gf_mul(b, a, a);
        ltls_gf_sub(c, d, f);
        ltls_gf_mul(a, c, k_121665);
        ltls_gf_add(a, a, d);
        ltls_gf_mul(c, c, a);
        ltls_gf_mul(a, d, f);
        ltls_gf_mul(d, b, x);
        ltls_gf_mul(b, e, e);
        ltls_gf_sel(a, b, r);
        ltls_gf_sel(c, d, r);
    }
    ltls_gf_inv(c, c);
    ltls_gf_mul(a, a, c);

    /* Pack to canonical 32 bytes (TweetNaCl pack25519) */
    ltls_gf_car(a); ltls_gf_car(a); ltls_gf_car(a);
    for (int j = 0; j < 2; ++j) {
        b[0] = a[0] - 0xffed;
        for (int i = 1; i < 15; ++i) {
            b[i] = a[i] - 0xffff - ((b[i - 1] >> 16) & 1);
            b[i - 1] &= 0xffff;
        }
        b[15] = a[15] - 0x7fff - ((b[14] >> 16) & 1);
        int carry = (int)((b[15] >> 16) & 1);
        b[14] &= 0xffff;
        ltls_gf_sel(a, b, 1 - carry);
    }
    for (int i = 0; i < 16; ++i) {
        out[2 * i]     = (uint8_t)(a[i] & 0xff);
        out[2 * i + 1] = (uint8_t)((a[i] >> 8) & 0xff);
    }
}

/* ================== RSA-2048 CRT Sign (1024-bit Montgomery) ============== */

/* Compare 32-limb (1024-bit) unsigned integers a >= b */
static int ltls_bn_ge(const uint32_t a[32], const uint32_t b[32]) {
    for (int i = 31; i >= 0; --i) {
        if (a[i] != b[i]) return (a[i] > b[i]) ? 1 : 0;
    }
    return 1;
}

static void ltls_bn_sub(uint32_t r[32], const uint32_t a[32], const uint32_t b[32]) {
    uint64_t brw = 0u;
    for (uint32_t i = 0u; i < 32u; ++i) {
        uint64_t d = (uint64_t)a[i] - (uint64_t)b[i] - brw;
        r[i] = (uint32_t)d;
        brw = (d >> 63) & 1u;
    }
}

/* Montgomery multiplication: out = a * b * R^{-1} mod n (all 32 limbs = 1024-bit) */
static void ltls_mont_mul(uint32_t out[32], const uint32_t a[32], const uint32_t b[32],
                          const uint32_t n[32], uint32_t n0inv) {
    uint32_t *t = s_ltls_sc.rsa_t;
    for (uint32_t i = 0u; i < 34u; ++i) t[i] = 0u;

    for (uint32_t i = 0u; i < 32u; ++i) {
        uint64_t carry = 0u;
        uint32_t ai = a[i];
        for (uint32_t j = 0u; j < 32u; ++j) {
            uint64_t prod = (uint64_t)ai * b[j] + t[j] + carry;
            t[j] = (uint32_t)prod;
            carry = prod >> 32;
        }
        uint64_t s = (uint64_t)t[32] + carry;
        t[32] = (uint32_t)s;
        t[33] = (uint32_t)(s >> 32);

        uint32_t u = t[0] * n0inv;
        carry = ((uint64_t)u * n[0] + t[0]) >> 32;
        for (uint32_t j = 1u; j < 32u; ++j) {
            uint64_t prod = (uint64_t)u * n[j] + t[j] + carry;
            t[j - 1u] = (uint32_t)prod;
            carry = prod >> 32;
        }
        s = (uint64_t)t[32] + carry;
        t[31] = (uint32_t)s;
        t[32] = t[33] + (uint32_t)(s >> 32);
    }

    if (t[32] || ltls_bn_ge(t, n)) ltls_bn_sub(out, t, n);
    else for (uint32_t i = 0u; i < 32u; ++i) out[i] = t[i];
}

/* Reduce 64-limb (2048-bit) big-endian msg mod 32-limb n -> out[32] */
static void ltls_bn_mod64(uint32_t out[32], const uint32_t msg[64], const uint32_t n[32]) {
    for (uint32_t i = 0u; i < 32u; ++i) out[i] = 0u;
    for (int bit = 2047; bit >= 0; --bit) {
        uint32_t carry = (msg[bit >> 5] >> (bit & 31)) & 1u;
        for (uint32_t i = 0u; i < 32u; ++i) {
            uint32_t nxt = out[i] >> 31;
            out[i] = (out[i] << 1) | carry;
            carry = nxt;
        }
        if (carry || ltls_bn_ge(out, n)) ltls_bn_sub(out, out, n);
    }
}

/* Modular exponentiation: out = base^exp mod n (1024-bit Montgomery) */
static void ltls_mont_pow(uint32_t out[32], const uint32_t base[32], const uint32_t exp[32],
                          const uint32_t n[32], const uint32_t r2[32], uint32_t n0inv) {
    uint32_t *a = s_ltls_sc.rsa_a;
    uint32_t *b = s_ltls_sc.rsa_b;
    uint32_t one[32];
    for (uint32_t i = 0u; i < 32u; ++i) one[i] = 0u;
    one[0] = 1u;

    ltls_mont_mul(b, base, r2, n, n0inv); /* b = base * R mod n */
    ltls_mont_mul(a, one,  r2, n, n0inv); /* a = 1 * R mod n */

    for (int bit = 1023; bit >= 0; --bit) {
        ltls_mont_mul(a, a, a, n, n0inv);
        if ((exp[bit >> 5] >> (bit & 31)) & 1u)
            ltls_mont_mul(a, a, b, n, n0inv);
    }
    ltls_mont_mul(out, a, one, n, n0inv); /* convert out of Montgomery domain */
}

/* RSA-2048 PKCS#1 v1.5 SHA-256 signature (RFC 3447 §8.2) -> sig_be[256] */
static void ltls_rsa2048_sign_sha256(const uint8_t digest[32], uint8_t sig_be[256]) {
    /* DigestInfo prefix for SHA-256 (19 bytes) */
    static const uint8_t k_di[19] = {
        0x30u,0x31u,0x30u,0x0du,0x06u,0x09u,0x60u,0x86u,0x48u,0x01u,
        0x65u,0x03u,0x04u,0x02u,0x01u,0x05u,0x00u,0x04u,0x20u
    };
    /* Build 256-byte EM = 0x00 0x01 0xFF*202 0x00 || DigestInfo(19) || digest(32) */
    uint8_t *em = sig_be;
    em[0] = 0x00u; em[1] = 0x01u;
    for (uint32_t i = 2u; i < 204u; ++i) em[i] = 0xFFu;
    em[204] = 0x00u;
    ltls_memcpy(em + 205u, k_di, 19u);
    ltls_memcpy(em + 224u, digest, 32u);

    /* Load big-endian EM into 64 little-endian u32 limbs */
    uint32_t *m = s_ltls_sc.rsa_m;
    for (uint32_t i = 0u; i < 64u; ++i)
        m[i] = ltls_rd32be(em + (63u - i) * 4u);

    /* m1 = (m mod p)^dP mod p; m2 = (m mod q)^dQ mod q */
    uint32_t *e = s_ltls_sc.rsa_e;
    uint32_t *m1 = s_ltls_sc.rsa_m1;
    uint32_t *m2 = s_ltls_sc.rsa_m2;
    uint32_t *h  = s_ltls_sc.rsa_h;

    ltls_bn_mod64(e, m, k_lab_rsa_p);
    ltls_mont_pow(m1, e, k_lab_rsa_dp, k_lab_rsa_p, k_lab_rsa_p_r2, LAB_RSA_P_N0INV);

    ltls_bn_mod64(e, m, k_lab_rsa_q);
    ltls_mont_pow(m2, e, k_lab_rsa_dq, k_lab_rsa_q, k_lab_rsa_q_r2, LAB_RSA_Q_N0INV);

    /* diff = (m1 - (m2 mod p)) mod p */
    uint32_t m2p[32];
    if (ltls_bn_ge(m2, k_lab_rsa_p)) ltls_bn_sub(m2p, m2, k_lab_rsa_p);
    else for (uint32_t i = 0u; i < 32u; ++i) m2p[i] = m2[i];

    if (ltls_bn_ge(m1, m2p)) {
        ltls_bn_sub(e, m1, m2p);
    } else {
        /* e = m1 + p - m2p */
        uint64_t carry = 0u;
        for (uint32_t i = 0u; i < 32u; ++i) {
            uint64_t s = (uint64_t)m1[i] + k_lab_rsa_p[i] + carry;
            e[i] = (uint32_t)s;
            carry = s >> 32;
        }
        ltls_bn_sub(e, e, m2p);
    }

    /* h = (qInv * diff) mod p using Montgomery: mont_mul(mont_mul(qInv, diff), R^2) */
    ltls_mont_mul(h, k_lab_rsa_qinv, e, k_lab_rsa_p, LAB_RSA_P_N0INV);
    ltls_mont_mul(h, h, k_lab_rsa_p_r2, k_lab_rsa_p, LAB_RSA_P_N0INV);

    /* sig = m2 + h * q (2048-bit = 64 limbs) */
    for (uint32_t i = 0u; i < 64u; ++i) m[i] = (i < 32u) ? m2[i] : 0u;
    for (uint32_t i = 0u; i < 32u; ++i) {
        uint64_t carry = 0u;
        uint32_t hi = h[i];
        for (uint32_t j = 0u; j < 32u; ++j) {
            uint64_t prod = (uint64_t)hi * k_lab_rsa_q[j] + m[i + j] + carry;
            m[i + j] = (uint32_t)prod;
            carry = prod >> 32;
        }
        for (uint32_t k = i + 32u; carry && k < 64u; ++k) {
            uint64_t s = (uint64_t)m[k] + carry;
            m[k] = (uint32_t)s;
            carry = s >> 32;
        }
    }

    for (uint32_t i = 0u; i < 64u; ++i)
        ltls_wr32be(sig_be + (63u - i) * 4u, m[i]);
}

/* =========================== TLS 1.2 Connection ========================== */

typedef int (*lab_tls_raw_tx_fn)(void *ctx, int32_t conn_id, const void *data, uint32_t len);
typedef void (*lab_tls_app_rx_fn)(void *ctx, int32_t slot, const uint8_t *pt, uint32_t len);

typedef struct {
    uint8_t   state;
    uint8_t   has_reneg_ext;
    uint8_t   tx_pending;     /* 1 = tx_raw has unsent bytes */
    uint8_t   pad0;
    int32_t   conn_id;

    /* Handshake transcript & secrets */
    LabSha256 hs_hash;
    uint8_t   cli_rand[32];
    uint8_t   srv_rand[32];
    uint8_t   srv_priv[32];
    uint8_t   master_sec[48];
    uint8_t   cli_key[32];
    uint8_t   srv_key[32];
    uint8_t   cli_iv[12];
    uint8_t   srv_iv[12];
    uint64_t  cli_seq;
    uint64_t  srv_seq;

    /* Raw TCP buffers */
    uint8_t   rx_raw[LAB_TLS_RX_RAW_CAP];
    uint32_t  rx_raw_len;
    uint8_t   tx_raw[LAB_TLS_TX_RAW_CAP];
    uint32_t  tx_raw_off;
    uint32_t  tx_raw_len;
} LabTlsConn;

static void lab_tls_conn_reset(LabTlsConn *c, int32_t conn_id) {
    ltls_memset(c, 0u, (uint32_t)sizeof(*c));
    c->conn_id = conn_id;
    c->state   = (conn_id >= 0) ? LAB_TLS_ST_WAIT_CH : LAB_TLS_ST_CLOSED;
    ltls_sha256_init(&c->hs_hash);
}

/* Flush pending raw TCP bytes; returns 0=all flushed, 1=would-block, -1=fatal */
static int lab_tls_flush(LabTlsConn *c, lab_tls_raw_tx_fn raw_tx, void *tx_ctx) {
    while (c->tx_raw_off < c->tx_raw_len) {
        uint32_t rem = c->tx_raw_len - c->tx_raw_off;
        int rc = raw_tx(tx_ctx, c->conn_id, c->tx_raw + c->tx_raw_off, rem);
        if (rc > 0) {
            c->tx_raw_off += (uint32_t)rc;
        } else if (rc == -3) {
            c->tx_pending = 1u;
            return 1;
        } else {
            c->state = LAB_TLS_ST_CLOSED;
            return -1;
        }
    }
    c->tx_raw_off = 0u;
    c->tx_raw_len = 0u;
    c->tx_pending = 0u;
    return 0;
}

/* Queue raw bytes into tx_raw & try to flush; caller must ensure !tx_pending */
static int lab_tls_send_raw(LabTlsConn *c, const uint8_t *buf, uint32_t len,
                            lab_tls_raw_tx_fn raw_tx, void *tx_ctx) {
    if (len > LAB_TLS_TX_RAW_CAP || c->tx_raw_len > 0u) return -1;
    ltls_memcpy(c->tx_raw, buf, len);
    c->tx_raw_off = 0u;
    c->tx_raw_len = len;
    return lab_tls_flush(c, raw_tx, tx_ctx);
}

/* Encrypt one TLS 1.2 record (up to LAB_TLS_MAX_PT_DMA = 16384 B plaintext) directly
 * into caller's DMA buffer `dst` (must hold 5 + pt_len + 16 B). Returns encoded length or 0. */
static uint32_t lab_tls_encrypt_rec_to(LabTlsConn *c, uint8_t rtype,
                                       const uint8_t *pt, uint32_t pt_len, uint8_t *dst) {
    if (!c || !dst || pt_len > LAB_TLS_MAX_PT_DMA) return 0u;

    uint8_t nonce[12];
    ltls_make_nonce(c->srv_iv, c->srv_seq, nonce);

    uint8_t aad[13];
    ltls_wr64be(aad + 0u, c->srv_seq);
    aad[8] = rtype;
    aad[9] = 0x03u; aad[10] = 0x03u;
    ltls_wr16be(aad + 11u, (uint16_t)pt_len);

    dst[0] = rtype;
    dst[1] = 0x03u; dst[2] = 0x03u;
    ltls_wr16be(dst + 3u, (uint16_t)(pt_len + 16u));

    if (pt_len > 0u)
        ltls_chacha20_xor(c->srv_key, 1u, nonce, pt, dst + 5u, pt_len);
    ltls_aead_tag(c->srv_key, nonce, aad, dst + 5u, pt_len, dst + 5u + pt_len);

    c->srv_seq++;
    return 5u + pt_len + 16u;
}

/* Encrypt & send one TLS 1.2 record (<= LAB_TLS_MAX_PT_TX plaintext bytes).
 * Returns 0=sent, 1=queued/backpressure (flush before next send), -1=error. */
static int lab_tls_send_enc(LabTlsConn *c, uint8_t rtype, const uint8_t *pt, uint32_t pt_len,
                            lab_tls_raw_tx_fn raw_tx, void *tx_ctx) {
    if (c->tx_pending) {
        int fr = lab_tls_flush(c, raw_tx, tx_ctx);
        if (fr != 0) return fr;
    }
    if (pt_len > LAB_TLS_MAX_PT_TX) return -1;

    uint32_t enc_len = lab_tls_encrypt_rec_to(c, rtype, pt, pt_len, c->tx_raw);
    if (enc_len == 0u) return -1;
    c->tx_raw_off = 0u;
    c->tx_raw_len = enc_len;
    return lab_tls_flush(c, raw_tx, tx_ctx);
}

/* SHA-256 DRBG seeded from CPU3 Linux /dev/urandom (S5NetShmHdr.entropy),
 * per-body eep_adj, RTOS 1ms systick, and peer ClientHello random */
static uint8_t  s_ltls_rng_pool[32];
static uint32_t s_ltls_rng_ctr = 0u;

static void ltls_rng_mix(const void *data, uint32_t len) {
    LabSha256 c;
    ltls_sha256_init(&c);
    ltls_sha256_update(&c, s_ltls_rng_pool, sizeof(s_ltls_rng_pool));
    if (data && len > 0u) ltls_sha256_update(&c, (const uint8_t *)data, len);
    uint8_t ctr_b[4];
    s_ltls_rng_ctr++;
    ltls_wr32be(ctr_b, s_ltls_rng_ctr);
    ltls_sha256_update(&c, ctr_b, 4u);
    ltls_sha256_final(&c, s_ltls_rng_pool);
}

static void ltls_rand_bytes(uint8_t *out, uint32_t len, uint32_t salt) {
    uint8_t mix[8];
#ifndef S5_HOST_TEST
    /* Pull fresh Linux /dev/urandom entropy from s5_net SHM + 1ms RTOS systick */
    const volatile S5NetShmHdr *hdr = (const volatile S5NetShmHdr *)(uintptr_t)S5_NET_SHM_PHYS_ADDR;
    if (hdr->magic == S5_NET_SHM_MAGIC) {
        uint8_t ent[32];
        for (uint32_t i = 0u; i < 32u; ++i) ent[i] = hdr->entropy[i];
        ltls_rng_mix(ent, sizeof(ent));
    }
    uint32_t now_ms = *(const volatile uint32_t *)(uintptr_t)0x08AB6394u;
    ltls_wr32be(mix + 0u, now_ms);
#else
    ltls_wr32be(mix + 0u, s_ltls_rng_ctr ^ 0x5A3C96E1u);
#endif
    ltls_wr32be(mix + 4u, salt);
    ltls_rng_mix(mix, sizeof(mix));

    LabSha256 c;
    uint32_t pos = 0u;
    while (pos < len) {
        s_ltls_rng_ctr++;
        uint8_t blk[36];
        ltls_memcpy(blk, s_ltls_rng_pool, 32u);
        ltls_wr32be(blk + 32u, s_ltls_rng_ctr);
        ltls_sha256_init(&c);
        ltls_sha256_update(&c, blk, sizeof(blk));
        uint8_t d[32];
        ltls_sha256_final(&c, d);
        uint32_t take = len - pos;
        if (take > 32u) take = 32u;
        ltls_memcpy(out + pos, d, take);
        pos += take;
    }
    /* Forward secrecy: ratchet pool after output */
    ltls_rng_mix(mix, sizeof(mix));
}

/* Parse ClientHello & build ServerHello + Certificate + ServerKeyExchange + ServerHelloDone */
__attribute__((noinline))
static int lab_tls_handle_client_hello(LabTlsConn *c, const uint8_t *hs, uint32_t hs_len,
                                       uint32_t salt, lab_tls_raw_tx_fn raw_tx, void *tx_ctx) {
    if (hs_len < 42u || hs[0] != 0x01u) return -1;
    uint32_t body_len = ltls_rd24be(hs + 1u);
    if (4u + body_len > hs_len || body_len < 38u) return -1;

    ltls_sha256_update(&c->hs_hash, hs, 4u + body_len);

    const uint8_t *p = hs + 4u;
    const uint8_t *end = p + body_len;
    p += 2u; /* client_version */
    ltls_memcpy(c->cli_rand, p, 32u);
    p += 32u;

    if (p >= end) return -1;
    uint32_t sid_len = *p++;
    if (p + sid_len + 2u > end) return -1;
    p += sid_len;

    uint32_t cs_len = ltls_rd16be(p); p += 2u;
    if (p + cs_len + 1u > end) return -1;
    int has_cca8 = 0;
    c->has_reneg_ext = 0u;
    for (uint32_t i = 0u; i + 1u < cs_len; i += 2u) {
        uint16_t cs = ltls_rd16be(p + i);
        if (cs == 0xCCA8u) has_cca8 = 1;
        if (cs == 0x00FFu) c->has_reneg_ext = 1u; /* TLS_EMPTY_RENEGOTIATION_INFO_SCSV */
    }
    if (!has_cca8) return -1;
    p += cs_len;

    uint32_t comp_len = *p++;
    if (p + comp_len > end) return -1;
    p += comp_len;

    if (p + 2u <= end) {
        uint32_t ext_len = ltls_rd16be(p); p += 2u;
        const uint8_t *eend = (p + ext_len <= end) ? (p + ext_len) : end;
        while (p + 4u <= eend) {
            uint16_t et = ltls_rd16be(p);
            uint16_t el = ltls_rd16be(p + 2u);
            p += 4u;
            if (p + el > eend) break;
            if (et == 0xFF01u) c->has_reneg_ext = 1u;
            p += el;
        }
    }

    /* Mix peer ClientHello random into DRBG before deriving server_random & X25519 keypair */
    ltls_rng_mix(c->cli_rand, 32u);
    /* Generate server_random (avoid RFC 8446 downgrade sentinel in last 8B!) & X25519 keypair */
    ltls_rand_bytes(c->srv_rand, 32u, salt);
    c->srv_rand[24] = 0x53u; c->srv_rand[25] = 0x35u; /* 'S','5' != "DOWNGRD" */
    ltls_rand_bytes(c->srv_priv, 32u, salt ^ 0x13579BDFu);
    static const uint8_t k_x25519_base[32] = { 9u };
    uint8_t srv_pub[32];
    ltls_x25519(srv_pub, c->srv_priv, k_x25519_base);

    /* Build ServerHello + Certificate + ServerKeyExchange + ServerHelloDone into s_ltls_sc.hs_buf
     * wrapped in a single TLS 1.2 handshake record (compile-time verified <= sizeof(hs_buf)!) */
    _Static_assert(5u + 56u + 10u + LAB_TLS_CERT_LEN + 300u + 4u <= sizeof(s_ltls_sc.hs_buf),
                   "s_ltls_sc.hs_buf too small for TLS ServerHello flight");
    uint8_t *out = s_ltls_sc.hs_buf;
    uint32_t pos = 5u; /* Reserve 5-byte TLS record header */

    /* 1. ServerHello (type=0x02) */
    uint32_t sh_off = pos;
    uint32_t sh_body = 38u + (c->has_reneg_ext ? 7u : 0u);
    out[pos++] = 0x02u;
    ltls_wr24be(out + pos, sh_body); pos += 3u;
    out[pos++] = 0x03u; out[pos++] = 0x03u; /* TLS 1.2 */
    ltls_memcpy(out + pos, c->srv_rand, 32u); pos += 32u;
    out[pos++] = 0u;                        /* session_id_len = 0 */
    ltls_wr16be(out + pos, 0xCCA8u); pos += 2u; /* TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 */
    out[pos++] = 0u;                        /* compression = null */
    if (c->has_reneg_ext) {
        ltls_wr16be(out + pos, 5u);      pos += 2u; /* extensions_len = 5 */
        ltls_wr16be(out + pos, 0xFF01u); pos += 2u; /* renegotiation_info */
        ltls_wr16be(out + pos, 1u);      pos += 2u;
        out[pos++] = 0u;
    }
    ltls_sha256_update(&c->hs_hash, out + sh_off, pos - sh_off);

    /* 2. Certificate (type=0x0B) */
    uint32_t cert_off = pos;
    uint32_t cert_list_len = 3u + LAB_TLS_CERT_LEN;
    uint32_t cert_body_len = 3u + cert_list_len;
    out[pos++] = 0x0Bu;
    ltls_wr24be(out + pos, cert_body_len); pos += 3u;
    ltls_wr24be(out + pos, cert_list_len); pos += 3u;
    ltls_wr24be(out + pos, LAB_TLS_CERT_LEN); pos += 3u;
    ltls_memcpy(out + pos, k_lab_tls_cert_der, LAB_TLS_CERT_LEN);
    pos += LAB_TLS_CERT_LEN;
    ltls_sha256_update(&c->hs_hash, out + cert_off, pos - cert_off);

    /* 3. ServerKeyExchange (type=0x0C): ec_params(36B) + sig_alg(2B) + sig_len(2B) + sig(256B) */
    uint32_t ske_off = pos;
    uint8_t ec_params[36];
    ec_params[0] = 0x03u;        /* named_curve */
    ec_params[1] = 0x00u; ec_params[2] = 0x1Du; /* x25519 */
    ec_params[3] = 32u;
    ltls_memcpy(ec_params + 4u, srv_pub, 32u);

    LabSha256 sig_h;
    ltls_sha256_init(&sig_h);
    ltls_sha256_update(&sig_h, c->cli_rand, 32u);
    ltls_sha256_update(&sig_h, c->srv_rand, 32u);
    ltls_sha256_update(&sig_h, ec_params, 36u);
    uint8_t sig_dig[32];
    ltls_sha256_final(&sig_h, sig_dig);

    out[pos++] = 0x0Cu;
    ltls_wr24be(out + pos, 36u + 4u + 256u); pos += 3u;
    ltls_memcpy(out + pos, ec_params, 36u); pos += 36u;
    out[pos++] = 0x04u; out[pos++] = 0x01u; /* sha256 + rsa */
    ltls_wr16be(out + pos, 256u); pos += 2u;
    ltls_rsa2048_sign_sha256(sig_dig, out + pos);
    pos += 256u;
    ltls_sha256_update(&c->hs_hash, out + ske_off, pos - ske_off);

    /* 4. ServerHelloDone (type=0x0E) */
    uint32_t shd_off = pos;
    out[pos++] = 0x0Eu;
    out[pos++] = 0u; out[pos++] = 0u; out[pos++] = 0u;
    ltls_sha256_update(&c->hs_hash, out + shd_off, 4u);

    /* Fill outer TLS record header */
    out[0] = LAB_TLS_REC_HS;
    out[1] = 0x03u; out[2] = 0x03u;
    ltls_wr16be(out + 3u, (uint16_t)(pos - 5u));

    int sr = lab_tls_send_raw(c, out, pos, raw_tx, tx_ctx);
    if (sr < 0) return -1;
    c->state = (sr == 1) ? LAB_TLS_ST_SEND_SH : LAB_TLS_ST_WAIT_CKE;
    return 0;
}

__attribute__((noinline))
static int lab_tls_handle_cke(LabTlsConn *c, const uint8_t *hs, uint32_t hs_len) {
    if (hs_len < 37u || hs[0] != 0x10u) return -1;
    uint32_t body_len = ltls_rd24be(hs + 1u);
    if (4u + body_len > hs_len || body_len < 33u || hs[4] != 32u) return -1;

    ltls_sha256_update(&c->hs_hash, hs, 4u + body_len);

    uint8_t pms[32];
    ltls_x25519(pms, c->srv_priv, hs + 5u);
    /* RFC 7748 Section 6.1: reject low-order points yielding all-zero shared secret */
    uint8_t pms_or = 0u;
    for (uint32_t i = 0u; i < 32u; ++i) pms_or |= pms[i];
    if (pms_or == 0u) return -1;

    /* master_secret = PRF(pms, "master secret", cli_rand || srv_rand) */
    uint8_t seed[64];
    ltls_memcpy(seed + 0u,  c->cli_rand, 32u);
    ltls_memcpy(seed + 32u, c->srv_rand, 32u);
    ltls_prf_sha256(pms, 32u, "master secret", seed, 64u, c->master_sec, 48u);

    /* key_block = PRF(master_secret, "key expansion", srv_rand || cli_rand) */
    ltls_memcpy(seed + 0u,  c->srv_rand, 32u);
    ltls_memcpy(seed + 32u, c->cli_rand, 32u);
    uint8_t kb[88];
    ltls_prf_sha256(c->master_sec, 48u, "key expansion", seed, 64u, kb, 88u);
    ltls_memcpy(c->cli_key, kb + 0u,  32u);
    ltls_memcpy(c->srv_key, kb + 32u, 32u);
    ltls_memcpy(c->cli_iv,  kb + 64u, 12u);
    ltls_memcpy(c->srv_iv,  kb + 76u, 12u);
    c->cli_seq = 0u;
    c->srv_seq = 0u;
    c->state = LAB_TLS_ST_WAIT_CCS;
    return 0;
}

static int lab_tls_decrypt_rec(LabTlsConn *c, uint8_t rtype, uint8_t *buf, uint32_t ct_plus_tag,
                               uint32_t *out_pt_len) {
    if (ct_plus_tag < 16u) return -1;
    uint32_t pt_len = ct_plus_tag - 16u;
    uint8_t nonce[12];
    ltls_make_nonce(c->cli_iv, c->cli_seq, nonce);

    uint8_t aad[13];
    ltls_wr64be(aad + 0u, c->cli_seq);
    aad[8] = rtype;
    aad[9] = 0x03u; aad[10] = 0x03u;
    ltls_wr16be(aad + 11u, (uint16_t)pt_len);

    uint8_t calc[16];
    ltls_aead_tag(c->cli_key, nonce, aad, buf, pt_len, calc);
    uint8_t diff = 0u;
    for (uint32_t i = 0u; i < 16u; ++i) diff |= (uint8_t)(calc[i] ^ buf[pt_len + i]);
    if (diff != 0u) return -1;

    ltls_chacha20_xor(c->cli_key, 1u, nonce, buf, buf, pt_len);
    c->cli_seq++;
    *out_pt_len = pt_len;
    return 0;
}

__attribute__((noinline))
static int lab_tls_handle_client_fin(LabTlsConn *c, uint8_t *rec_body, uint32_t rec_len,
                                     lab_tls_raw_tx_fn raw_tx, void *tx_ctx) {
    uint32_t pt_len = 0u;
    if (lab_tls_decrypt_rec(c, LAB_TLS_REC_HS, rec_body, rec_len, &pt_len) != 0) return -1;
    if (pt_len != 16u || rec_body[0] != 0x14u || ltls_rd24be(rec_body + 1u) != 12u) return -1;

    uint8_t hs_dig[32], exp_fin[12];
    ltls_sha256_final(&c->hs_hash, hs_dig);
    ltls_prf_sha256(c->master_sec, 48u, "client finished", hs_dig, 32u, exp_fin, 12u);
    uint8_t diff = 0u;
    for (uint32_t i = 0u; i < 12u; ++i) diff |= (uint8_t)(exp_fin[i] ^ rec_body[4u + i]);
    if (diff != 0u) return -1;

    /* Update transcript with client Finished, compute server Finished */
    ltls_sha256_update(&c->hs_hash, rec_body, 16u);
    ltls_sha256_final(&c->hs_hash, hs_dig);
    uint8_t sfin[16];
    sfin[0] = 0x14u; ltls_wr24be(sfin + 1u, 12u);
    ltls_prf_sha256(c->master_sec, 48u, "server finished", hs_dig, 32u, sfin + 4u, 12u);

    /* Pack CCS (6 B) + encrypted server Finished (5 + 16 + 16 = 37 B) = 43 B */
    uint8_t out[48];
    out[0] = LAB_TLS_REC_CCS; out[1] = 0x03u; out[2] = 0x03u;
    out[3] = 0x00u; out[4] = 0x01u; out[5] = 0x01u;

    uint8_t nonce[12];
    ltls_make_nonce(c->srv_iv, c->srv_seq, nonce);
    uint8_t aad[13];
    ltls_wr64be(aad + 0u, c->srv_seq);
    aad[8] = LAB_TLS_REC_HS; aad[9] = 0x03u; aad[10] = 0x03u;
    ltls_wr16be(aad + 11u, 16u);

    out[6] = LAB_TLS_REC_HS; out[7] = 0x03u; out[8] = 0x03u;
    ltls_wr16be(out + 9u, 32u);
    ltls_chacha20_xor(c->srv_key, 1u, nonce, sfin, out + 11u, 16u);
    ltls_aead_tag(c->srv_key, nonce, aad, out + 11u, 16u, out + 27u);
    c->srv_seq++;

    int sr = lab_tls_send_raw(c, out, 43u, raw_tx, tx_ctx);
    if (sr < 0) return -1;
    c->state = (sr == 1) ? LAB_TLS_ST_SEND_FIN : LAB_TLS_ST_APP;
    return 0;
}

/* Poll/flush pending handshake TX; call periodically from tick */
static int lab_tls_poll(LabTlsConn *c, lab_tls_raw_tx_fn raw_tx, void *tx_ctx) {
    if (c->state == LAB_TLS_ST_CLOSED || !c->tx_pending) return 0;
    int fr = lab_tls_flush(c, raw_tx, tx_ctx);
    if (fr == 0) {
        if (c->state == LAB_TLS_ST_SEND_SH)  c->state = LAB_TLS_ST_WAIT_CKE;
        if (c->state == LAB_TLS_ST_SEND_FIN) c->state = LAB_TLS_ST_APP;
    }
    return fr;
}

/* Feed raw TCP RX bytes into TLS state machine. Returns 0=ok, -1=fatal/close. */
static int lab_tls_on_rx(LabTlsConn *c, int32_t slot, const uint8_t *data, uint32_t len,
                         uint32_t salt, lab_tls_raw_tx_fn raw_tx, void *tx_ctx,
                         lab_tls_app_rx_fn on_app_rx, void *app_ctx) {
    if (c->state == LAB_TLS_ST_CLOSED) return -1;
    while (len > 0u) {
        uint32_t space = LAB_TLS_RX_RAW_CAP - c->rx_raw_len;
        if (space == 0u) return -1;
        uint32_t take = (len > space) ? space : len;
        ltls_memcpy(c->rx_raw + c->rx_raw_len, data, take);
        c->rx_raw_len += take;
        data += take;
        len  -= take;

        while (c->rx_raw_len >= 5u) {
            uint8_t  rtype = c->rx_raw[0];
            uint32_t rlen  = ltls_rd16be(c->rx_raw + 3u);
            if (rlen > LAB_TLS_RX_RAW_CAP - 5u) return -1;
            if (c->rx_raw_len < 5u + rlen) break;

            uint8_t *body = c->rx_raw + 5u;
            int err = 0;

            if (c->state == LAB_TLS_ST_WAIT_CH) {
                if (rtype != LAB_TLS_REC_HS) err = -1;
                else err = lab_tls_handle_client_hello(c, body, rlen, salt, raw_tx, tx_ctx);
            } else if (c->state == LAB_TLS_ST_WAIT_CKE || c->state == LAB_TLS_ST_SEND_SH) {
                if (c->state == LAB_TLS_ST_SEND_SH) {
                    int pr = lab_tls_poll(c, raw_tx, tx_ctx);
                    if (pr < 0) err = -1;
                    else if (pr == 1) return 0; /* Wait for ServerHello flight to flush first */
                }
                if (!err) {
                    if (rtype == LAB_TLS_REC_ALERT) err = -1;
                    else if (rtype != LAB_TLS_REC_HS) err = -1;
                    else err = lab_tls_handle_cke(c, body, rlen);
                }
            } else if (c->state == LAB_TLS_ST_WAIT_CCS) {
                if (rtype == LAB_TLS_REC_CCS && rlen == 1u && body[0] == 1u) {
                    c->state = LAB_TLS_ST_WAIT_FIN;
                } else {
                    err = -1;
                }
            } else if (c->state == LAB_TLS_ST_WAIT_FIN) {
                if (rtype != LAB_TLS_REC_HS) err = -1;
                else err = lab_tls_handle_client_fin(c, body, rlen, raw_tx, tx_ctx);
            } else if (c->state == LAB_TLS_ST_APP || c->state == LAB_TLS_ST_SEND_FIN) {
                if (c->state == LAB_TLS_ST_SEND_FIN && lab_tls_poll(c, raw_tx, tx_ctx) < 0) err = -1;
                else {
                    uint32_t pt_len = 0u;
                    if (lab_tls_decrypt_rec(c, rtype, body, rlen, &pt_len) != 0) {
                        err = -1;
                    } else if (rtype == LAB_TLS_REC_ALERT) {
                        err = -1; /* close_notify or fatal alert */
                    } else if (rtype == LAB_TLS_REC_APP && pt_len > 0u && on_app_rx) {
                        on_app_rx(app_ctx, slot, body, pt_len);
                    }
                }
            } else {
                err = -1;
            }

            uint32_t consumed = 5u + rlen;
            if (consumed < c->rx_raw_len)
                ltls_memmove(c->rx_raw, c->rx_raw + consumed, c->rx_raw_len - consumed);
            c->rx_raw_len -= consumed;
            if (err != 0 || c->state == LAB_TLS_ST_CLOSED) {
                c->state = LAB_TLS_ST_CLOSED;
                return -1;
            }
        }
        if (c->state == LAB_TLS_ST_CLOSED) return -1;
    }
    return 0;
}

#endif /* S5_LAB_TLS_H */
