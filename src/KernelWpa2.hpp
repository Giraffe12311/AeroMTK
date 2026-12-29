#pragma once
// Self-contained freestanding kernel-space IEEE 802.11i / 802.11w WPA2-Personal engine:
// - Pure C SHA-1, SHA-256, HMAC-SHA1, HMAC-SHA256, PBKDF2-HMAC-SHA1
// - Pure C AES-128 (pre-expanded key schedule), RFC 3394 Key Unwrap, CCMP-128 (QoS & non-QoS)
// - Pure C TKIP (Phase 1/2 mixing, RC4, CRC-32 ICV, Michael MIC) for WPA2 mixed-mode GTK
// - RSN IE parser, AKM 2 (PSK) & AKM 6 (PSK-SHA256 / 802.11w PMF), 4-Way & Group Key Handshake
// Zero CommonCrypto / libc / heap dependencies; compiles cleanly under -mkernel and host tests.

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#ifdef KERNEL
#include <sys/random.h>
static inline void kwpa2_random_bytes(void* buf, size_t len) {
    read_random(buf, static_cast<u_int>(len));
}
#else
#include <stdlib.h>
static inline void kwpa2_random_bytes(void* buf, size_t len) {
    arc4random_buf(buf, len);
}
#endif

static inline void kwpa2_wipe(void* data, size_t size) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(data);
    while (size--) *p++ = 0;
}

static inline int kwpa2_ct_eq(const uint8_t* a, const uint8_t* b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    return diff == 0;
}

static inline uint16_t kwpa2_le16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}
static inline uint32_t kwpa2_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
static inline void kwpa2_put_le32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
    p[3] = static_cast<uint8_t>(v >> 24);
}
static inline uint16_t kwpa2_be16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}
static inline void kwpa2_put_be16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v);
}
static inline uint32_t kwpa2_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}
static inline void kwpa2_put_be32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >> 8);
    p[3] = static_cast<uint8_t>(v);
}
static inline uint64_t kwpa2_be64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}
static inline uint32_t kwpa2_rol32(uint32_t v, unsigned s) { return (v << s) | (v >> (32u - s)); }
static inline uint32_t kwpa2_ror32(uint32_t v, unsigned s) { return (v >> s) | (v << (32u - s)); }

// ============================================================================
// Pure-C SHA-1 (FIPS 180-4) + HMAC-SHA1 + PBKDF2-HMAC-SHA1
// ============================================================================
struct kwpa2_sha1_ctx {
    uint32_t h[5];
    uint64_t total;
    uint8_t  buf[64];
    size_t   used;
};

static inline void kwpa2_sha1_compress(uint32_t h[5], const uint8_t blk[64]) {
    uint32_t w[80];
    for (int i = 0; i < 16; ++i) w[i] = kwpa2_be32(blk + i * 4);
    for (int i = 16; i < 80; ++i) w[i] = kwpa2_rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    for (int i = 0; i < 80; ++i) {
        uint32_t f, k;
        if (i < 20)      { f = (b & c) | ((~b) & d); k = 0x5a827999u; }
        else if (i < 40) { f = b ^ c ^ d;            k = 0x6ed9eba1u; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdcu; }
        else             { f = b ^ c ^ d;            k = 0xca62c1d6u; }
        const uint32_t t = kwpa2_rol32(a, 5) + f + e + k + w[i];
        e = d; d = c; c = kwpa2_rol32(b, 30); b = a; a = t;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
}

static inline void kwpa2_sha1_init(kwpa2_sha1_ctx* c) {
    c->h[0] = 0x67452301u; c->h[1] = 0xefcdab89u; c->h[2] = 0x98badcfeu;
    c->h[3] = 0x10325476u; c->h[4] = 0xc3d2e1f0u;
    c->total = 0; c->used = 0;
}

static inline void kwpa2_sha1_update(kwpa2_sha1_ctx* c, const uint8_t* p, size_t len) {
    c->total += len;
    if (c->used > 0) {
        const size_t take = (64u - c->used < len) ? (64u - c->used) : len;
        memcpy(c->buf + c->used, p, take);
        c->used += take; p += take; len -= take;
        if (c->used == 64u) { kwpa2_sha1_compress(c->h, c->buf); c->used = 0; }
    }
    while (len >= 64u) { kwpa2_sha1_compress(c->h, p); p += 64u; len -= 64u; }
    if (len > 0) { memcpy(c->buf, p, len); c->used = len; }
}

static inline void kwpa2_sha1_final(kwpa2_sha1_ctx* c, uint8_t out[20]) {
    const uint64_t bits = c->total * 8u;
    uint8_t pad = 0x80u;
    kwpa2_sha1_update(c, &pad, 1);
    static const uint8_t zeros[64] = {};
    if (c->used > 56u) kwpa2_sha1_update(c, zeros, 64u - c->used);
    if (c->used < 56u) kwpa2_sha1_update(c, zeros, 56u - c->used);
    uint8_t lenBe[8];
    kwpa2_put_be32(lenBe, static_cast<uint32_t>(bits >> 32));
    kwpa2_put_be32(lenBe + 4, static_cast<uint32_t>(bits & 0xffffffffu));
    kwpa2_sha1_update(c, lenBe, 8);
    for (int i = 0; i < 5; ++i) kwpa2_put_be32(out + i * 4, c->h[i]);
    kwpa2_wipe(c, sizeof(*c));
}

static inline void kwpa2_hmac_sha1(const uint8_t* key, size_t klen,
                                   const uint8_t* data, size_t dlen, uint8_t out[20]) {
    uint8_t kpad[64];
    memset(kpad, 0, sizeof(kpad));
    if (klen > 64u) {
        kwpa2_sha1_ctx tc;
        kwpa2_sha1_init(&tc);
        kwpa2_sha1_update(&tc, key, klen);
        kwpa2_sha1_final(&tc, kpad);
    } else if (klen > 0) {
        memcpy(kpad, key, klen);
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; ++i) { ipad[i] = kpad[i] ^ 0x36u; opad[i] = kpad[i] ^ 0x5cu; }
    kwpa2_sha1_ctx ic;
    kwpa2_sha1_init(&ic);
    kwpa2_sha1_update(&ic, ipad, 64);
    if (dlen > 0) kwpa2_sha1_update(&ic, data, dlen);
    uint8_t inner[20];
    kwpa2_sha1_final(&ic, inner);
    kwpa2_sha1_ctx oc;
    kwpa2_sha1_init(&oc);
    kwpa2_sha1_update(&oc, opad, 64);
    kwpa2_sha1_update(&oc, inner, 20);
    kwpa2_sha1_final(&oc, out);
    kwpa2_wipe(kpad, sizeof(kpad));
    kwpa2_wipe(ipad, sizeof(ipad));
    kwpa2_wipe(opad, sizeof(opad));
    kwpa2_wipe(inner, sizeof(inner));
}

static inline void kwpa2_pbkdf2_sha1(const uint8_t* pass, size_t plen,
                                     const uint8_t* salt, size_t slen,
                                     uint32_t iters, uint8_t* out, size_t outLen) {
    // Precompute HMAC inner/outer initial SHA-1 states once for huge speedup (4096 iters * 2 blocks)
    uint8_t kpad[64];
    memset(kpad, 0, sizeof(kpad));
    if (plen > 64u) {
        kwpa2_sha1_ctx tc;
        kwpa2_sha1_init(&tc);
        kwpa2_sha1_update(&tc, pass, plen);
        kwpa2_sha1_final(&tc, kpad);
    } else if (plen > 0) {
        memcpy(kpad, pass, plen);
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; ++i) { ipad[i] = kpad[i] ^ 0x36u; opad[i] = kpad[i] ^ 0x5cu; }
    kwpa2_sha1_ctx baseI, baseO;
    kwpa2_sha1_init(&baseI); kwpa2_sha1_update(&baseI, ipad, 64);
    kwpa2_sha1_init(&baseO); kwpa2_sha1_update(&baseO, opad, 64);

    uint8_t u[20], t[20], cnt[4];
    uint32_t blk = 1;
    size_t pos = 0;
    while (pos < outLen) {
        kwpa2_put_be32(cnt, blk++);
        kwpa2_sha1_ctx ic = baseI;
        kwpa2_sha1_update(&ic, salt, slen);
        kwpa2_sha1_update(&ic, cnt, 4);
        kwpa2_sha1_final(&ic, u);
        kwpa2_sha1_ctx oc = baseO;
        kwpa2_sha1_update(&oc, u, 20);
        kwpa2_sha1_final(&oc, u);
        memcpy(t, u, 20);
        for (uint32_t it = 1; it < iters; ++it) {
            ic = baseI; kwpa2_sha1_update(&ic, u, 20); kwpa2_sha1_final(&ic, u);
            oc = baseO; kwpa2_sha1_update(&oc, u, 20); kwpa2_sha1_final(&oc, u);
            for (int j = 0; j < 20; ++j) t[j] ^= u[j];
        }
        const size_t cp = (outLen - pos < 20u) ? (outLen - pos) : 20u;
        memcpy(out + pos, t, cp);
        pos += cp;
    }
    kwpa2_wipe(kpad, sizeof(kpad));
    kwpa2_wipe(ipad, sizeof(ipad));
    kwpa2_wipe(opad, sizeof(opad));
    kwpa2_wipe(&baseI, sizeof(baseI));
    kwpa2_wipe(&baseO, sizeof(baseO));
    kwpa2_wipe(u, sizeof(u));
    kwpa2_wipe(t, sizeof(t));
}

// ============================================================================
// Pure-C SHA-256 (FIPS 180-4) + HMAC-SHA256 (for AKM 6 / 802.11w PMF)
// ============================================================================
struct kwpa2_sha256_ctx {
    uint32_t h[8];
    uint64_t total;
    uint8_t  buf[64];
    size_t   used;
};

static inline void kwpa2_sha256_compress(uint32_t h[8], const uint8_t blk[64]) {
    static const uint32_t k[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) w[i] = kwpa2_be32(blk + i * 4);
    for (int i = 16; i < 64; ++i) {
        const uint32_t s0 = kwpa2_ror32(w[i - 15], 7) ^ kwpa2_ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        const uint32_t s1 = kwpa2_ror32(w[i - 2], 17) ^ kwpa2_ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], hh=h[7];
    for (int i = 0; i < 64; ++i) {
        const uint32_t S1 = kwpa2_ror32(e, 6) ^ kwpa2_ror32(e, 11) ^ kwpa2_ror32(e, 25);
        const uint32_t ch = (e & f) ^ ((~e) & g);
        const uint32_t t1 = hh + S1 + ch + k[i] + w[i];
        const uint32_t S0 = kwpa2_ror32(a, 2) ^ kwpa2_ror32(a, 13) ^ kwpa2_ror32(a, 22);
        const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint32_t t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
}

static inline void kwpa2_sha256_init(kwpa2_sha256_ctx* c) {
    c->h[0]=0x6a09e667u; c->h[1]=0xbb67ae85u; c->h[2]=0x3c6ef372u; c->h[3]=0xa54ff53au;
    c->h[4]=0x510e527fu; c->h[5]=0x9b05688cu; c->h[6]=0x1f83d9abu; c->h[7]=0x5be0cd19u;
    c->total = 0; c->used = 0;
}

static inline void kwpa2_sha256_update(kwpa2_sha256_ctx* c, const uint8_t* p, size_t len) {
    c->total += len;
    if (c->used > 0) {
        const size_t take = (64u - c->used < len) ? (64u - c->used) : len;
        memcpy(c->buf + c->used, p, take);
        c->used += take; p += take; len -= take;
        if (c->used == 64u) { kwpa2_sha256_compress(c->h, c->buf); c->used = 0; }
    }
    while (len >= 64u) { kwpa2_sha256_compress(c->h, p); p += 64u; len -= 64u; }
    if (len > 0) { memcpy(c->buf, p, len); c->used = len; }
}

static inline void kwpa2_sha256_final(kwpa2_sha256_ctx* c, uint8_t out[32]) {
    const uint64_t bits = c->total * 8u;
    uint8_t pad = 0x80u;
    kwpa2_sha256_update(c, &pad, 1);
    static const uint8_t zeros[64] = {};
    if (c->used > 56u) kwpa2_sha256_update(c, zeros, 64u - c->used);
    if (c->used < 56u) kwpa2_sha256_update(c, zeros, 56u - c->used);
    uint8_t lenBe[8];
    kwpa2_put_be32(lenBe, static_cast<uint32_t>(bits >> 32));
    kwpa2_put_be32(lenBe + 4, static_cast<uint32_t>(bits & 0xffffffffu));
    kwpa2_sha256_update(c, lenBe, 8);
    for (int i = 0; i < 8; ++i) kwpa2_put_be32(out + i * 4, c->h[i]);
    kwpa2_wipe(c, sizeof(*c));
}

static inline void kwpa2_hmac_sha256(const uint8_t* key, size_t klen,
                                     const uint8_t* data, size_t dlen, uint8_t out[32]) {
    uint8_t kpad[64];
    memset(kpad, 0, sizeof(kpad));
    if (klen > 64u) {
        kwpa2_sha256_ctx tc;
        kwpa2_sha256_init(&tc);
        kwpa2_sha256_update(&tc, key, klen);
        kwpa2_sha256_final(&tc, kpad);
    } else if (klen > 0) {
        memcpy(kpad, key, klen);
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; ++i) { ipad[i] = kpad[i] ^ 0x36u; opad[i] = kpad[i] ^ 0x5cu; }
    kwpa2_sha256_ctx ic;
    kwpa2_sha256_init(&ic);
    kwpa2_sha256_update(&ic, ipad, 64);
    if (dlen > 0) kwpa2_sha256_update(&ic, data, dlen);
    uint8_t inner[32];
    kwpa2_sha256_final(&ic, inner);
    kwpa2_sha256_ctx oc;
    kwpa2_sha256_init(&oc);
    kwpa2_sha256_update(&oc, opad, 64);
    kwpa2_sha256_update(&oc, inner, 32);
    kwpa2_sha256_final(&oc, out);
    kwpa2_wipe(kpad, sizeof(kpad));
    kwpa2_wipe(ipad, sizeof(ipad));
    kwpa2_wipe(opad, sizeof(opad));
    kwpa2_wipe(inner, sizeof(inner));
}

// ============================================================================
// Pure-C AES-128 (FIPS 197) with pre-expanded round keys
// ============================================================================
struct kwpa2_aes128_rk {
    uint8_t rk[176]; // 11 round keys * 16 bytes
};

static inline uint8_t kwpa2_aes_sbox(uint8_t x) {
    static const uint8_t s[256] = {
        0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
        0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
        0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
        0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
        0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
        0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
        0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
        0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
        0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
        0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
        0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
        0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
        0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
        0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
        0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
        0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
    };
    return s[x];
}

static inline uint8_t kwpa2_aes_inv_sbox(uint8_t x) {
    static const uint8_t is[256] = {
        0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
        0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
        0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
        0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
        0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
        0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
        0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
        0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
        0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
        0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
        0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
        0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
        0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
        0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
        0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
        0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
    };
    return is[x];
}

static inline uint8_t kwpa2_xtime(uint8_t x) {
    return static_cast<uint8_t>((static_cast<unsigned>(x) << 1) ^ ((x & 0x80u) ? 0x1bu : 0x00u));
}

static inline uint8_t kwpa2_gmul(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    for (int i = 0; i < 8; ++i) {
        if (b & 1u) p ^= a;
        a = kwpa2_xtime(a);
        b >>= 1;
    }
    return p;
}

static inline void kwpa2_aes128_expand(const uint8_t key[16], kwpa2_aes128_rk* out) {
    static const uint8_t rcon[10] = {0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};
    memcpy(out->rk, key, 16);
    for (int r = 0; r < 10; ++r) {
        const uint8_t* prev = out->rk + r * 16;
        uint8_t* cur = out->rk + (r + 1) * 16;
        cur[0] = prev[0] ^ kwpa2_aes_sbox(prev[13]) ^ rcon[r];
        cur[1] = prev[1] ^ kwpa2_aes_sbox(prev[14]);
        cur[2] = prev[2] ^ kwpa2_aes_sbox(prev[15]);
        cur[3] = prev[3] ^ kwpa2_aes_sbox(prev[12]);
        for (int i = 4; i < 16; ++i) cur[i] = prev[i] ^ cur[i - 4];
    }
}

static inline void kwpa2_aes128_enc(const kwpa2_aes128_rk* k, const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16];
    for (int i = 0; i < 16; ++i) s[i] = in[i] ^ k->rk[i];
    for (int r = 1; r <= 10; ++r) {
        uint8_t t[16];
        // SubBytes + ShiftRows
        t[0]  = kwpa2_aes_sbox(s[0]);  t[1]  = kwpa2_aes_sbox(s[5]);
        t[2]  = kwpa2_aes_sbox(s[10]); t[3]  = kwpa2_aes_sbox(s[15]);
        t[4]  = kwpa2_aes_sbox(s[4]);  t[5]  = kwpa2_aes_sbox(s[9]);
        t[6]  = kwpa2_aes_sbox(s[14]); t[7]  = kwpa2_aes_sbox(s[3]);
        t[8]  = kwpa2_aes_sbox(s[8]);  t[9]  = kwpa2_aes_sbox(s[13]);
        t[10] = kwpa2_aes_sbox(s[2]);  t[11] = kwpa2_aes_sbox(s[7]);
        t[12] = kwpa2_aes_sbox(s[12]); t[13] = kwpa2_aes_sbox(s[1]);
        t[14] = kwpa2_aes_sbox(s[6]);  t[15] = kwpa2_aes_sbox(s[11]);
        const uint8_t* rk = k->rk + r * 16;
        if (r < 10) {
            for (int c = 0; c < 4; ++c) {
                const uint8_t a0 = t[c*4+0], a1 = t[c*4+1], a2 = t[c*4+2], a3 = t[c*4+3];
                const uint8_t tmp = a0 ^ a1 ^ a2 ^ a3;
                s[c*4+0] = a0 ^ tmp ^ kwpa2_xtime(a0 ^ a1) ^ rk[c*4+0];
                s[c*4+1] = a1 ^ tmp ^ kwpa2_xtime(a1 ^ a2) ^ rk[c*4+1];
                s[c*4+2] = a2 ^ tmp ^ kwpa2_xtime(a2 ^ a3) ^ rk[c*4+2];
                s[c*4+3] = a3 ^ tmp ^ kwpa2_xtime(a3 ^ a0) ^ rk[c*4+3];
            }
        } else {
            for (int i = 0; i < 16; ++i) out[i] = t[i] ^ rk[i];
        }
    }
}

static inline void kwpa2_aes128_dec(const kwpa2_aes128_rk* k, const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16];
    for (int i = 0; i < 16; ++i) s[i] = in[i] ^ k->rk[160 + i];
    for (int r = 9; r >= 0; --r) {
        uint8_t t[16];
        // InvShiftRows + InvSubBytes
        t[0]  = kwpa2_aes_inv_sbox(s[0]);  t[1]  = kwpa2_aes_inv_sbox(s[13]);
        t[2]  = kwpa2_aes_inv_sbox(s[10]); t[3]  = kwpa2_aes_inv_sbox(s[7]);
        t[4]  = kwpa2_aes_inv_sbox(s[4]);  t[5]  = kwpa2_aes_inv_sbox(s[1]);
        t[6]  = kwpa2_aes_inv_sbox(s[14]); t[7]  = kwpa2_aes_inv_sbox(s[11]);
        t[8]  = kwpa2_aes_inv_sbox(s[8]);  t[9]  = kwpa2_aes_inv_sbox(s[5]);
        t[10] = kwpa2_aes_inv_sbox(s[2]);  t[11] = kwpa2_aes_inv_sbox(s[15]);
        t[12] = kwpa2_aes_inv_sbox(s[12]); t[13] = kwpa2_aes_inv_sbox(s[9]);
        t[14] = kwpa2_aes_inv_sbox(s[6]);  t[15] = kwpa2_aes_inv_sbox(s[3]);
        const uint8_t* rk = k->rk + r * 16;
        for (int i = 0; i < 16; ++i) t[i] ^= rk[i];
        if (r > 0) {
            for (int c = 0; c < 4; ++c) {
                const uint8_t a0 = t[c*4+0], a1 = t[c*4+1], a2 = t[c*4+2], a3 = t[c*4+3];
                s[c*4+0] = kwpa2_gmul(a0,14)^kwpa2_gmul(a1,11)^kwpa2_gmul(a2,13)^kwpa2_gmul(a3,9);
                s[c*4+1] = kwpa2_gmul(a0,9) ^kwpa2_gmul(a1,14)^kwpa2_gmul(a2,11)^kwpa2_gmul(a3,13);
                s[c*4+2] = kwpa2_gmul(a0,13)^kwpa2_gmul(a1,9) ^kwpa2_gmul(a2,14)^kwpa2_gmul(a3,11);
                s[c*4+3] = kwpa2_gmul(a0,11)^kwpa2_gmul(a1,13)^kwpa2_gmul(a2,9) ^kwpa2_gmul(a3,14);
            }
        } else {
            memcpy(out, t, 16);
        }
    }
}

// ============================================================================
// IEEE 802.11i / 802.11w WPA2 State, Key Derivation, CCMP, TKIP, 4-Way Handshake
// ============================================================================
enum kwpa2_stage { KWPA2_OFF = 0, KWPA2_WAIT_M1, KWPA2_WAIT_M3, KWPA2_READY, KWPA2_FAILED };
enum kwpa2_key_kind { KWPA2_KEY_NONE = 0, KWPA2_KEY_M1, KWPA2_KEY_M3, KWPA2_KEY_GROUP };

struct kwpa2_state {
    enum kwpa2_stage stage;
    uint8_t pmk[32], kck[16], kek[16], tk[16], gtk[32], igtk[16];
    kwpa2_aes128_rk tk_rk, gtk_rk;
    uint8_t anonce[32], snonce[32], replay[8];
    uint8_t local[6], ap[6];
    uint8_t rsn_ie[22];
    uint8_t group_cipher, gtk_id, gtk_len, have_gtk;
    uint8_t akm, pmf, key_ver, igtk_id, have_igtk;
    uint64_t replay_counter;
    uint8_t last_key_kind;
    uint64_t tx_pn, rx_pn_ucast[16], rx_pn_bcast;
    uint32_t m1_count, m3_count, g1_count, decrypt_ok, decrypt_err, replay_drop;
};

static inline unsigned kwpa2_tid(const uint8_t* frame) {
    return frame[0] == 0x88u ? static_cast<unsigned>(frame[24] & 0x0fu) : 0u;
}

static inline int kwpa2_unicast_replay_accept(kwpa2_state* w, unsigned tid, uint64_t pn) {
    if (tid >= 16u || !pn || pn <= w->rx_pn_ucast[tid]) return 0;
    w->rx_pn_ucast[tid] = pn;
    return 1;
}

static inline int kwpa2_hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static inline bool kwpa2_valid_passphrase(const uint8_t* data, size_t n) {
    if (!data || n < 8u || n > 64u) return false;
    for (size_t i = 0; i < n; ++i) {
        if (data[i] == 0) return false;
    }
    if (n == 64u) {
        for (size_t i = 0; i < 64u; ++i) {
            if (kwpa2_hex_nibble(static_cast<char>(data[i])) < 0) return false;
        }
    }
    return true;
}

// Derive 32-byte PMK from either:
//  - raw 32-byte binary PMK when keyType == 6 (APPLE80211_CIPHER_PMK) or 7 (PMKSA)
//  - 64-hex ASCII raw PSK
//  - 8..63 ASCII passphrase via PBKDF2-HMAC-SHA1(4096)
static inline int kwpa2_derive_pmk(const uint8_t* key, size_t keyLen, uint32_t keyType,
                                   const uint8_t* ssid, size_t ssidLen, uint8_t pmk[32]) {
    if (!key || !ssid || !ssidLen || ssidLen > 32u) return -1;
    if (keyLen == 32u && (keyType == 6u || keyType == 7u)) {
        memcpy(pmk, key, 32);
        return 0;
    }
    if (!kwpa2_valid_passphrase(key, keyLen)) return -1;
    if (keyLen == 64u) {
        for (size_t i = 0; i < 32u; ++i) {
            pmk[i] = static_cast<uint8_t>((kwpa2_hex_nibble(static_cast<char>(key[2 * i])) << 4) |
                                          kwpa2_hex_nibble(static_cast<char>(key[2 * i + 1])));
        }
        return 0;
    }
    kwpa2_pbkdf2_sha1(key, keyLen, ssid, ssidLen, 4096u, pmk, 32);
    return 0;
}

static inline void kwpa2_derive_ptk_sha1(const uint8_t pmk[32], const uint8_t aa[6], const uint8_t spa[6],
                                         const uint8_t anonce[32], const uint8_t snonce[32], uint8_t ptk[48]) {
    static const char label[] = "Pairwise key expansion";
    uint8_t buf[sizeof(label) + 76 + 1];
    size_t pos = 0;
    memcpy(buf + pos, label, sizeof(label)); pos += sizeof(label);
    if (memcmp(aa, spa, 6) < 0) { memcpy(buf + pos, aa, 6); memcpy(buf + pos + 6, spa, 6); }
    else                        { memcpy(buf + pos, spa, 6); memcpy(buf + pos + 6, aa, 6); }
    pos += 12;
    if (memcmp(anonce, snonce, 32) < 0) { memcpy(buf + pos, anonce, 32); memcpy(buf + pos + 32, snonce, 32); }
    else                                { memcpy(buf + pos, snonce, 32); memcpy(buf + pos + 32, anonce, 32); }
    pos += 64;
    uint8_t out[60];
    for (uint8_t i = 0; i < 3; ++i) {
        buf[pos] = i;
        kwpa2_hmac_sha1(pmk, 32, buf, pos + 1, out + i * 20);
    }
    memcpy(ptk, out, 48);
    kwpa2_wipe(out, sizeof(out));
}

static inline void kwpa2_derive_ptk_sha256(const uint8_t pmk[32], const uint8_t aa[6], const uint8_t spa[6],
                                           const uint8_t anonce[32], const uint8_t snonce[32], uint8_t ptk[48]) {
    static const char label[22] = {'P','a','i','r','w','i','s','e',' ','k','e','y',' ',
                                   'e','x','p','a','n','s','i','o','n'};
    uint8_t buf[2 + 22 + 76 + 2];
    size_t pos = 2;
    memcpy(buf + pos, label, 22); pos += 22;
    if (memcmp(aa, spa, 6) < 0) { memcpy(buf + pos, aa, 6); memcpy(buf + pos + 6, spa, 6); }
    else                        { memcpy(buf + pos, spa, 6); memcpy(buf + pos + 6, aa, 6); }
    pos += 12;
    if (memcmp(anonce, snonce, 32) < 0) { memcpy(buf + pos, anonce, 32); memcpy(buf + pos + 32, snonce, 32); }
    else                                { memcpy(buf + pos, snonce, 32); memcpy(buf + pos + 32, anonce, 32); }
    pos += 64;
    buf[pos++] = 0x80; buf[pos++] = 0x01; // 384 bits LE16
    uint8_t out[64];
    for (uint16_t i = 1; i <= 2; ++i) {
        buf[0] = static_cast<uint8_t>(i & 0xffu);
        buf[1] = static_cast<uint8_t>(i >> 8);
        kwpa2_hmac_sha256(pmk, 32, buf, pos, out + (i - 1) * 32);
    }
    memcpy(ptk, out, 48);
    kwpa2_wipe(out, sizeof(out));
}

static inline void kwpa2_eapol_mic(const kwpa2_state* w, const uint8_t* msg, size_t len, uint8_t mic16[16]) {
    if (w->akm == 6u) {
        uint8_t d[32];
        kwpa2_hmac_sha256(w->kck, 16, msg, len, d);
        memcpy(mic16, d, 16);
        kwpa2_wipe(d, sizeof(d));
    } else {
        uint8_t d[20];
        kwpa2_hmac_sha1(w->kck, 16, msg, len, d);
        memcpy(mic16, d, 16);
        kwpa2_wipe(d, sizeof(d));
    }
}

// RFC 3394 AES-128 Key Unwrap
static inline int kwpa2_aes_unwrap(const uint8_t kek[16], const uint8_t* cipher, size_t clen,
                                   uint8_t* plain, size_t* plen) {
    if (clen < 24u || (clen % 8u) != 0 || clen > 520u) return -1;
    kwpa2_aes128_rk rk;
    kwpa2_aes128_expand(kek, &rk);
    const size_t n = (clen / 8u) - 1u;
    uint8_t a[8], r[512], b[16], dec[16];
    memcpy(a, cipher, 8);
    memcpy(r, cipher + 8, n * 8);
    for (int j = 5; j >= 0; --j) {
        for (size_t i = n; i >= 1; --i) {
            const uint64_t t = static_cast<uint64_t>(n) * static_cast<uint64_t>(j) + static_cast<uint64_t>(i);
            memcpy(b, a, 8);
            for (int k = 0; k < 8; ++k) b[7 - k] ^= static_cast<uint8_t>(t >> (k * 8));
            memcpy(b + 8, r + (i - 1) * 8, 8);
            kwpa2_aes128_dec(&rk, b, dec);
            memcpy(a, dec, 8);
            memcpy(r + (i - 1) * 8, dec + 8, 8);
        }
    }
    kwpa2_wipe(&rk, sizeof(rk));
    static const uint8_t iv[8] = {0xa6,0xa6,0xa6,0xa6,0xa6,0xa6,0xa6,0xa6};
    if (!kwpa2_ct_eq(a, iv, 8)) { kwpa2_wipe(r, sizeof(r)); return -1; }
    memcpy(plain, r, n * 8);
    *plen = n * 8;
    kwpa2_wipe(r, sizeof(r));
    return 0;
}

// CCMP-128 AAD + Nonce + CBC-MAC + CTR using pre-expanded AES-128 round keys
static inline size_t kwpa2_ccmp_aad_nonce(const uint8_t* hdr, size_t hlen, uint64_t pn,
                                          uint8_t aad[30], uint8_t nonce[13]) {
    const int qos = (hdr[0] & 0x8cu) == 0x88u;
    aad[0] = static_cast<uint8_t>(hdr[0] & 0x8fu);
    aad[1] = static_cast<uint8_t>((hdr[1] & 0xc7u) | 0x40u);
    memcpy(aad + 2, hdr + 4, 18);
    aad[20] = static_cast<uint8_t>(hdr[22] & 0x0fu);
    aad[21] = 0;
    size_t alen = 22;
    uint8_t prio = 0;
    if (qos && hlen >= 26u) {
        prio = static_cast<uint8_t>(hdr[24] & 0x0fu);
        aad[22] = prio;
        aad[23] = 0;
        alen = 24;
    }
    nonce[0] = prio;
    memcpy(nonce + 1, hdr + 10, 6);
    for (int i = 0; i < 6; ++i) nonce[7 + i] = static_cast<uint8_t>(pn >> ((5 - i) * 8));
    return alen;
}

static inline void kwpa2_ccm_mic(const kwpa2_aes128_rk* rk, const uint8_t nonce[13],
                                 const uint8_t* aad, size_t alen, const uint8_t* msg, size_t mlen,
                                 uint8_t mic[8]) {
    uint8_t x[16] = {}, b[16];
    b[0] = 0x59;
    memcpy(b + 1, nonce, 13);
    b[14] = static_cast<uint8_t>(mlen >> 8);
    b[15] = static_cast<uint8_t>(mlen);
    kwpa2_aes128_enc(rk, b, x);
    uint8_t abuf[32] = {};
    abuf[0] = static_cast<uint8_t>(alen >> 8);
    abuf[1] = static_cast<uint8_t>(alen);
    memcpy(abuf + 2, aad, alen);
    const size_t atot = ((2u + alen + 15u) / 16u) * 16u;
    for (size_t off = 0; off < atot; off += 16) {
        for (size_t i = 0; i < 16; ++i) b[i] = x[i] ^ abuf[off + i];
        kwpa2_aes128_enc(rk, b, x);
    }
    for (size_t off = 0; off < mlen; off += 16) {
        memset(b, 0, 16);
        const size_t chunk = (mlen - off < 16u) ? (mlen - off) : 16u;
        memcpy(b, msg + off, chunk);
        for (int i = 0; i < 16; ++i) b[i] ^= x[i];
        kwpa2_aes128_enc(rk, b, x);
    }
    memcpy(mic, x, 8);
}

static inline void kwpa2_ccm_ctr(const kwpa2_aes128_rk* rk, const uint8_t nonce[13],
                                 const uint8_t* in, uint8_t* out, size_t len,
                                 const uint8_t mic_in[8], uint8_t mic_out[8]) {
    uint8_t ctr[16] = {}, s[16];
    ctr[0] = 0x01;
    memcpy(ctr + 1, nonce, 13);
    kwpa2_aes128_enc(rk, ctr, s);
    for (int i = 0; i < 8; ++i) mic_out[i] = mic_in[i] ^ s[i];
    uint16_t blk = 1;
    for (size_t off = 0; off < len; off += 16, ++blk) {
        ctr[14] = static_cast<uint8_t>(blk >> 8);
        ctr[15] = static_cast<uint8_t>(blk);
        kwpa2_aes128_enc(rk, ctr, s);
        const size_t chunk = (len - off < 16u) ? (len - off) : 16u;
        for (size_t i = 0; i < chunk; ++i) out[off + i] = in[off + i] ^ s[i];
    }
}

static inline size_t kwpa2_ccmp_encrypt_rk(const kwpa2_aes128_rk* rk, uint64_t pn, uint8_t key_id,
                                           const uint8_t* plain, size_t plen, uint8_t* out, size_t cap) {
    if (plen < 24u || (plain[0] != 0x08u && plain[0] != 0x88u)) return 0;
    const size_t hlen = (plain[0] == 0x88u) ? 26u : 24u;
    if (plen <= hlen || plen + 16u > cap || pn == 0 || pn > 0xffffffffffffULL) return 0;
    const size_t mlen = plen - hlen;
    memcpy(out, plain, hlen);
    out[1] |= 0x40u;
    uint8_t* ccmp = out + hlen;
    ccmp[0] = static_cast<uint8_t>(pn & 0xffu);
    ccmp[1] = static_cast<uint8_t>((pn >> 8) & 0xffu);
    ccmp[2] = 0;
    ccmp[3] = static_cast<uint8_t>(((key_id & 3u) << 6) | 0x20u);
    ccmp[4] = static_cast<uint8_t>((pn >> 16) & 0xffu);
    ccmp[5] = static_cast<uint8_t>((pn >> 24) & 0xffu);
    ccmp[6] = static_cast<uint8_t>((pn >> 32) & 0xffu);
    ccmp[7] = static_cast<uint8_t>((pn >> 40) & 0xffu);
    uint8_t aad[30], nonce[13], mic[8], enc_mic[8];
    const size_t alen = kwpa2_ccmp_aad_nonce(out, hlen, pn, aad, nonce);
    kwpa2_ccm_mic(rk, nonce, aad, alen, plain + hlen, mlen, mic);
    kwpa2_ccm_ctr(rk, nonce, plain + hlen, out + hlen + 8, mlen, mic, enc_mic);
    memcpy(out + hlen + 8 + mlen, enc_mic, 8);
    return hlen + 8u + mlen + 8u;
}

static inline size_t kwpa2_ccmp_decrypt_rk(const kwpa2_aes128_rk* rk, const uint8_t* enc, size_t elen,
                                           uint64_t* pn_out, uint8_t* key_id_out, uint8_t* out, size_t cap) {
    if (elen < 41u || (enc[0] != 0x08u && enc[0] != 0x88u) || !(enc[1] & 0x40u)) return 0;
    const size_t hlen = (enc[0] == 0x88u) ? 26u : 24u;
    if (elen <= hlen + 16u || elen - 16u > cap) return 0;
    const uint8_t* ccmp = enc + hlen;
    if (!(ccmp[3] & 0x20u) || ccmp[2]) return 0;
    const uint64_t pn = static_cast<uint64_t>(ccmp[0]) | (static_cast<uint64_t>(ccmp[1]) << 8) |
                        (static_cast<uint64_t>(ccmp[4]) << 16) | (static_cast<uint64_t>(ccmp[5]) << 24) |
                        (static_cast<uint64_t>(ccmp[6]) << 32) | (static_cast<uint64_t>(ccmp[7]) << 40);
    const uint8_t key_id = static_cast<uint8_t>((ccmp[3] >> 6) & 3u);
    const size_t mlen = elen - hlen - 16u;
    uint8_t aad[30], nonce[13], dec_mic[8], calc_mic[8];
    const size_t alen = kwpa2_ccmp_aad_nonce(enc, hlen, pn, aad, nonce);
    kwpa2_ccm_ctr(rk, nonce, enc + hlen + 8, out + hlen, mlen, enc + hlen + 8 + mlen, dec_mic);
    kwpa2_ccm_mic(rk, nonce, aad, alen, out + hlen, mlen, calc_mic);
    if (!kwpa2_ct_eq(dec_mic, calc_mic, 8)) return 0;
    memcpy(out, enc, hlen);
    out[1] &= static_cast<uint8_t>(~0x40u);
    if (pn_out) *pn_out = pn;
    if (key_id_out) *key_id_out = key_id;
    return hlen + mlen;
}

// ============================================================================
// Pure-C TKIP (for WPA2 mixed-mode TKIP GTK decryption)
// ============================================================================
static inline uint16_t kwpa2_tkip_sbox(uint16_t v) {
    static const uint16_t sbox1[256] = {
        0xC6A5,0xF884,0xEE99,0xF68D,0xFF0D,0xD6BD,0xDEB1,0x9154,0x6050,0x0203,0xCEA9,0x567D,0xE719,0xB562,0x4DE6,0xEC9A,
        0x8F45,0x1F9D,0x8940,0xFA87,0xEF15,0xB2EB,0x8EC9,0xFB0B,0x41EC,0xB367,0x5FFD,0x45EA,0x23BF,0x53F7,0xE496,0x9B5B,
        0x75C2,0xE11C,0x3DAE,0x4C6A,0x6C5A,0x7E41,0xF502,0x834F,0x685C,0x51F4,0xD134,0xF908,0xE293,0xAB73,0x6253,0x2A3F,
        0x080C,0x9552,0x4665,0x9D5E,0x3028,0x37A1,0x0A0F,0x2FB5,0x0E09,0x2436,0x1B9B,0xDF3D,0xCD26,0x4E69,0x7FCD,0xEA9F,
        0x121B,0x1D9E,0x5874,0x342E,0x362D,0xDCB2,0xB4EE,0x5BFB,0xA4F6,0x764D,0xB761,0x7DCE,0x527B,0xDD3E,0x5E71,0x1397,
        0xA6F5,0xB968,0x0000,0xC12C,0x4060,0xE31F,0x79C8,0xB6ED,0xD4BE,0x8D46,0x67D9,0x724B,0x94DE,0x98D4,0xB0E8,0x854A,
        0xBB6B,0xC52A,0x4FE5,0xED16,0x86C5,0x9AD7,0x6655,0x1194,0x8ACF,0xE910,0x0406,0xFE81,0xA0F0,0x7844,0x25BA,0x4BE3,
        0xA2F3,0x5DFE,0x80C0,0x058A,0x3FAD,0x21BC,0x7048,0xF104,0x63DF,0x77C1,0xAF75,0x4263,0x2030,0xE51A,0xFD0E,0xBF6D,
        0x814C,0x1814,0x2635,0xC32F,0xBEE1,0x35A2,0x88CC,0x2E39,0x9357,0x55F2,0xFC82,0x7A47,0xC8AC,0xBAE7,0x322B,0xE695,
        0xC0A0,0x1998,0x9ED1,0xA37F,0x4466,0x547E,0x3BAB,0x0B83,0x8CCA,0xC729,0x6BD3,0x283C,0xA779,0xBCE2,0x161D,0xAD76,
        0xDB3B,0x6456,0x744E,0x141E,0x92DB,0x0C0A,0x486C,0xB8E4,0x9F5D,0xBD6E,0x43EF,0xC4A6,0x39A8,0x31A4,0xD337,0xF28B,
        0xD532,0x8B43,0x6E59,0xDAB7,0x018C,0xB164,0x9CD2,0x49E0,0xD8B4,0xACFA,0xF307,0xCF25,0xCAAF,0xF48E,0x47E9,0x1018,
        0x6FD5,0xF088,0x4A6F,0x5C72,0x3824,0x57F1,0x73C7,0x9751,0xCB23,0xA17C,0xE89C,0x3E21,0x96DD,0x61DC,0x0D86,0x0F85,
        0xE090,0x7C42,0x71C4,0xCCAA,0x90D8,0x0605,0xF701,0x1C12,0xC2A3,0x6A5F,0xAEF9,0x69D0,0x1791,0x9958,0x3A27,0x27B9,
        0xD938,0xEB13,0x2BB3,0x2233,0xD2BB,0xA970,0x0789,0x33A7,0x2DB6,0x3C22,0x1592,0xC920,0x8749,0xAAFF,0x5078,0xA57A,
        0x038F,0x59F8,0x0980,0x1A17,0x65DA,0xD731,0x84C6,0xD0B8,0x82C3,0x29B0,0x5A77,0x1E11,0x7BCB,0xA8FC,0x6DD6,0x2C3A
    };
    static const uint16_t sbox2[256] = {
        0xA5C6,0x84F8,0x99EE,0x8DF6,0x0DFF,0xBDD6,0xB1DE,0x5491,0x5060,0x0302,0xA9CE,0x7D56,0x19E7,0x62B5,0xE64D,0x9AEC,
        0x458F,0x9D1F,0x4089,0x87FA,0x15EF,0xEBB2,0xC98E,0x0BFB,0xEC41,0x67B3,0xFD5F,0xEA45,0xBF23,0xF753,0x96E4,0x5B9B,
        0xC275,0x1CE1,0xAE3D,0x6A4C,0x5A6C,0x417E,0x02F5,0x4F83,0x5C68,0xF451,0x34D1,0x08F9,0x93E2,0x73AB,0x5362,0x3F2A,
        0x0C08,0x5295,0x6546,0x5E9D,0x2830,0xA137,0x0F0A,0xB52F,0x090E,0x3624,0x9B1B,0x3DDF,0x26CD,0x694E,0xCD7F,0x9FEA,
        0x1B12,0x9E1D,0x7458,0x2E34,0x2D36,0xB2DC,0xEEB4,0xFB5B,0xF6A4,0x4D76,0x61B7,0xCE7D,0x7B52,0x3EDD,0x715E,0x9713,
        0xF5A6,0x68B9,0x0000,0x2CC1,0x6040,0x1FE3,0xC879,0xEDB6,0xBED4,0x468D,0xD967,0x4B72,0xDE94,0xD498,0xE8B0,0x4A85,
        0x6BBB,0x2AC5,0xE54F,0x16ED,0xC586,0xD79A,0x5566,0x9411,0xCF8A,0x10E9,0x0604,0x81FE,0xF0A0,0x4478,0xBA25,0xE34B,
        0xF3A2,0xFE5D,0xC080,0x8A05,0xAD3F,0xBC21,0x4870,0x04F1,0xDF63,0xC177,0x75AF,0x6342,0x3020,0x1AE5,0x0EFD,0x6DBF,
        0x4C81,0x1418,0x3526,0x2FC3,0xE1BE,0xA235,0xCC88,0x392E,0x5793,0xF255,0x82FC,0x477A,0xACC8,0xE7BA,0x2B32,0x95E6,
        0xA0C0,0x9819,0xD19E,0x7FA3,0x6644,0x7E54,0xAB3B,0x830B,0xCA8C,0x29C7,0xD36B,0x3C28,0x79A7,0xE2BC,0x1D16,0x76AD,
        0x3BDB,0x5664,0x4E74,0x1E14,0xDB92,0x0A0C,0x6C48,0xE4B8,0x5D9F,0x6EBD,0xEF43,0xA6C4,0xA839,0xA431,0x37D3,0x8BF2,
        0x32D5,0x438B,0x596E,0xB7DA,0x8C01,0x64B1,0xD29C,0xE049,0xB4D8,0xFAAC,0x07F3,0x25CF,0xAFCA,0x8EF4,0xE947,0x1810,
        0xD56F,0x88F0,0x6F4A,0x725C,0x2438,0xF157,0xC773,0x5197,0x23CB,0x7CA1,0x9CE8,0x213E,0xDD96,0xDC61,0x860D,0x850F,
        0x90E0,0x427C,0xC471,0xAACC,0xD890,0x0506,0x01F7,0x121C,0xA3C2,0x5F6A,0xF9AE,0xD069,0x9117,0x5899,0x273A,0xB927,
        0x38D9,0x13EB,0xB32B,0x3322,0xBBD2,0x70A9,0x8907,0xA733,0xB62D,0x223C,0x9215,0x20C9,0x4987,0xFFAA,0x7850,0x7AA5,
        0x8F03,0xF859,0x8009,0x171A,0xDA65,0x31D7,0xC684,0xB8D0,0xC382,0xB029,0x775A,0x111E,0xCB7B,0xFCA8,0xD66D,0x3A2C
    };
    return static_cast<uint16_t>(sbox1[v & 0xffu] ^ sbox2[(v >> 8) & 0xffu]);
}

static inline uint16_t kwpa2_tkip_rotr1(uint16_t v) { return static_cast<uint16_t>((v >> 1) | ((v & 1u) << 15)); }
static inline uint16_t kwpa2_tkip_mk16(uint8_t hi, uint8_t lo) { return static_cast<uint16_t>((static_cast<uint16_t>(hi) << 8) | lo); }

static inline void kwpa2_tkip_mix(const uint8_t tk[16], const uint8_t ta[6], uint32_t iv32, uint16_t iv16, uint8_t rc4key[16]) {
    uint16_t ttak[5];
    ttak[0] = static_cast<uint16_t>(iv32 & 0xffffu);
    ttak[1] = static_cast<uint16_t>(iv32 >> 16);
    ttak[2] = kwpa2_tkip_mk16(ta[1], ta[0]);
    ttak[3] = kwpa2_tkip_mk16(ta[3], ta[2]);
    ttak[4] = kwpa2_tkip_mk16(ta[5], ta[4]);
    for (uint16_t i = 0; i < 8; ++i) {
        const size_t j = 2u * (i & 1u);
        ttak[0] = static_cast<uint16_t>(ttak[0] + kwpa2_tkip_sbox(static_cast<uint16_t>(ttak[4] ^ kwpa2_tkip_mk16(tk[1 + j], tk[0 + j]))));
        ttak[1] = static_cast<uint16_t>(ttak[1] + kwpa2_tkip_sbox(static_cast<uint16_t>(ttak[0] ^ kwpa2_tkip_mk16(tk[5 + j], tk[4 + j]))));
        ttak[2] = static_cast<uint16_t>(ttak[2] + kwpa2_tkip_sbox(static_cast<uint16_t>(ttak[1] ^ kwpa2_tkip_mk16(tk[9 + j], tk[8 + j]))));
        ttak[3] = static_cast<uint16_t>(ttak[3] + kwpa2_tkip_sbox(static_cast<uint16_t>(ttak[2] ^ kwpa2_tkip_mk16(tk[13 + j], tk[12 + j]))));
        ttak[4] = static_cast<uint16_t>(ttak[4] + kwpa2_tkip_sbox(static_cast<uint16_t>(ttak[3] ^ kwpa2_tkip_mk16(tk[1 + j], tk[0 + j]))) + i);
    }
    uint16_t ppk[6];
    for (int i = 0; i < 5; ++i) ppk[i] = ttak[i];
    ppk[5] = static_cast<uint16_t>(ttak[4] + iv16);
    ppk[0] = static_cast<uint16_t>(ppk[0] + kwpa2_tkip_sbox(static_cast<uint16_t>(ppk[5] ^ kwpa2_tkip_mk16(tk[1], tk[0]))));
    ppk[1] = static_cast<uint16_t>(ppk[1] + kwpa2_tkip_sbox(static_cast<uint16_t>(ppk[0] ^ kwpa2_tkip_mk16(tk[3], tk[2]))));
    ppk[2] = static_cast<uint16_t>(ppk[2] + kwpa2_tkip_sbox(static_cast<uint16_t>(ppk[1] ^ kwpa2_tkip_mk16(tk[5], tk[4]))));
    ppk[3] = static_cast<uint16_t>(ppk[3] + kwpa2_tkip_sbox(static_cast<uint16_t>(ppk[2] ^ kwpa2_tkip_mk16(tk[7], tk[6]))));
    ppk[4] = static_cast<uint16_t>(ppk[4] + kwpa2_tkip_sbox(static_cast<uint16_t>(ppk[3] ^ kwpa2_tkip_mk16(tk[9], tk[8]))));
    ppk[5] = static_cast<uint16_t>(ppk[5] + kwpa2_tkip_sbox(static_cast<uint16_t>(ppk[4] ^ kwpa2_tkip_mk16(tk[11], tk[10]))));
    ppk[0] = static_cast<uint16_t>(ppk[0] + kwpa2_tkip_rotr1(static_cast<uint16_t>(ppk[5] ^ kwpa2_tkip_mk16(tk[13], tk[12]))));
    ppk[1] = static_cast<uint16_t>(ppk[1] + kwpa2_tkip_rotr1(static_cast<uint16_t>(ppk[0] ^ kwpa2_tkip_mk16(tk[15], tk[14]))));
    ppk[2] = static_cast<uint16_t>(ppk[2] + kwpa2_tkip_rotr1(ppk[1]));
    ppk[3] = static_cast<uint16_t>(ppk[3] + kwpa2_tkip_rotr1(ppk[2]));
    ppk[4] = static_cast<uint16_t>(ppk[4] + kwpa2_tkip_rotr1(ppk[3]));
    ppk[5] = static_cast<uint16_t>(ppk[5] + kwpa2_tkip_rotr1(ppk[4]));
    rc4key[0] = static_cast<uint8_t>(iv16 >> 8);
    rc4key[1] = static_cast<uint8_t>(((iv16 >> 8) | 0x20u) & 0x7fu);
    rc4key[2] = static_cast<uint8_t>(iv16 & 0xffu);
    rc4key[3] = static_cast<uint8_t>(((ppk[5] ^ kwpa2_tkip_mk16(tk[1], tk[0])) >> 1) & 0xffu);
    for (int i = 0; i < 6; ++i) {
        rc4key[4 + i * 2] = static_cast<uint8_t>(ppk[i] & 0xffu);
        rc4key[5 + i * 2] = static_cast<uint8_t>(ppk[i] >> 8);
    }
}

static inline void kwpa2_rc4_crypt(const uint8_t key[16], const uint8_t* in, uint8_t* out, size_t len) {
    uint8_t s[256];
    for (int i = 0; i < 256; ++i) s[i] = static_cast<uint8_t>(i);
    uint8_t j = 0;
    for (int i = 0; i < 256; ++i) {
        j = static_cast<uint8_t>(j + s[i] + key[i & 15]);
        uint8_t t = s[i]; s[i] = s[j]; s[j] = t;
    }
    uint8_t a = 0, b = 0;
    for (size_t k = 0; k < len; ++k) {
        a = static_cast<uint8_t>(a + 1);
        b = static_cast<uint8_t>(b + s[a]);
        uint8_t t = s[a]; s[a] = s[b]; s[b] = t;
        out[k] = static_cast<uint8_t>(in[k] ^ s[static_cast<uint8_t>(s[a] + s[b])]);
    }
}

static inline uint32_t kwpa2_crc32(const uint8_t* p, size_t len) {
    uint32_t c = 0xffffffffu;
    for (size_t i = 0; i < len; ++i) {
        c ^= p[i];
        for (int b = 0; b < 8; ++b) c = (c >> 1) ^ (0xedb88320u & static_cast<uint32_t>(-static_cast<int32_t>(c & 1u)));
    }
    return ~c;
}

static inline void kwpa2_michael_block(uint32_t* lp, uint32_t* rp) {
    uint32_t l = *lp, r = *rp;
    r ^= (l << 17) | (l >> 15); l += r;
    r ^= ((l & 0xff00ff00u) >> 8) | ((l & 0x00ff00ffu) << 8); l += r;
    r ^= (l << 3) | (l >> 29); l += r;
    r ^= (l >> 2) | (l << 30); l += r;
    *lp = l; *rp = r;
}

static inline void kwpa2_michael_mic(const uint8_t key[8], const uint8_t da[6], const uint8_t sa[6],
                                     uint8_t prio, const uint8_t* data, size_t len, uint8_t mic[8]) {
    uint32_t l = kwpa2_le32(key), r = kwpa2_le32(key + 4);
    uint8_t hdr[16];
    memcpy(hdr, da, 6); memcpy(hdr + 6, sa, 6);
    hdr[12] = prio; hdr[13] = 0; hdr[14] = 0; hdr[15] = 0;
    for (size_t i = 0; i < 16; i += 4) { l ^= kwpa2_le32(hdr + i); kwpa2_michael_block(&l, &r); }
    size_t pos = 0;
    while (pos + 4 <= len) { l ^= kwpa2_le32(data + pos); kwpa2_michael_block(&l, &r); pos += 4; }
    uint32_t tail = 0x5au;
    const size_t rem = len - pos;
    if (rem == 1)      tail = data[pos] | (0x5au << 8);
    else if (rem == 2) tail = data[pos] | (static_cast<uint32_t>(data[pos + 1]) << 8) | (0x5au << 16);
    else if (rem == 3) tail = data[pos] | (static_cast<uint32_t>(data[pos + 1]) << 8) | (static_cast<uint32_t>(data[pos + 2]) << 16) | (0x5au << 24);
    l ^= tail; kwpa2_michael_block(&l, &r);
    kwpa2_michael_block(&l, &r);
    kwpa2_put_le32(mic, l); kwpa2_put_le32(mic + 4, r);
}

static inline size_t kwpa2_tkip_encrypt(const uint8_t gtk[32], const uint8_t* plain, size_t plen,
                                        uint64_t tsc, uint8_t key_id, uint8_t* out, size_t cap) {
    if (plen < 24u || (plain[0] != 0x08u && plain[0] != 0x88u)) return 0;
    const size_t hlen = (plain[0] == 0x88u) ? 26u : 24u;
    if (plen < hlen) return 0;
    const size_t mlen = plen - hlen;
    if (hlen + 8u + mlen + 12u > cap) return 0;
    memcpy(out, plain, hlen);
    out[1] |= 0x40u;
    const uint16_t iv16 = static_cast<uint16_t>(tsc & 0xffffu);
    const uint32_t iv32 = static_cast<uint32_t>((tsc >> 16) & 0xffffffffu);
    uint8_t* iv = out + hlen;
    iv[0] = static_cast<uint8_t>(iv16 >> 8);
    iv[1] = static_cast<uint8_t>(((iv16 >> 8) | 0x20u) & 0x7fu);
    iv[2] = static_cast<uint8_t>(iv16 & 0xffu);
    iv[3] = static_cast<uint8_t>(((key_id & 3u) << 6) | 0x20u);
    iv[4] = static_cast<uint8_t>(iv32 & 0xffu);
    iv[5] = static_cast<uint8_t>((iv32 >> 8) & 0xffu);
    iv[6] = static_cast<uint8_t>((iv32 >> 16) & 0xffu);
    iv[7] = static_cast<uint8_t>((iv32 >> 24) & 0xffu);
    uint8_t* body = out + hlen + 8;
    memcpy(body, plain + hlen, mlen);
    const uint8_t prio = (plain[0] == 0x88u) ? static_cast<uint8_t>(plain[24] & 0x0fu) : 0u;
    const uint8_t* da = plain + 4;
    const uint8_t* sa = (plain[1] & 0x02u) ? (plain + 16) : (plain + 10);
    kwpa2_michael_mic(gtk + 16, da, sa, prio, plain + hlen, mlen, body + mlen);
    const uint32_t icv = kwpa2_crc32(body, mlen + 8);
    kwpa2_put_le32(body + mlen + 8, icv);
    uint8_t rc4key[16];
    kwpa2_tkip_mix(gtk, plain + 10, iv32, iv16, rc4key);
    kwpa2_rc4_crypt(rc4key, body, body, mlen + 12);
    return hlen + 8u + mlen + 12u;
}

static inline size_t kwpa2_tkip_decrypt(const uint8_t gtk[32], const uint8_t* enc, size_t elen,
                                        uint64_t* pn_out, uint8_t* key_id_out, uint8_t* out, size_t cap) {
    if (elen < 44u || (enc[0] != 0x08u && enc[0] != 0x88u) || !(enc[1] & 0x40u)) return 0;
    const size_t hlen = (enc[0] == 0x88u) ? 26u : 24u;
    if (elen < hlen + 20u) return 0;
    const uint8_t* iv = enc + hlen;
    if (!(iv[3] & 0x20u)) return 0;
    const uint8_t key_id = static_cast<uint8_t>(iv[3] >> 6);
    const uint16_t iv16 = static_cast<uint16_t>((static_cast<uint16_t>(iv[0]) << 8) | iv[2]);
    const uint32_t iv32 = static_cast<uint32_t>(iv[4]) | (static_cast<uint32_t>(iv[5]) << 8) |
                          (static_cast<uint32_t>(iv[6]) << 16) | (static_cast<uint32_t>(iv[7]) << 24);
    const uint64_t tsc = (static_cast<uint64_t>(iv32) << 16) | iv16;
    const size_t clen = elen - hlen - 8u;
    if (clen < 12u || hlen + clen > cap) return 0;
    const size_t mlen = clen - 12u;
    uint8_t rc4key[16];
    kwpa2_tkip_mix(gtk, enc + 10, iv32, iv16, rc4key);
    kwpa2_rc4_crypt(rc4key, enc + hlen + 8, out + hlen, clen);
    const uint32_t calc_icv = kwpa2_crc32(out + hlen, mlen + 8);
    uint8_t icv_bytes[4];
    kwpa2_put_le32(icv_bytes, calc_icv);
    if (!kwpa2_ct_eq(icv_bytes, out + hlen + mlen + 8, 4)) return 0;
    const uint8_t prio = (enc[0] == 0x88u) ? static_cast<uint8_t>(enc[24] & 0x0fu) : 0u;
    const uint8_t* da = enc + 4;
    const uint8_t* sa = (enc[1] & 0x02u) ? (enc + 16) : (enc + 10);
    uint8_t calc_mic[8];
    kwpa2_michael_mic(gtk + 16, da, sa, prio, out + hlen, mlen, calc_mic);
    if (!kwpa2_ct_eq(calc_mic, out + hlen + mlen, 8)) return 0;
    memcpy(out, enc, hlen);
    out[1] &= static_cast<uint8_t>(~0x40u);
    if (pn_out) *pn_out = tsc;
    if (key_id_out) *key_id_out = key_id;
    return hlen + mlen;
}

// ============================================================================
// RSN IE parser, handshake initialization, and EAPOL-Key state machine
// ============================================================================
static inline int kwpa2_parse_rsn_ex(const uint8_t* f, size_t n, uint8_t* group_cipher,
                                     uint8_t* akm_out, uint8_t* pmf_out) {
    if (n < 36u) return 0;
    static const uint8_t oui[3] = {0x00, 0x0f, 0xac};
    for (size_t i = 36u; i + 2u <= n; ) {
        const uint8_t id = f[i], len = f[i + 1];
        i += 2;
        if (len > n - i) break;
        if (id == 48u && len >= 20u && kwpa2_le16(f + i) == 1u) {
            const uint8_t* p = f + i;
            if (memcmp(p + 2, oui, 3) != 0) return 0;
            const uint8_t grp = p[5];
            if (grp != 4u && grp != 2u) return 0;
            size_t pos = 6;
            if (pos + 2u > len) return 0;
            const unsigned pc = kwpa2_le16(p + pos); pos += 2;
            if (pos + pc * 4u > len) return 0;
            int has_ccmp = 0;
            for (unsigned k = 0; k < pc; ++k) {
                if (memcmp(p + pos + k * 4, oui, 3) == 0 && p[pos + k * 4 + 3] == 4u) has_ccmp = 1;
            }
            pos += pc * 4u;
            if (!has_ccmp || pos + 2u > len) return 0;
            const unsigned ac = kwpa2_le16(p + pos); pos += 2;
            if (pos + ac * 4u > len) return 0;
            int has_psk = 0, has_psk256 = 0;
            for (unsigned k = 0; k < ac; ++k) {
                if (memcmp(p + pos + k * 4, oui, 3) == 0) {
                    if (p[pos + k * 4 + 3] == 2u) has_psk = 1;
                    else if (p[pos + k * 4 + 3] == 6u) has_psk256 = 1;
                }
            }
            pos += ac * 4u;
            const uint16_t rsn_caps = (pos + 2u <= len) ? kwpa2_le16(p + pos) : 0u;
            const int mfpr = (rsn_caps & 0x0040u) != 0;
            const int mfpc = (rsn_caps & 0x0080u) != 0;
            if (!has_psk && !has_psk256) return 0;
            uint8_t chosen_akm = 2u, use_pmf = 0u;
            if (mfpr) {
                chosen_akm = has_psk256 ? 6u : 2u;
                use_pmf = 1u;
            } else if (!has_psk && has_psk256) {
                chosen_akm = 6u;
                use_pmf = mfpc ? 1u : 0u;
            }
            if (group_cipher) *group_cipher = grp;
            if (akm_out) *akm_out = chosen_akm;
            if (pmf_out) *pmf_out = use_pmf;
            return 1;
        }
        i += len;
    }
    return 0;
}

static inline void kwpa2_build_rsn_ie_ex(uint8_t ie[22], uint8_t group_cipher, uint8_t akm, uint8_t pmf) {
    static const uint8_t tpl[22] = {
        48, 20, 0x01, 0x00,
        0x00, 0x0f, 0xac, 0x04,
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x02,
        0x00, 0x00
    };
    memcpy(ie, tpl, 22);
    ie[7] = group_cipher ? group_cipher : 4u;
    ie[19] = (akm == 6u) ? 6u : 2u;
    ie[20] = pmf ? 0x80u : 0x00u;
}

static inline int kwpa2_init_ex(kwpa2_state* w, const uint8_t* ssid, size_t ssid_len,
                                const uint8_t* key, size_t key_len, uint32_t key_type,
                                const uint8_t local[6], const uint8_t ap[6],
                                uint8_t group_cipher, uint8_t akm, uint8_t pmf) {
    kwpa2_wipe(w, sizeof(*w));
    if (group_cipher && group_cipher != 4u && group_cipher != 2u) return -1;
    if (akm && akm != 2u && akm != 6u) return -1;
    if (kwpa2_derive_pmk(key, key_len, key_type, ssid, ssid_len, w->pmk) != 0) return -1;
    memcpy(w->local, local, 6);
    memcpy(w->ap, ap, 6);
    w->group_cipher = group_cipher ? group_cipher : 4u;
    w->akm = (akm == 6u) ? 6u : 2u;
    w->pmf = pmf ? 1u : 0u;
    w->key_ver = (w->akm == 6u) ? 3u : 2u;
    kwpa2_build_rsn_ie_ex(w->rsn_ie, w->group_cipher, w->akm, w->pmf);
    kwpa2_random_bytes(w->snonce, sizeof(w->snonce));
    w->stage = KWPA2_WAIT_M1;
    return 0;
}

static inline bool kwpa2_is_eapol(const uint8_t* f, size_t n) {
    if (!f || n < 24u || (f[0] != 0x08u && f[0] != 0x88u)) return false;
    if (f[0] == 0x88u && (n < 26u || (f[24] & 0x80u))) return false;
    const size_t hdr = (f[0] == 0x88u) ? 26u : 24u;
    static const uint8_t snap[8] = {0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e};
    return n >= hdr + 8u && memcmp(f + hdr, snap, 8) == 0;
}

static inline size_t kwpa2_build_eapol(const kwpa2_state* w, uint16_t key_info,
                                       const uint8_t* nonce, const uint8_t* key_data, size_t kd_len,
                                       uint8_t* out, size_t cap) {
    const size_t eapol_len = 4u + 95u + kd_len;
    const size_t total = 32u + eapol_len;
    if (total > cap) return 0;
    memset(out, 0, total);
    out[0] = 0x08u; out[1] = 0x01u;
    memcpy(out + 4, w->ap, 6);
    memcpy(out + 10, w->local, 6);
    memcpy(out + 16, w->ap, 6);
    static const uint8_t snap[8] = {0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e};
    memcpy(out + 24, snap, 8);
    uint8_t* e = out + 32;
    e[0] = 1; e[1] = 3;
    kwpa2_put_be16(e + 2, static_cast<uint16_t>(95u + kd_len));
    e[4] = 2;
    kwpa2_put_be16(e + 5, key_info);
    kwpa2_put_be16(e + 7, 16u);
    memcpy(e + 9, w->replay, 8);
    if (nonce) memcpy(e + 17, nonce, 32);
    kwpa2_put_be16(e + 97, static_cast<uint16_t>(kd_len));
    if (kd_len && key_data) memcpy(e + 99, key_data, kd_len);
    uint8_t mic[16];
    kwpa2_eapol_mic(w, e, eapol_len, mic);
    memcpy(e + 81, mic, 16);
    return total;
}

static inline int kwpa2_extract_igtk(const uint8_t* kd, size_t len, uint8_t igtk[16], uint8_t* igtk_id) {
    static const uint8_t oui[4] = {0x00, 0x0f, 0xac, 0x09};
    for (size_t i = 0; i + 2u <= len; ) {
        const uint8_t tag = kd[i], l = kd[i + 1];
        if (tag == 0xdd && l == 0) break;
        i += 2;
        if (l > len - i) break;
        if (tag == 0xdd && l >= 28u && memcmp(kd + i, oui, 4) == 0) {
            *igtk_id = static_cast<uint8_t>(kd[i + 4] & 7u);
            memcpy(igtk, kd + i + 12, 16);
            return 1;
        }
        i += l;
    }
    return 0;
}

static inline int kwpa2_extract_gtk(const uint8_t* kd, size_t len, uint8_t group_cipher,
                                    uint8_t gtk[32], uint8_t* gtk_id, uint8_t* gtk_len) {
    static const uint8_t oui[4] = {0x00, 0x0f, 0xac, 0x01};
    const size_t want = (group_cipher == 2u) ? 32u : 16u;
    for (size_t i = 0; i + 2u <= len; ) {
        const uint8_t tag = kd[i], l = kd[i + 1];
        if (tag == 0xdd && l == 0) break;
        i += 2;
        if (l > len - i) break;
        if (tag == 0xdd && l >= 6u + want && memcmp(kd + i, oui, 4) == 0) {
            *gtk_id = static_cast<uint8_t>(kd[i + 4] & 3u);
            memcpy(gtk, kd + i + 6, want);
            if (gtk_len) *gtk_len = static_cast<uint8_t>(want);
            return 1;
        }
        i += l;
    }
    return 0;
}

static inline int kwpa2_on_eapol(kwpa2_state* w, const uint8_t* f, size_t n,
                                 uint8_t* reply, size_t cap, size_t* reply_len) {
    *reply_len = 0;
    if (w->stage == KWPA2_OFF || w->stage == KWPA2_FAILED) return 0;
    if (n < 32u + 99u || (f[0] != 0x08u && f[0] != 0x88u) || (f[1] & 0x87u) != 2u) return 0;
    if (memcmp(f + 4, w->local, 6) != 0 || memcmp(f + 10, w->ap, 6) != 0) return 0;
    const size_t off = (f[0] == 0x88u) ? 26u : 24u;
    static const uint8_t snap[8] = {0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e};
    if (n < off + 8u + 99u || memcmp(f + off, snap, 8) != 0) return 0;
    const uint8_t* e = f + off + 8;
    const size_t elen = n - off - 8u;
    if (e[1] != 3u) return 0;
    const size_t body_len = kwpa2_be16(e + 2);
    if (body_len < 95u || 4u + body_len > elen) return 0;
    const size_t msg_len = 4u + body_len;
    if (e[4] != 2u) return 0;
    const uint16_t ki = kwpa2_be16(e + 5);
    const uint64_t replay = kwpa2_be64(e + 9);
    const size_t kd_len = kwpa2_be16(e + 97);
    if (99u + kd_len > msg_len) return 0;
    const int pairwise = (ki & 0x0008u) != 0;
    const int install  = (ki & 0x0040u) != 0;
    const int ack      = (ki & 0x0080u) != 0;
    const int has_mic  = (ki & 0x0100u) != 0;
    const int secure   = (ki & 0x0200u) != 0;
    const int enc_kd   = (ki & 0x1000u) != 0;

    // M1: Pairwise + Ack, no MIC, no Install
    if (pairwise && ack && !has_mic && !install &&
        (w->stage == KWPA2_WAIT_M1 || w->stage == KWPA2_WAIT_M3)) {
        const int same_m1 = (w->last_key_kind == KWPA2_KEY_M1 && replay == w->replay_counter &&
                             memcmp(w->anonce, e + 17, 32) == 0);
        const int fresh_m1 = (w->last_key_kind == KWPA2_KEY_NONE || replay > w->replay_counter);
        if (replay < w->replay_counter ||
            (w->last_key_kind != KWPA2_KEY_NONE && replay == w->replay_counter && !same_m1))
            return 0;
        if (fresh_m1) {
            memcpy(w->replay, e + 9, 8);
            memcpy(w->anonce, e + 17, 32);
            if (w->akm == 6u) {
                const uint8_t v = static_cast<uint8_t>(ki & 7u);
                w->key_ver = (v == 0u || v == 3u) ? v : 3u;
            } else {
                w->key_ver = 2u;
            }
            uint8_t ptk[48];
            if (w->akm == 6u) kwpa2_derive_ptk_sha256(w->pmk, w->ap, w->local, w->anonce, w->snonce, ptk);
            else              kwpa2_derive_ptk_sha1(w->pmk, w->ap, w->local, w->anonce, w->snonce, ptk);
            memcpy(w->kck, ptk, 16);
            memcpy(w->kek, ptk + 16, 16);
            memcpy(w->tk, ptk + 32, 16);
            kwpa2_aes128_expand(w->tk, &w->tk_rk);
            kwpa2_wipe(ptk, sizeof(ptk));
        }
        *reply_len = kwpa2_build_eapol(w, static_cast<uint16_t>(0x0108u | w->key_ver),
                                       w->snonce, w->rsn_ie, sizeof(w->rsn_ie), reply, cap);
        if (!*reply_len) return 0;
        if (fresh_m1) {
            w->replay_counter = replay;
            w->last_key_kind = KWPA2_KEY_M1;
        }
        w->stage = KWPA2_WAIT_M3;
        w->m1_count++;
        return 1;
    }

    if (!has_mic || !ack || msg_len > 1024u) return 0;
    uint8_t tmp[1024], calc[16];
    memcpy(tmp, e, msg_len);
    memset(tmp + 81, 0, 16);
    kwpa2_eapol_mic(w, tmp, msg_len, calc);
    if (!kwpa2_ct_eq(calc, e + 81, 16)) return 0;

    // M3: Pairwise + Ack + MIC + Secure
    if (pairwise && secure && (w->stage == KWPA2_WAIT_M3 || w->stage == KWPA2_READY)) {
        if (memcmp(w->anonce, e + 17, 32) != 0) return 0;
        const int same_m3 = (w->last_key_kind == KWPA2_KEY_M3 && replay == w->replay_counter);
        if (w->stage == KWPA2_READY) {
            if (!same_m3) return 0;
            *reply_len = kwpa2_build_eapol(w, static_cast<uint16_t>(0x0308u | w->key_ver), nullptr, nullptr, 0, reply, cap);
            if (!*reply_len) return 0;
            w->m3_count++;
            return 2;
        }
        if (w->last_key_kind != KWPA2_KEY_M1 || replay <= w->replay_counter) return 0;
        memcpy(w->replay, e + 9, 8);
        if (enc_kd && kd_len >= 24u) {
            uint8_t plain[512]; size_t plen = 0;
            if (kwpa2_aes_unwrap(w->kek, e + 99, kd_len, plain, &plen) != 0) return 0;
            if (kwpa2_extract_gtk(plain, plen, w->group_cipher, w->gtk, &w->gtk_id, &w->gtk_len)) {
                w->have_gtk = 1;
                if (w->group_cipher == 4u) kwpa2_aes128_expand(w->gtk, &w->gtk_rk);
            }
            if (kwpa2_extract_igtk(plain, plen, w->igtk, &w->igtk_id)) w->have_igtk = 1;
            kwpa2_wipe(plain, sizeof(plain));
        }
        *reply_len = kwpa2_build_eapol(w, static_cast<uint16_t>(0x0308u | w->key_ver), nullptr, nullptr, 0, reply, cap);
        if (!*reply_len) return 0;
        w->replay_counter = replay;
        w->last_key_kind = KWPA2_KEY_M3;
        w->tx_pn = 1;
        memset(w->rx_pn_ucast, 0, sizeof(w->rx_pn_ucast));
        w->rx_pn_bcast = 0;
        w->stage = KWPA2_READY;
        w->m3_count++;
        return 2;
    }

    // Group Key M1 (GTK rotation)
    if (!pairwise && secure && enc_kd && w->stage == KWPA2_READY && kd_len >= 24u) {
        const int same_group = (w->last_key_kind == KWPA2_KEY_GROUP && replay == w->replay_counter);
        if (replay < w->replay_counter ||
            (replay == w->replay_counter && !same_group)) return 0;
        if (!same_group) {
            uint8_t plain[512]; size_t plen = 0;
            if (kwpa2_aes_unwrap(w->kek, e + 99, kd_len, plain, &plen) != 0) return 0;
            if (!kwpa2_extract_gtk(plain, plen, w->group_cipher, w->gtk, &w->gtk_id, &w->gtk_len)) {
                kwpa2_wipe(plain, sizeof(plain));
                return 0;
            }
            kwpa2_wipe(plain, sizeof(plain));
            if (w->group_cipher == 4u) kwpa2_aes128_expand(w->gtk, &w->gtk_rk);
            memcpy(w->replay, e + 9, 8);
        }
        *reply_len = kwpa2_build_eapol(w, static_cast<uint16_t>(0x0300u | w->key_ver), nullptr, nullptr, 0, reply, cap);
        if (!*reply_len) return 0;
        if (!same_group) {
            w->have_gtk = 1;
            w->rx_pn_bcast = 0;
            w->replay_counter = replay;
            w->last_key_kind = KWPA2_KEY_GROUP;
        }
        w->g1_count++;
        return 3;
    }
    return 0;
}
