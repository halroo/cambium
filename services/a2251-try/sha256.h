/* SPDX-License-Identifier: MIT */
#ifndef A2251_SHA256_H
#define A2251_SHA256_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __APPLE__
#include <CommonCrypto/CommonDigest.h>

typedef CC_SHA256_CTX a2251_sha256_ctx;

static inline void a2251_sha256_init(a2251_sha256_ctx *ctx)
{
    CC_SHA256_Init(ctx);
}

static inline void a2251_sha256_update(a2251_sha256_ctx *ctx, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    while (len > 0) {
        CC_LONG chunk = len > 0x40000000UL ? (CC_LONG)0x40000000UL : (CC_LONG)len;
        CC_SHA256_Update(ctx, p, chunk);
        p += chunk;
        len -= (size_t)chunk;
    }
}

static inline void a2251_sha256_final(a2251_sha256_ctx *ctx, uint8_t out[32])
{
    CC_SHA256_Final(out, ctx);
}

#else /* !__APPLE__ */

typedef struct {
    uint32_t state[8];
    uint64_t bitcount;
    uint8_t buffer[64];
    size_t buflen;
} a2251_sha256_ctx;

static inline uint32_t a2251_rotr32(uint32_t x, unsigned int n)
{
    return (x >> n) | (x << (32U - n));
}

static inline void a2251_sha256_transform(uint32_t state[8], const uint8_t block[64])
{
    static const uint32_t k[64] = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
        0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
        0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
        0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
        0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
        0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
        0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
        0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
        0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
    };
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = a2251_rotr32(w[i - 15], 7) ^ a2251_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = a2251_rotr32(w[i - 2], 17) ^ a2251_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = a2251_rotr32(e, 6) ^ a2251_rotr32(e, 11) ^ a2251_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + k[i] + w[i];
        uint32_t S0 = a2251_rotr32(a, 2) ^ a2251_rotr32(a, 13) ^ a2251_rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

static inline void a2251_sha256_init(a2251_sha256_ctx *ctx)
{
    ctx->state[0] = 0x6a09e667U;
    ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U;
    ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU;
    ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU;
    ctx->state[7] = 0x5be0cd19U;
    ctx->bitcount = 0;
    ctx->buflen = 0;
}

static inline void a2251_sha256_update(a2251_sha256_ctx *ctx, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    ctx->bitcount += (uint64_t)len * 8ULL;

    if (ctx->buflen > 0) {
        size_t take = 64U - ctx->buflen;
        if (take > len)
            take = len;
        memcpy(ctx->buffer + ctx->buflen, p, take);
        ctx->buflen += take;
        p += take;
        len -= take;
        if (ctx->buflen == 64U) {
            a2251_sha256_transform(ctx->state, ctx->buffer);
            ctx->buflen = 0;
        }
    }
    while (len >= 64U) {
        a2251_sha256_transform(ctx->state, p);
        p += 64U;
        len -= 64U;
    }
    if (len > 0) {
        memcpy(ctx->buffer, p, len);
        ctx->buflen = len;
    }
}

static inline void a2251_sha256_final(a2251_sha256_ctx *ctx, uint8_t out[32])
{
    ctx->buffer[ctx->buflen++] = 0x80U;
    if (ctx->buflen > 56U) {
        memset(ctx->buffer + ctx->buflen, 0, 64U - ctx->buflen);
        a2251_sha256_transform(ctx->state, ctx->buffer);
        ctx->buflen = 0;
    }
    memset(ctx->buffer + ctx->buflen, 0, 56U - ctx->buflen);
    for (int i = 0; i < 8; ++i)
        ctx->buffer[56 + i] = (uint8_t)(ctx->bitcount >> (56 - i * 8));
    a2251_sha256_transform(ctx->state, ctx->buffer);

    for (int i = 0; i < 8; ++i) {
        out[i * 4]     = (uint8_t)(ctx->state[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(ctx->state[i]);
    }
    memset(ctx, 0, sizeof(*ctx));
}

#endif /* __APPLE__ */

static inline void a2251_sha256_buf(const void *data, size_t len, uint8_t out[32])
{
    a2251_sha256_ctx ctx;
    a2251_sha256_init(&ctx);
    a2251_sha256_update(&ctx, data, len);
    a2251_sha256_final(&ctx, out);
}

static inline void a2251_hex_encode(const uint8_t *in, size_t len, char *out)
{
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        out[i * 2]     = hex[in[i] >> 4];
        out[i * 2 + 1] = hex[in[i] & 0x0f];
    }
    out[len * 2] = '\0';
}

#endif /* A2251_SHA256_H */
