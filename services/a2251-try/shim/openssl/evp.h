/* SPDX-License-Identifier: MIT */
/*
 * Independent minimal SHA-256 digest adapter header for tools/ext4-casefold.c.
 * Dispatches to sha256.h (CommonCrypto on macOS, self-contained FIPS 180-4 on Linux);
 * contains no OpenSSL code.
 */
#ifndef A2251_SHIM_OPENSSL_EVP_H
#define A2251_SHIM_OPENSSL_EVP_H

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include "../../sha256.h"

#define EVP_MAX_MD_SIZE 64

typedef struct {
    a2251_sha256_ctx ctx;
} EVP_MD_CTX;

typedef int EVP_MD;

static inline const EVP_MD *EVP_sha256(void)
{
    static const EVP_MD md = 256;
    return &md;
}

static inline EVP_MD_CTX *EVP_MD_CTX_new(void)
{
    return (EVP_MD_CTX *)calloc(1, sizeof(EVP_MD_CTX));
}

static inline void EVP_MD_CTX_free(EVP_MD_CTX *ctx)
{
    free(ctx);
}

static inline int EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *type, void *impl)
{
    (void)impl;
    if (!ctx || !type)
        return 0;
    a2251_sha256_init(&ctx->ctx);
    return 1;
}

static inline int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *d, size_t cnt)
{
    if (!ctx)
        return 0;
    a2251_sha256_update(&ctx->ctx, d, cnt);
    return 1;
}

static inline int EVP_DigestFinal_ex(EVP_MD_CTX *ctx, unsigned char *md, unsigned int *s)
{
    if (!ctx || !md)
        return 0;
    a2251_sha256_final(&ctx->ctx, md);
    if (s)
        *s = 32U;
    return 1;
}

#ifdef __APPLE__
static inline void *a2251_reallocarray(void *ptr, size_t nmemb, size_t size)
{
    if (size != 0 && nmemb > SIZE_MAX / size) {
        errno = ENOMEM;
        return NULL;
    }
    return realloc(ptr, nmemb * size);
}
#define reallocarray a2251_reallocarray
#endif

#endif /* A2251_SHIM_OPENSSL_EVP_H */
