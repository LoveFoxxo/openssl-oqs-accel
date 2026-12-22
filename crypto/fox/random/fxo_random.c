/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/licence.html
 */

#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
# include <windows.h>
# include <bcrypt.h>
#else
# include <errno.h>
# include <stdio.h>
#endif

#include "crypto/fox/fxo_iso/fxo_iso.h"
#include "crypto/fox/fxo_sha512x/fxo_sha512x.h"
#include "crypto/fox/fxo_random/fxo_random.h"

#define DRBG_KEY_LEN 64
#define DRBG_RESEED_LIMIT (UINT64_C(1) << 48)

struct FXO_DRBG {
    uint8_t k[DRBG_KEY_LEN];
    uint8_t v[FXO_SHA512_DIGEST_LENGTH];
    uint64_t reseed_counter;
};

static void hmac_sha512(const uint8_t *key, size_t keylen,
                        const uint8_t *data, size_t datalen,
                        uint8_t out[FXO_SHA512_DIGEST_LENGTH])
{
    FXO_SHA512_CTX ctx;
    uint8_t ipad[FXO_SHA512_BLOCK_LENGTH];
    uint8_t opad[FXO_SHA512_BLOCK_LENGTH];
    uint8_t k0[FXO_SHA512_BLOCK_LENGTH];
    uint8_t inner[FXO_SHA512_DIGEST_LENGTH];
    size_t i;

    memset(k0, 0, sizeof(k0));
    if (keylen > sizeof(k0)) {
        fxo_sha512(key, keylen, k0);
    } else if (keylen != 0) {
        memcpy(k0, key, keylen);
    }
    for (i = 0; i < sizeof(k0); i++) {
        ipad[i] = (uint8_t)(k0[i] ^ 0x36);
        opad[i] = (uint8_t)(k0[i] ^ 0x5c);
    }
    fxo_sha512_init(&ctx);
    fxo_sha512_update(&ctx, ipad, sizeof(ipad));
    fxo_sha512_update(&ctx, data, datalen);
    fxo_sha512_final(&ctx, inner);
    fxo_sha512_init(&ctx);
    fxo_sha512_update(&ctx, opad, sizeof(opad));
    fxo_sha512_update(&ctx, inner, sizeof(inner));
    fxo_sha512_final(&ctx, out);
    fxo_iso_zero(k0, sizeof(k0));
    fxo_iso_zero(inner, sizeof(inner));
}

/*
 * update(seed): K = HMAC(K, V || 0x00 || seed); V = HMAC(K, V);
 * and, when a seed is present, the 0x01 branch that separates the two
 * halves of the construction.
 */
static void drbg_update(FXO_DRBG *d, const uint8_t *seed, size_t seedlen)
{
    uint8_t tmp[FXO_SHA512_DIGEST_LENGTH];

    if (seedlen > 256)
        seedlen = 256;              /* callers keep seeds short by design */
    /* HMAC needs the message contiguously, so build it in one buffer. */
    {
        uint8_t msg[FXO_SHA512_BLOCK_LENGTH + 1 + 256];
        size_t len = 0;

        memcpy(msg, d->v, sizeof(d->v));
        len += sizeof(d->v);
        msg[len++] = 0x00;
        if (seed != NULL && seedlen != 0) {
            memcpy(msg + len, seed, seedlen);
            len += seedlen;
        }
        hmac_sha512(d->k, sizeof(d->k), msg, len, tmp);
        memcpy(d->k, tmp, sizeof(d->k));
        hmac_sha512(d->k, sizeof(d->k), d->v, sizeof(d->v), d->v);
        if (seed != NULL && seedlen != 0) {
            len = 0;
            memcpy(msg, d->v, sizeof(d->v));
            len += sizeof(d->v);
            msg[len++] = 0x01;
            memcpy(msg + len, seed, seedlen);
            len += seedlen;
            hmac_sha512(d->k, sizeof(d->k), msg, len, tmp);
            memcpy(d->k, tmp, sizeof(d->k));
            hmac_sha512(d->k, sizeof(d->k), d->v, sizeof(d->v), d->v);
        }
        fxo_iso_zero(msg, sizeof(msg));
    }
    fxo_iso_zero(tmp, sizeof(tmp));
}

int fxo_drbg_new(FXO_DRBG **out, const void *entropy, size_t elen,
                 const void *nonce, size_t nlen,
                 const void *pers, size_t plen)
{
    FXO_DRBG *d;
    uint8_t seed[256];
    size_t len = 0;

    if (out == NULL || entropy == NULL || elen < 32
        || nonce == NULL || nlen < 16)
        return FXO_EINVAL;
    if (elen > 128 || nlen > 64 || plen > 64)
        return FXO_ERANGE;
    d = (FXO_DRBG *)fxo_iso_alloc(sizeof(*d));
    if (d == NULL)
        return FXO_ENOMEM;
    memset(d->k, 0, sizeof(d->k));
    memset(d->v, 0x01, sizeof(d->v));
    memcpy(seed + len, entropy, elen);
    len += elen;
    memcpy(seed + len, nonce, nlen);
    len += nlen;
    if (pers != NULL && plen != 0) {
        memcpy(seed + len, pers, plen);
        len += plen;
    }
    drbg_update(d, seed, len);
    d->reseed_counter = 1;
    fxo_iso_zero(seed, sizeof(seed));
    *out = d;
    return FXO_OK;
}

int fxo_drbg_reseed(FXO_DRBG *d, const void *entropy, size_t elen,
                    const void *add, size_t alen)
{
    uint8_t seed[256];
    size_t len = 0;

    if (d == NULL || entropy == NULL || elen < 32 || elen > 128)
        return FXO_EINVAL;
    if (add != NULL && alen > 64)
        return FXO_ERANGE;
    memcpy(seed, entropy, elen);
    len = elen;
    if (add != NULL && alen != 0) {
        memcpy(seed + len, add, alen);
        len += alen;
    }
    drbg_update(d, seed, len);
    d->reseed_counter = 1;
    fxo_iso_zero(seed, sizeof(seed));
    return FXO_OK;
}

int fxo_drbg_generate(FXO_DRBG *d, void *out, size_t len,
                      const void *add, size_t alen)
{
    uint8_t *p = (uint8_t *)out;

    if (d == NULL || (out == NULL && len != 0))
        return FXO_EINVAL;
    if (d->reseed_counter > DRBG_RESEED_LIMIT)
        return FXO_ESTATE;
    if (add != NULL && alen > 64)
        return FXO_ERANGE;
    if (len > (size_t)1 << 20)
        return FXO_ERANGE;
    while (len > 0) {
        size_t take = len < sizeof(d->v) ? len : sizeof(d->v);

        hmac_sha512(d->k, sizeof(d->k), d->v, sizeof(d->v), d->v);
        memcpy(p, d->v, take);
        p += take;
        len -= take;
    }
    drbg_update(d, (const uint8_t *)add, add == NULL ? 0 : alen);
    d->reseed_counter++;
    return FXO_OK;
}

void fxo_drbg_free(FXO_DRBG *d)
{
    if (d == NULL)
        return;
    fxo_iso_zero(d, sizeof(*d));
    fxo_iso_free(d, sizeof(*d));
}

int fxo_random_bytes(void *out, size_t len)
{
    if (out == NULL || len == 0)
        return FXO_EINVAL;
#if defined(_WIN32)
    if (BCryptGenRandom(NULL, (PUCHAR)out, (ULONG)len,
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        return FXO_EFAIL;
    return FXO_OK;
#else
    {
        FILE *f = fopen("/dev/urandom", "rb");
        size_t got;

        if (f == NULL)
            return FXO_EFAIL;
        got = fread(out, 1, len, f);
        fclose(f);
        return got == len ? FXO_OK : FXO_EFAIL;
    }
#endif
}

int fxo_random_selftest(void)
{
    uint8_t entropy[32], nonce[16], other[16];
    FXO_DRBG *a = NULL, *b = NULL, *c = NULL;
    uint8_t sa[1024], sb[1024], sc[1024];
    uint64_t ones = 0;
    size_t i, j;
    int ret = FXO_EFAIL;

    for (i = 0; i < sizeof(entropy); i++)
        entropy[i] = (uint8_t)(0x11U * (i & 0x0f));
    for (i = 0; i < sizeof(nonce); i++) {
        nonce[i] = (uint8_t)(i + 1);
        other[i] = (uint8_t)(0xf0U - i);
    }
    if (fxo_drbg_new(&a, entropy, sizeof(entropy), nonce, sizeof(nonce),
                     "selftest", 8) != FXO_OK
        || fxo_drbg_new(&b, entropy, sizeof(entropy), nonce, sizeof(nonce),
                        "selftest", 8) != FXO_OK
        || fxo_drbg_new(&c, entropy, sizeof(entropy), other, sizeof(other),
                        "selftest", 8) != FXO_OK)
        goto end;
    if (fxo_drbg_generate(a, sa, sizeof(sa), NULL, 0) != FXO_OK
        || fxo_drbg_generate(b, sb, sizeof(sb), NULL, 0) != FXO_OK
        || fxo_drbg_generate(c, sc, sizeof(sc), NULL, 0) != FXO_OK)
        goto end;
    if (memcmp(sa, sb, sizeof(sa)) != 0)
        goto end;                   /* determinism */
    if (memcmp(sa, sc, sizeof(sc)) == 0)
        goto end;                   /* divergence */
    for (i = 0; i < sizeof(sa); i++)
        for (j = 0; j < 8; j++)
            ones += (sa[i] >> j) & 1U;
    if (ones < sizeof(sa) * 8 / 100 * 45 || ones > sizeof(sa) * 8 / 100 * 55)
        goto end;                   /* monobit */
    for (i = 0; i + 8 <= sizeof(sa); i++)
        for (j = i + 1; j + 8 <= sizeof(sa); j++)
            if (memcmp(sa + i, sa + j, 8) == 0)
                goto end;           /* repeats */
    ret = FXO_OK;
end:
    fxo_drbg_free(a);
    fxo_drbg_free(b);
    fxo_drbg_free(c);
    fxo_iso_zero(sa, sizeof(sa));
    fxo_iso_zero(sb, sizeof(sb));
    fxo_iso_zero(sc, sizeof(sc));
    return ret;
}
