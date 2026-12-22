/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/licence.html
 */

#include <string.h>

#include "crypto/fox/fxo_iso/fxo_iso.h"
#include "crypto/fox/fxo_sample/fxo_sample.h"

int fxo_sample_u64(FXO_RNG *rng, uint64_t bound, uint64_t *out)
{
    uint64_t threshold, v;
    unsigned tries;

    if (rng == NULL || rng->fn == NULL || out == NULL || bound == 0)
        return FXO_EINVAL;
    /*
     * Lemire's threshold: reject the low (2^64 mod bound) values so that
     * v % bound is exactly uniform.
     */
    threshold = (uint64_t)0 - bound;
    threshold %= bound;
    for (tries = 0; tries < 1024; tries++) {
        if (rng->fn(rng->ctx, &v, sizeof(v)) != 0)
            return FXO_EFAIL;
        if (v >= threshold) {
            *out = v % bound;
            return FXO_OK;
        }
    }
    return FXO_EFAIL;
}

int fxo_sample_shuffle(FXO_RNG *rng, void *base, size_t count, size_t elem)
{
    unsigned char *p = (unsigned char *)base;
    unsigned char tmp[256];
    size_t i;

    if (rng == NULL || rng->fn == NULL || (base == NULL && count != 0)
        || (count > 1 && elem == 0))
        return FXO_EINVAL;
    if (elem > sizeof(tmp) && count > 1)
        return FXO_ERANGE;
    for (i = count; i > 1; i--) {
        uint64_t j;
        int ret = fxo_sample_u64(rng, (uint64_t)i, &j);

        if (ret != FXO_OK)
            return ret;
        if ((size_t)j != i - 1) {
            memcpy(tmp, p + i * elem - elem, elem);
            memcpy(p + i * elem - elem, p + (size_t)j * elem, elem);
            memcpy(p + (size_t)j * elem, tmp, elem);
        }
    }
    fxo_iso_zero(tmp, sizeof(tmp));
    return FXO_OK;
}

int fxo_sample_distinct(FXO_RNG *rng, uint32_t range, uint32_t *out,
                        size_t count)
{
    unsigned char *seen = NULL;
    size_t bytes, i;

    if (rng == NULL || rng->fn == NULL || out == NULL || range == 0
        || count > (size_t)range)
        return FXO_EINVAL;
    bytes = ((size_t)range + 7) / 8;
    seen = (unsigned char *)fxo_iso_alloc(bytes);
    if (seen == NULL)
        return FXO_ENOMEM;
    for (i = 0; i < count;) {
        uint64_t v;
        int ret = fxo_sample_u64(rng, range, &v);

        if (ret != FXO_OK) {
            fxo_iso_free(seen, bytes);
            return ret;
        }
        if ((seen[v >> 3] & (unsigned char)(1U << (v & 7))) != 0)
            continue;
        seen[v >> 3] |= (unsigned char)(1U << (v & 7));
        out[i++] = (uint32_t)v;
    }
    fxo_iso_free(seen, bytes);
    return FXO_OK;
}
