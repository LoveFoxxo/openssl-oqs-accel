/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/licence.html
 */

/*
 * fxo_root -- perfect-power screening and structural key derivation.
 */

#include <string.h>

#include "crypto/fox/fxo_iso/fxo_iso.h"
#include "crypto/fox/fxo_big/fxo_big.h"
#include "crypto/fox/fxo_sha512x/fxo_sha512x.h"
#include "crypto/fox/fxo_root/fxo_root.h"

/*
 * Compare a^k with n without materialising a value much larger than n: as
 * soon as the running product exceeds the bit length of n, it is known to be
 * greater and the loop stops.
 */
static int pow_cmp(const FXO_BIG *a, unsigned k, const FXO_BIG *n)
{
    FXO_BIG acc, base;
    size_t limit = fxo_big_bitlen(n) + 33;
    unsigned i;
    int ret = 0;

    if (fxo_big_init(&acc) != FXO_OK || fxo_big_init(&base) != FXO_OK)
        return 0;
    if (fxo_big_set_u32(&acc, 1) != FXO_OK
        || fxo_big_copy(&base, a) != FXO_OK)
        goto end;
    for (i = 0; i < k; i++) {
        if (fxo_big_mul(&acc, &acc, &base) != FXO_OK)
            goto end;
        if (fxo_big_bitlen(&acc) > limit) {
            ret = 1;
            goto end;
        }
    }
    ret = fxo_big_cmp(&acc, n);
end:
    fxo_big_clear(&acc);
    fxo_big_clear(&base);
    return ret;
}

static int big_half(FXO_BIG *dst, const FXO_BIG *src)
{
    int ret = fxo_big_copy(dst, src);

    if (ret != FXO_OK)
        return ret;
    fxo_big_divmod_small(dst, 2);
    return FXO_OK;
}

static int big_step(FXO_BIG *dst, const FXO_BIG *src, int up)
{
    FXO_BIG one;
    int ret;

    if (fxo_big_init(&one) != FXO_OK)
        return FXO_EFAIL;
    ret = fxo_big_set_u32(&one, 1);
    if (ret == FXO_OK)
        ret = up ? fxo_big_add(dst, src, &one) : fxo_big_sub(dst, src, &one);
    fxo_big_clear(&one);
    return ret;
}

int fxo_root_is_perfect_power(const FXO_BIG *n, unsigned max_k,
                              unsigned *k_out)
{
    size_t bits;
    unsigned k;

    if (n == NULL || n->n == 0 || n->neg != 0)
        return 0;
    if (max_k > 64)
        max_k = 64;
    bits = fxo_big_bitlen(n);
    if (bits < 2)
        return 0;
    if (k_out != NULL)
        *k_out = 0;
    for (k = 2; k <= max_k; k++) {
        FXO_BIG lo, hi, mid, half;
        size_t hib = bits / k + 2;
        int found = 0, cmp;

        if (fxo_big_init(&lo) != FXO_OK || fxo_big_init(&hi) != FXO_OK
            || fxo_big_init(&mid) != FXO_OK || fxo_big_init(&half) != FXO_OK)
            return 0;
        if (fxo_big_set_u32(&lo, 2) != FXO_OK
            || fxo_big_set_u32(&hi, 1) != FXO_OK
            || fxo_big_set_bit(&hi, hib) != FXO_OK)
            goto next;
        while (fxo_big_cmp(&lo, &hi) <= 0) {
            /* mid = lo + (hi - lo) / 2 */
            if (fxo_big_sub(&mid, &hi, &lo) != FXO_OK
                || big_half(&half, &mid) != FXO_OK
                || fxo_big_add(&mid, &lo, &half) != FXO_OK)
                goto next;
            cmp = pow_cmp(&mid, k, n);
            if (cmp == 0) {
                found = 1;
                break;
            }
            if (cmp < 0) {
                if (big_step(&lo, &mid, 1) != FXO_OK)
                    goto next;
            } else {
                if (big_step(&hi, &mid, 0) != FXO_OK)
                    goto next;
            }
        }
next:
        fxo_big_clear(&lo);
        fxo_big_clear(&hi);
        fxo_big_clear(&mid);
        fxo_big_clear(&half);
        if (found) {
            if (k_out != NULL)
                *k_out = k;
            return 1;
        }
    }
    return 0;
}

int fxo_root_derive(const void *seed, size_t seedlen, unsigned bits,
                    unsigned max_k, uint8_t *out, size_t outlen,
                    FXO_ROOT_STATS *stats)
{
    static const char label[] = "FXO-ROOT-DERIVE-V1";
    size_t bytes;
    uint32_t counter = 0;
    unsigned tries;

    if ((seed == NULL && seedlen != 0) || out == NULL
        || bits < 64 || bits > 65536 || max_k < 2 || max_k > 64)
        return FXO_EINVAL;
    bytes = (bits + 7) / 8;
    if (outlen < bytes)
        return FXO_ERANGE;
    if (stats != NULL)
        memset(stats, 0, sizeof(*stats));
    for (tries = 0; tries < 4096; tries++) {
        FXO_XOF x;
        uint8_t buf[8192 + 8];
        uint8_t ctr[4];
        FXO_BIG n;
        size_t pop, i;

        if (bytes + 4 > sizeof(buf))
            return FXO_ERANGE;
        ctr[0] = (uint8_t)(counter >> 24);
        ctr[1] = (uint8_t)(counter >> 16);
        ctr[2] = (uint8_t)(counter >> 8);
        ctr[3] = (uint8_t)counter;
        counter++;
        if (stats != NULL)
            stats->attempts++;
        if (fxo_xof_init(&x, seed, seedlen, label) != FXO_OK)
            return FXO_EFAIL;
        if (fxo_xof_squeeze(&x, buf, bytes + 4) != FXO_OK) {
            fxo_xof_cleanup(&x);
            return FXO_EFAIL;
        }
        for (i = 0; i < 4; i++)
            buf[i] ^= ctr[i];
        /* exact width, odd, top bit set */
        buf[0] |= (uint8_t)(1U << ((bits - 1) % 8));
        buf[bytes - 1] |= 1U;
        if (fxo_big_init(&n) != FXO_OK) {
            fxo_xof_cleanup(&x);
            return FXO_EINVAL;
        }
        if (fxo_big_from_bytes(&n, buf, bytes) != FXO_OK) {
            fxo_big_clear(&n);
            fxo_xof_cleanup(&x);
            return FXO_ENOMEM;
        }
        if (fxo_big_bitlen(&n) != bits) {
            fxo_big_clear(&n);
            fxo_xof_cleanup(&x);
            if (stats != NULL)
                stats->weight_rejects++;
            continue;
        }
        pop = fxo_big_popcount(&n);
        if (pop * 10 < (size_t)bits * 4 || pop * 10 > (size_t)bits * 6) {
            fxo_big_clear(&n);
            fxo_xof_cleanup(&x);
            if (stats != NULL)
                stats->weight_rejects++;
            continue;
        }
        if (fxo_root_is_perfect_power(&n, max_k, NULL)) {
            fxo_big_clear(&n);
            fxo_xof_cleanup(&x);
            if (stats != NULL)
                stats->root_rejects++;
            continue;
        }
        memset(out, 0, outlen);
        if (fxo_big_to_bytes(&n, out + (outlen - bytes), bytes) != bytes) {
            fxo_big_clear(&n);
            fxo_xof_cleanup(&x);
            return FXO_EFAIL;
        }
        fxo_big_clear(&n);
        fxo_xof_cleanup(&x);
        fxo_iso_zero(buf, sizeof(buf));
        return FXO_OK;
    }
    return FXO_EFAIL;
}
