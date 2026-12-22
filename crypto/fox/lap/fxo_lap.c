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
#include "crypto/fox/fxo_lap/fxo_lap.h"

static void pascal_row(uint32_t k, uint32_t *row)
{
    uint64_t c = 1;
    uint32_t j;

    for (j = 0; j <= k; j++) {
        row[j] = (uint32_t)c;
        c = c * (k - j) / (j + 1);
    }
}

/* d^-1 mod 2^32 for odd d, by Newton iteration (5 steps double the bits). */
static uint32_t odd_inverse(uint32_t d)
{
    uint32_t x = d;
    int i;

    for (i = 0; i < 5; i++)
        x *= 2U - d * x;
    return x;
}

static uint32_t pow_u32(uint32_t base, size_t exp)
{
    uint32_t acc = 1;

    while (exp != 0) {
        if ((exp & 1) != 0)
            acc *= base;
        base *= base;
        exp >>= 1;
    }
    return acc;
}

int fxo_lap_forward(const uint32_t *in, size_t lanes, uint32_t decay,
                    uint32_t *out)
{
    uint32_t tmp[FXO_LAP_MAX_LANES];
    uint32_t inv;
    uint32_t row[FXO_LAP_MAX_LANES];
    size_t k, j;

    if (in == NULL || out == NULL || lanes == 0
        || lanes > FXO_LAP_MAX_LANES || (decay & 1U) == 0)
        return FXO_EINVAL;
    inv = odd_inverse(decay);
    for (k = 0; k < lanes; k++) {
        uint32_t acc = 0;

        memset(row, 0, sizeof(row));
        pascal_row((uint32_t)k, row);
        for (j = 0; j <= k; j++)
            acc = (uint32_t)((acc + (uint64_t)row[j] * in[j]) & 0xffffffffU);
        /* divide by decay^k */
        tmp[k] = acc * pow_u32(inv, k);
    }
    memcpy(out, tmp, lanes * sizeof(uint32_t));
    fxo_iso_zero(tmp, sizeof(tmp));
    return FXO_OK;
}

int fxo_lap_inverse(const uint32_t *in, size_t lanes, uint32_t decay,
                    uint32_t *out)
{
    uint32_t tmp[FXO_LAP_MAX_LANES];
    uint32_t row[FXO_LAP_MAX_LANES];
    size_t k, j;

    if (in == NULL || out == NULL || lanes == 0
        || lanes > FXO_LAP_MAX_LANES || (decay & 1U) == 0)
        return FXO_EINVAL;
    for (j = 0; j < lanes; j++) {
        uint32_t acc = 0;

        memset(row, 0, sizeof(row));
        pascal_row((uint32_t)j, row);
        for (k = 0; k <= j; k++) {
            uint32_t coef = row[k];

            if (((j - k) & 1U) != 0)
                coef = (uint32_t)0 - coef;
            coef *= pow_u32(decay, k);
            acc = (uint32_t)((acc + (uint64_t)coef * in[k]) & 0xffffffffU);
        }
        tmp[j] = acc;
    }
    memcpy(out, tmp, lanes * sizeof(uint32_t));
    fxo_iso_zero(tmp, sizeof(tmp));
    return FXO_OK;
}

int fxo_lap_forward_cplx(const uint32_t *re, const uint32_t *im, size_t lanes,
                         uint32_t decay, uint32_t *out_re, uint32_t *out_im)
{
    int ret;

    if (re == NULL || im == NULL || out_re == NULL || out_im == NULL)
        return FXO_EINVAL;
    ret = fxo_lap_forward(re, lanes, decay, out_re);
    if (ret == FXO_OK)
        ret = fxo_lap_forward(im, lanes, decay, out_im);
    return ret;
}

int fxo_lap_inverse_cplx(const uint32_t *re, const uint32_t *im, size_t lanes,
                         uint32_t decay, uint32_t *out_re, uint32_t *out_im)
{
    int ret;

    if (re == NULL || im == NULL || out_re == NULL || out_im == NULL)
        return FXO_EINVAL;
    ret = fxo_lap_inverse(re, lanes, decay, out_re);
    if (ret == FXO_OK)
        ret = fxo_lap_inverse(im, lanes, decay, out_im);
    return ret;
}
