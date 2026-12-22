/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/licence.html
 */

/*
 * fxo_sample -- unbiased selection from a random stream.
 *
 * Every routine rejects rather than reduces: a modulo of a uniform word is
 * uniform only when the modulus divides 2^64, so values below the rejection
 * threshold are discarded and drawn again.  Nothing here depends on the
 * algebraic structure of the selected values, so no group enumeration can
 * correlate two draws.
 */

#ifndef OSSL_CRYPTO_FOX_FXO_SAMPLE_H
# define OSSL_CRYPTO_FOX_FXO_SAMPLE_H
# pragma once

# include <stddef.h>
# include <stdint.h>

# include "crypto/fox/fxo_iso/fxo_iso.h"

# ifdef  __cplusplus
extern "C" {
# endif

typedef int (*FXO_RNG_FN)(void *ctx, void *out, size_t len);

typedef struct {
    FXO_RNG_FN fn;
    void *ctx;
} FXO_RNG;

/* Uniform in [0, bound); bound must be non-zero. */
int fxo_sample_u64(FXO_RNG *rng, uint64_t bound, uint64_t *out);

/* Unbiased Fisher-Yates shuffle of count elements of elem bytes each. */
int fxo_sample_shuffle(FXO_RNG *rng, void *base, size_t count, size_t elem);

/* count distinct values in [0, range), written in draw order. */
int fxo_sample_distinct(FXO_RNG *rng, uint32_t range, uint32_t *out,
                        size_t count);

# ifdef  __cplusplus
}
# endif

#endif
