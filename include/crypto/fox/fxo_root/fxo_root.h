/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/licence.html
 */

/*
 * fxo_root -- structural screening of key material.
 *
 * A public key is a value in an algebraic group; if that value happens to be
 * a perfect power, the discrete logarithm it encodes can be attacked through
 * root extraction instead of through the group.  This module rejects such
 * values and derives keys whose representation carries no such algebraic
 * relation.  Screening is a structural property check, not a substitute for
 * the hardness assumption of the group itself.
 */

#ifndef OSSL_CRYPTO_FOX_FXO_ROOT_H
# define OSSL_CRYPTO_FOX_FXO_ROOT_H
# pragma once

# include <stddef.h>
# include <stdint.h>

# include "crypto/fox/fxo_iso/fxo_iso.h"

# include "crypto/fox/fxo_big/fxo_big.h"

# ifdef  __cplusplus
extern "C" {
# endif

typedef struct {
    uint64_t attempts;          /* candidates generated        */
    uint64_t root_rejects;      /* perfect-power rejections    */
    uint64_t weight_rejects;    /* Hamming weight rejections   */
} FXO_ROOT_STATS;

/*
 * Returns 1 and stores the exponent k in *k_out when n == a^k for some
 * integer a >= 2 and 2 <= k <= max_k, 0 otherwise.  max_k is clamped to 64.
 */
int fxo_root_is_perfect_power(const FXO_BIG *n, unsigned max_k,
                              unsigned *k_out);

/*
 * Derive a bits-wide odd integer with the top bit set and a Hamming weight
 * inside 40%..60%, rejecting perfect powers of degree <= max_k.  The output
 * is the big-endian magnitude written to out, left padded to outlen bytes;
 * outlen must be at least (bits + 7) / 8.  The XOF stream is bound to the
 * caller's seed, so the same seed reproduces the same key.
 */
int fxo_root_derive(const void *seed, size_t seedlen, unsigned bits,
                    unsigned max_k, uint8_t *out, size_t outlen,
                    FXO_ROOT_STATS *stats);

# ifdef  __cplusplus
}
# endif

#endif
