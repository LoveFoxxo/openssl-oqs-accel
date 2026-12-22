/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/licence.html
 */

/*
 * fxo_lap -- reversible complex-valued lane transform.
 *
 * The transform is the binomial (Pascal) transform with a geometric decay
 * applied to each coefficient, i.e. the discrete analogue of the Laplace
 * transform: coefficient k of a sequence x is
 *
 *     y_k = d^-k * sum_{j<=k} C(k,j) x_j   (mod 2^32)
 *
 * Both steps are linear maps over Z/2^32: the Pascal matrix is unimodular
 * (determinant +-1) and d is odd, so d^-k exists and the inverse is exact.
 * Coefficients are unsigned 32 bit lanes, so the transform applies limb-wise
 * to arbitrary precision magnitudes from fxo_big.
 */

#ifndef OSSL_CRYPTO_FOX_FXO_LAP_H
# define OSSL_CRYPTO_FOX_FXO_LAP_H
# pragma once

# include <stddef.h>
# include <stdint.h>

# include "crypto/fox/fxo_iso/fxo_iso.h"

# ifdef  __cplusplus
extern "C" {
# endif

# define FXO_LAP_MAX_LANES 32

/*
 * decay must be odd; lanes in [1, FXO_LAP_MAX_LANES].  In-place operation is
 * allowed (out may equal in).
 */
int fxo_lap_forward(const uint32_t *in, size_t lanes, uint32_t decay,
                    uint32_t *out);
int fxo_lap_inverse(const uint32_t *in, size_t lanes, uint32_t decay,
                    uint32_t *out);

/* Re and imaginary parts transformed independently in the complex plane. */
int fxo_lap_forward_cplx(const uint32_t *re, const uint32_t *im, size_t lanes,
                         uint32_t decay, uint32_t *out_re, uint32_t *out_im);
int fxo_lap_inverse_cplx(const uint32_t *re, const uint32_t *im, size_t lanes,
                         uint32_t decay, uint32_t *out_re, uint32_t *out_im);

# ifdef  __cplusplus
}
# endif

#endif
