/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/licence.html
 */

/*
 * fxo_big -- arbitrary precision sign-magnitude integers and Gaussian
 * (complex) integers.
 *
 * The magnitude is a little-endian vector of 32 bit limbs, so the range is
 * bounded only by addressable memory, not by a fixed maximum such as 2^64 or
 * 2^128.  Every operation reports overflow of the size arithmetic before it
 * allocates, and every failure leaves the destination usable but empty.
 */

#ifndef OSSL_CRYPTO_FOX_FXO_BIG_H
# define OSSL_CRYPTO_FOX_FXO_BIG_H
# pragma once

# include <stddef.h>
# include <stdint.h>

# include "crypto/fox/fxo_iso/fxo_iso.h"

# ifdef  __cplusplus
extern "C" {
# endif

typedef struct {
    uint32_t *w;                /* little-endian magnitude */
    size_t n;                   /* limbs in use, 0 means zero */
    size_t cap;                 /* limbs allocated */
    int neg;                    /* sign, always 0 for zero */
} FXO_BIG;

typedef struct {
    FXO_BIG re;
    FXO_BIG im;
} FXO_CPLX;

int fxo_big_init(FXO_BIG *a);
void fxo_big_clear(FXO_BIG *a);
int fxo_big_reserve(FXO_BIG *a, size_t limbs);

int fxo_big_set_u64(FXO_BIG *a, uint64_t v);
int fxo_big_set_u32(FXO_BIG *a, uint32_t v);
int fxo_big_copy(FXO_BIG *d, const FXO_BIG *s);
int fxo_big_negate(FXO_BIG *a);

int fxo_big_is_zero(const FXO_BIG *a);
size_t fxo_big_bitlen(const FXO_BIG *a);
size_t fxo_big_popcount(const FXO_BIG *a);
int fxo_big_cmp_abs(const FXO_BIG *a, const FXO_BIG *b);
int fxo_big_cmp(const FXO_BIG *a, const FXO_BIG *b);

int fxo_big_add(FXO_BIG *r, const FXO_BIG *a, const FXO_BIG *b);
int fxo_big_sub(FXO_BIG *r, const FXO_BIG *a, const FXO_BIG *b);
int fxo_big_mul(FXO_BIG *r, const FXO_BIG *a, const FXO_BIG *b);
int fxo_big_shl(FXO_BIG *r, const FXO_BIG *a, size_t bits);
int fxo_big_pow(FXO_BIG *r, const FXO_BIG *a, unsigned k);

int fxo_big_mul_small(FXO_BIG *a, uint32_t m);
int fxo_big_add_small(FXO_BIG *a, uint32_t v);
uint32_t fxo_big_divmod_small(FXO_BIG *a, uint32_t d);

int fxo_big_set_bit(FXO_BIG *a, size_t bit);
int fxo_big_get_bit(const FXO_BIG *a, size_t bit);

size_t fxo_big_to_bytes(const FXO_BIG *a, uint8_t *out, size_t outlen);
int fxo_big_from_bytes(FXO_BIG *a, const uint8_t *in, size_t len);
int fxo_big_to_dec(const FXO_BIG *a, char *out, size_t outlen);
int fxo_big_from_dec(FXO_BIG *a, const char *s);

int fxo_cplx_init(FXO_CPLX *z);
void fxo_cplx_clear(FXO_CPLX *z);
int fxo_cplx_add(FXO_CPLX *r, const FXO_CPLX *a, const FXO_CPLX *b);
/* (a + bi)(c + di) = (ac - bd) + (ad + bc)i */
int fxo_cplx_mul(FXO_CPLX *r, const FXO_CPLX *a, const FXO_CPLX *b);

# ifdef  __cplusplus
}
# endif

#endif
