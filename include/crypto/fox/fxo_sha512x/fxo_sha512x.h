/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/licence.html
 */

/*
 * fxo_sha512x -- SHA-512 (FIPS 180-4) plus a counter-mode extendable output
 * function built on it.
 *
 * Capacity: the block counter is 128 bits wide, so a single XOF stream can
 * address 2^128 blocks (2^134 bytes).  The counter is part of the input, not
 * of a squeezed buffer, so the stream is a pure function of (key, label) and
 * of the byte position -- reproducing a prefix needs no state.
 */

#ifndef OSSL_CRYPTO_FOX_FXO_SHA512X_H
# define OSSL_CRYPTO_FOX_FXO_SHA512X_H
# pragma once

# include <stddef.h>
# include <stdint.h>

# include "crypto/fox/fxo_iso/fxo_iso.h"

# ifdef  __cplusplus
extern "C" {
# endif

# define FXO_SHA512_DIGEST_LENGTH 64
# define FXO_SHA512_BLOCK_LENGTH 128

typedef struct {
    uint64_t h[8];
    uint64_t nbits_hi;
    uint64_t nbits_lo;
    uint8_t buf[FXO_SHA512_BLOCK_LENGTH];
    size_t fill;
} FXO_SHA512_CTX;

int fxo_sha512_init(FXO_SHA512_CTX *ctx);
int fxo_sha512_update(FXO_SHA512_CTX *ctx, const void *data, size_t len);
int fxo_sha512_final(FXO_SHA512_CTX *ctx,
                     uint8_t out[FXO_SHA512_DIGEST_LENGTH]);
int fxo_sha512(const void *data, size_t len,
               uint8_t out[FXO_SHA512_DIGEST_LENGTH]);

/*
 * Extendable output.  A stream is bound to (key, label); both may be empty,
 * but the tuple (empty key, empty label) is a valid public stream and must
 * not be used where keying is required.
 */
typedef struct {
    uint8_t prefix[FXO_SHA512_DIGEST_LENGTH];
    uint8_t block[FXO_SHA512_DIGEST_LENGTH];
    uint64_t ctr_lo;
    uint64_t ctr_hi;
    size_t used;
} FXO_XOF;

int fxo_xof_init(FXO_XOF *x, const void *key, size_t keylen, const char *label);
int fxo_xof_squeeze(FXO_XOF *x, void *out, size_t len);
void fxo_xof_cleanup(FXO_XOF *x);

/*
 * Canonical tag: lowercase hex of the leading bytes of the XOF stream bound
 * to (key, label) over data.  taglen is the number of hex characters and
 * must be even; the tag is NUL terminated when taglen + 1 bytes are given.
 */
int fxo_xof_tag(const void *key, size_t keylen, const char *label,
                const void *data, size_t datalen,
                char *tag, size_t taglen);

# ifdef  __cplusplus
}
# endif

#endif
