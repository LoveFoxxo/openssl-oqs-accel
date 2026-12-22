/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/licence.html
 */

/*
 * fxo_random -- HMAC-SHA-512 deterministic random bit generator.
 *
 * The construction follows the hash_DRBG shape of SP 800-90A: key and value
 * are updated after every request, and a reseed counter caps the number of
 * bytes drawn from one seed.  Because the generator is deterministic, a given
 * (entropy, nonce, personalisation) triple reproduces the same stream, which
 * is what makes the randomness tests checkable rather than anecdotal.
 */

#ifndef OSSL_CRYPTO_FOX_FXO_RANDOM_H
# define OSSL_CRYPTO_FOX_FXO_RANDOM_H
# pragma once

# include <stddef.h>
# include <stdint.h>

# include "crypto/fox/fxo_iso/fxo_iso.h"

# ifdef  __cplusplus
extern "C" {
# endif

typedef struct FXO_DRBG FXO_DRBG;

/* entropy >= 32 bytes, nonce >= 16 bytes */
int fxo_drbg_new(FXO_DRBG **out, const void *entropy, size_t elen,
                 const void *nonce, size_t nlen,
                 const void *pers, size_t plen);
int fxo_drbg_reseed(FXO_DRBG *d, const void *entropy, size_t elen,
                    const void *add, size_t alen);
int fxo_drbg_generate(FXO_DRBG *d, void *out, size_t len,
                      const void *add, size_t alen);
void fxo_drbg_free(FXO_DRBG *d);

/* Operating system entropy: BCryptGenRandom or /dev/urandom. */
int fxo_random_bytes(void *out, size_t len);

/* Determinism, divergence, monobit and repeat checks. */
int fxo_random_selftest(void);

# ifdef  __cplusplus
}
# endif

#endif
