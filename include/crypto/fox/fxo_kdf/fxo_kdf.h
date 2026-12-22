/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/licence.html
 */

/*
 * fxo_kdf -- memory-hard key derivation for high value key files.
 *
 * The cost parameters select how much memory an attacker must hold per
 * guess.  Derivation is deterministic: the same password, salt and
 * parameters always produce the same bytes on every platform.
 */

#ifndef OSSL_CRYPTO_FOX_FXO_KDF_H
# define OSSL_CRYPTO_FOX_FXO_KDF_H
# pragma once

# include <stddef.h>
# include <stdint.h>

# include "crypto/fox/fxo_iso/fxo_iso.h"

# ifdef  __cplusplus
extern "C" {
# endif

# define FXO_KDF_MIN_M_KIB 64U
# define FXO_KDF_MAX_M_KIB 1048576U
# define FXO_KDF_MAX_T_COST 32U
# define FXO_KDF_SALT_MIN 16U

typedef struct {
    uint32_t m_kib;             /* memory, kibibytes   */
    uint32_t t_cost;            /* mixing passes       */
} FXO_KDF_PARAMS;

int fxo_kdf_params_check(const FXO_KDF_PARAMS *p);
int fxo_kdf_derive(const void *pass, size_t plen,
                   const void *salt, size_t slen,
                   const FXO_KDF_PARAMS *p, void *out, size_t outlen);

# ifdef  __cplusplus
}
# endif

#endif
