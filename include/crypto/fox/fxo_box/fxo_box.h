/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/licence.html
 */

/*
 * fxo_box -- a sealed buffer for key material.
 *
 * The buffer lives between two inaccessible guard pages.  While sealed the
 * data page itself is PAGE_NOACCESS; it can only be opened with the process
 * capability, and it can be digested without ever exposing bytes.  Sealing
 * wipes the content, so the secret exists in plain form only inside an
 * explicit open/close window.
 *
 * Limitation, stated plainly: this raises the bar inside a process; it is
 * not a kernel boundary.  Code that can already call this API with the
 * capability, or read arbitrary process memory, is outside what a library
 * can stop -- that needs the OS isolation layer, not libcrypto.
 */

#ifndef OSSL_CRYPTO_FOX_FXO_BOX_H
# define OSSL_CRYPTO_FOX_FXO_BOX_H
# pragma once

# include <stddef.h>
# include <stdint.h>

# include "crypto/fox/fxo_iso/fxo_iso.h"

# ifdef  __cplusplus
extern "C" {
# endif

typedef struct FXO_BOX FXO_BOX;

/* Process capability, derived once from OS entropy. */
int fxo_box_capability(uint64_t *cap);

int fxo_box_new(FXO_BOX **out, size_t size);
size_t fxo_box_size(const FXO_BOX *b);
int fxo_box_open(FXO_BOX *b, uint64_t cap, void **data, size_t *size);
int fxo_box_close(FXO_BOX *b);
int fxo_box_write(FXO_BOX *b, uint64_t cap, size_t off, const void *src,
                  size_t len);
/* Digest without opening: the page is made readable for the hash only. */
int fxo_box_digest(FXO_BOX *b, uint8_t out[64]);
void fxo_box_free(FXO_BOX *b);

# ifdef  __cplusplus
}
# endif

#endif
