/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/licence.html
 */

/*
 * fxo_iso -- the nine standard hardening dimensions used by every other
 * fxo module.  Internal only: nothing here is exported from libcrypto, so
 * the OpenSSL public ABI and API remain byte-identical to upstream.
 */

#ifndef OSSL_CRYPTO_FOX_FXO_ISO_H
# define OSSL_CRYPTO_FOX_FXO_ISO_H
# pragma once

# include <stddef.h>
# include <stdint.h>

# ifdef  __cplusplus
extern "C" {
# endif

# define FXO_ABI_VERSION 1

/* Negative codes are failures; success is exactly zero. */
typedef enum {
    FXO_OK = 0,
    FXO_EFAIL = -1,     /* generic failure                       */
    FXO_EINVAL = -2,    /* caller error, nothing was modified    */
    FXO_ENOMEM = -3,    /* allocation or locking failure         */
    FXO_ERANGE = -4,    /* value or size out of bounds           */
    FXO_EDENIED = -5,   /* capability check failed               */
    FXO_ESTATE = -6     /* object in the wrong state             */
} fxo_status;

const char *fxo_status_string(int st);

/* -- dimension 1: memory safety ---------------------------------------- */
/* Zeroing that the compiler may not elide, plus checked arithmetic. */
void fxo_iso_zero(void *p, size_t n);
int fxo_iso_add_overflow_u64(uint64_t a, uint64_t b, uint64_t *r);
int fxo_iso_mul_overflow_u64(uint64_t a, uint64_t b, uint64_t *r);
int fxo_iso_mul_overflow_size(size_t a, size_t b, size_t *r);

/* -- dimension 2: storage safety --------------------------------------- */
/* Zeroed on allocation, wiped and checked on release. */
void *fxo_iso_alloc(size_t size);
void *fxo_iso_alloc_aligned(size_t size, size_t align);
void fxo_iso_free(void *p, size_t size);

/* -- dimensions 3 and 4: page and cache protection --------------------- */
# define FXO_PROT_NONE 0
# define FXO_PROT_RO   1
# define FXO_PROT_RW   2
# define FXO_PROT_RX   3
int fxo_iso_protect(void *p, size_t size, int mode);
int fxo_iso_lock(void *p, size_t size);
int fxo_iso_unlock(void *p, size_t size);
void fxo_iso_scrub(void *p, size_t size);
void fxo_iso_barrier(void);

/* -- dimensions 6 and 9: constant time, atomicity ---------------------- */
int fxo_iso_ct_equal(const void *a, const void *b, size_t n);
uint8_t fxo_iso_ct_mask_u8(uint8_t bit);
uint8_t fxo_iso_ct_select_u8(uint8_t bit, uint8_t a, uint8_t b);

int32_t fxo_iso_atomic_load(const volatile int32_t *p);
void fxo_iso_atomic_store(volatile int32_t *p, int32_t v);
int32_t fxo_iso_atomic_add(volatile int32_t *p, int32_t v);
int32_t fxo_iso_atomic_cas(volatile int32_t *p, int32_t expected,
                           int32_t desired);

# ifdef  __cplusplus
}
# endif

#endif
