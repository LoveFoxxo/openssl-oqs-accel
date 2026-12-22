/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/licence.html
 */

#include <string.h>

#if defined(_WIN32)
# include <windows.h>
#else
# include <sys/mman.h>
# include <unistd.h>
#endif

#include "crypto/fox/fxo_iso/fxo_iso.h"
#include "crypto/fox/fxo_sha512x/fxo_sha512x.h"
#include "crypto/fox/fxo_random/fxo_random.h"
#include "crypto/fox/fxo_box/fxo_box.h"

struct FXO_BOX {
    void *base;
    size_t total;
    unsigned char *data;
    size_t size;
    int open;
    int locked;
};

static uint64_t cap_secret;
static volatile int32_t cap_state;

static size_t page_size(void)
{
#if defined(_WIN32)
    SYSTEM_INFO si;

    GetSystemInfo(&si);
    return (size_t)si.dwPageSize;
#else
    long ps = sysconf(_SC_PAGESIZE);

    return ps > 0 ? (size_t)ps : 4096U;
#endif
}

int fxo_box_capability(uint64_t *cap)
{
    if (cap == NULL)
        return FXO_EINVAL;
    if (fxo_iso_atomic_load(&cap_state) == 0) {
        uint8_t raw[8];
        uint64_t v;
        size_t i;

        if (fxo_random_bytes(raw, sizeof(raw)) != FXO_OK)
            return FXO_EFAIL;
        v = 0;
        for (i = 0; i < 8; i++)
            v = (v << 8) | raw[i];
        v ^= UINT64_C(0x9e3779b97f4a7c15);
        cap_secret = v | 1U;
        fxo_iso_atomic_store(&cap_state, 1);
    }
    *cap = cap_secret;
    return FXO_OK;
}

int fxo_box_new(FXO_BOX **out, size_t size)
{
    FXO_BOX *b;
    size_t ps = page_size();
    size_t pages, total;
#if !defined(_WIN32)
    size_t usable;
#endif

    if (out == NULL || size == 0)
        return FXO_EINVAL;
    if (size > (size_t)-1 - 2 * ps)
        return FXO_ERANGE;
    pages = (size + ps - 1) / ps;
    total = (pages + 2) * ps;
    b = (FXO_BOX *)fxo_iso_alloc(sizeof(*b));
    if (b == NULL)
        return FXO_ENOMEM;
#if defined(_WIN32)
    b->base = VirtualAlloc(NULL, total, MEM_RESERVE, PAGE_NOACCESS);
    if (b->base == NULL) {
        fxo_iso_free(b, sizeof(*b));
        return FXO_ENOMEM;
    }
    if (VirtualAlloc((unsigned char *)b->base + ps, pages * ps, MEM_COMMIT,
                     PAGE_READWRITE) == NULL) {
        VirtualFree(b->base, 0, MEM_RELEASE);
        fxo_iso_free(b, sizeof(*b));
        return FXO_ENOMEM;
    }
    b->locked = VirtualLock((unsigned char *)b->base + ps, pages * ps) != 0;
#else
    b->base = mmap(NULL, total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (b->base == MAP_FAILED) {
        fxo_iso_free(b, sizeof(*b));
        return FXO_ENOMEM;
    }
    usable = pages * ps;
    if (mprotect((unsigned char *)b->base + ps, usable,
                 PROT_READ | PROT_WRITE) != 0) {
        munmap(b->base, total);
        fxo_iso_free(b, sizeof(*b));
        return FXO_ENOMEM;
    }
    b->locked = mlock((unsigned char *)b->base + ps, usable) == 0;
#endif
    b->total = total;
    b->data = (unsigned char *)b->base + ps;
    b->size = size;
    b->open = 0;
    *out = b;
    return FXO_OK;
}

size_t fxo_box_size(const FXO_BOX *b)
{
    return b == NULL ? 0 : b->size;
}

static int box_protect(FXO_BOX *b, int mode)
{
    return fxo_iso_protect(b->data, b->size, mode);
}

int fxo_box_open(FXO_BOX *b, uint64_t cap, void **data, size_t *size)
{
    uint64_t expected;

    if (b == NULL || data == NULL || size == NULL)
        return FXO_EINVAL;
    if (fxo_box_capability(&expected) != FXO_OK)
        return FXO_EFAIL;
    if (!fxo_iso_ct_equal(&cap, &expected, sizeof(cap)))
        return FXO_EDENIED;
    if (b->open)
        return FXO_ESTATE;
    if (box_protect(b, FXO_PROT_RW) != FXO_OK)
        return FXO_EFAIL;
    b->open = 1;
    *data = b->data;
    *size = b->size;
    return FXO_OK;
}

int fxo_box_close(FXO_BOX *b)
{
    if (b == NULL)
        return FXO_EINVAL;
    fxo_iso_zero(b->data, b->size);
    b->open = 0;
    return box_protect(b, FXO_PROT_NONE) == FXO_OK ? FXO_OK : FXO_EFAIL;
}

int fxo_box_write(FXO_BOX *b, uint64_t cap, size_t off, const void *src,
                  size_t len)
{
    size_t limit;
    uint64_t expected_cap;

    if (b == NULL || (src == NULL && len != 0) || !b->open)
        return b == NULL ? FXO_EINVAL : FXO_ESTATE;
    if (fxo_box_capability(&expected_cap) != FXO_OK)
        return FXO_EFAIL;
    if (off > (size_t)-1 - len)
        return FXO_ERANGE;
    limit = off + len;
    if (limit > b->size)
        return FXO_ERANGE;
    if (!fxo_iso_ct_equal(&cap, &expected_cap, sizeof(cap)))
        return FXO_EDENIED;
    memcpy(b->data + off, src, len);
    return FXO_OK;
}

int fxo_box_digest(FXO_BOX *b, uint8_t out[64])
{
    int ret;

    if (b == NULL || out == NULL)
        return FXO_EINVAL;
    if (box_protect(b, FXO_PROT_RO) != FXO_OK)
        return FXO_EFAIL;
    ret = fxo_sha512(b->data, b->size, out);
    if (b->open) {
        (void)box_protect(b, FXO_PROT_RW);
    } else {
        (void)box_protect(b, FXO_PROT_NONE);
    }
    return ret;
}

void fxo_box_free(FXO_BOX *b)
{
    if (b == NULL)
        return;
    if (b->data != NULL) {
        (void)box_protect(b, FXO_PROT_RW);
        fxo_iso_zero(b->data, b->size);
    }
#if defined(_WIN32)
    if (b->locked)
        VirtualUnlock(b->data, b->size);
    if (b->base != NULL)
        VirtualFree(b->base, 0, MEM_RELEASE);
#else
    if (b->locked)
        munlock(b->data, b->size);
    if (b->base != NULL)
        munmap(b->base, b->total);
#endif
    fxo_iso_zero(b, sizeof(*b));
    fxo_iso_free(b, sizeof(*b));
}
