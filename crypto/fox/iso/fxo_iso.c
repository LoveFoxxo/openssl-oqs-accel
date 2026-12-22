/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/licence.html
 */

/*
 * fxo_iso -- the nine hardening dimensions.
 *
 * Every routine validates its inputs, reports a negative fxo_status and
 * changes nothing on failure.  No global mutable state, so the module is
 * safe to call from any thread.
 */

#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
# include <windows.h>
# if defined(_M_X64) || defined(_M_IX86)
#  include <emmintrin.h>
# endif
#else
# include <sys/mman.h>
# include <unistd.h>
#endif

#include "crypto/fox/fxo_iso/fxo_iso.h"

const char *fxo_status_string(int st)
{
    switch (st) {
    case FXO_OK:
        return "ok";
    case FXO_EFAIL:
        return "failure";
    case FXO_EINVAL:
        return "invalid argument";
    case FXO_ENOMEM:
        return "out of memory";
    case FXO_ERANGE:
        return "out of range";
    case FXO_EDENIED:
        return "denied";
    case FXO_ESTATE:
        return "bad state";
    default:
        return "unknown";
    }
}

/* -- dimension 1: memory safety ---------------------------------------- */

void fxo_iso_zero(void *p, size_t n)
{
#if defined(_WIN32)
    if (p != NULL && n != 0)
        SecureZeroMemory(p, n);
#else
    volatile unsigned char *v = (volatile unsigned char *)p;

    if (v == NULL)
        return;
    while (n-- > 0)
        *v++ = 0;
#endif
}

int fxo_iso_add_overflow_u64(uint64_t a, uint64_t b, uint64_t *r)
{
    if (r == NULL)
        return 1;
    if (a > UINT64_MAX - b)
        return 1;
    *r = a + b;
    return 0;
}

int fxo_iso_mul_overflow_u64(uint64_t a, uint64_t b, uint64_t *r)
{
    if (r == NULL)
        return 1;
    if (a != 0 && b > UINT64_MAX / a)
        return 1;
    *r = a * b;
    return 0;
}

int fxo_iso_mul_overflow_size(size_t a, size_t b, size_t *r)
{
    if (r == NULL)
        return 1;
    if (a != 0 && b > (size_t)-1 / a)
        return 1;
    *r = a * b;
    return 0;
}

/* -- dimension 2: storage safety --------------------------------------- */

#define FXO_HDR_MAGIC UINT64_C(0xf0f0a11c5ec0de01)

typedef struct {
    uint64_t magic;
    void *base;
    size_t total;
    size_t size;
    size_t align;
} FXO_HDR;

static size_t fxo_align_up(size_t v, size_t a)
{
    size_t rem;

    if (a == 0)
        return v;
    rem = v % a;
    return rem == 0 ? v : v + (a - rem);
}

void *fxo_iso_alloc(size_t size)
{
    return fxo_iso_alloc_aligned(size, sizeof(void *));
}

void *fxo_iso_alloc_aligned(size_t size, size_t align)
{
    FXO_HDR *h;
    unsigned char *base, *user;
    size_t total, off;

    if (size == 0 || align < sizeof(void *))
        return NULL;
    /* keep align a power of two so align_up stays exact */
    if ((align & (align - 1)) != 0)
        return NULL;
    if (fxo_iso_add_overflow_u64(sizeof(FXO_HDR), align - 1, &total) != 0
        || fxo_iso_add_overflow_u64(total, size, &total) != 0)
        return NULL;
    base = (unsigned char *)malloc((size_t)total);
    if (base == NULL)
        return NULL;
    user = base + sizeof(FXO_HDR);
    off = (size_t)((uintptr_t)user % align);
    if (off != 0)
        user += align - off;
    h = (FXO_HDR *)(user - sizeof(FXO_HDR));
    h->magic = FXO_HDR_MAGIC;
    h->base = base;
    h->total = (size_t)total;
    h->size = size;
    h->align = align;
    memset(user, 0, size);
    return user;
}

void fxo_iso_free(void *p, size_t size)
{
    FXO_HDR *h;

    if (p == NULL)
        return;
    h = (FXO_HDR *)((unsigned char *)p - sizeof(FXO_HDR));
    if (h->magic != FXO_HDR_MAGIC)
        return;                     /* not ours: never free blindly */
    /* the header owns the length, so a stale caller size cannot under-wipe */
    (void)size;
    fxo_iso_zero(p, h->size);
    h->magic = 0;
    free(h->base);
}

/* -- dimensions 3 and 4: page and cache protection --------------------- */

#if defined(_WIN32)

static DWORD fxo_win_prot(int mode)
{
    switch (mode) {
    case FXO_PROT_NONE:
        return PAGE_NOACCESS;
    case FXO_PROT_RO:
        return PAGE_READONLY;
    case FXO_PROT_RX:
        return PAGE_EXECUTE_READ;
    case FXO_PROT_RW:
    default:
        return PAGE_READWRITE;
    }
}

int fxo_iso_protect(void *p, size_t size, int mode)
{
    SYSTEM_INFO si;
    uintptr_t start, end;
    DWORD old;

    if (p == NULL || size == 0)
        return FXO_EINVAL;
    GetSystemInfo(&si);
    start = (uintptr_t)p & ~((uintptr_t)si.dwPageSize - 1);
    end = ((uintptr_t)p + size + si.dwPageSize - 1)
        & ~((uintptr_t)si.dwPageSize - 1);
    if (end <= start)
        return FXO_EINVAL;
    if (!VirtualProtect((void *)start, (SIZE_T)(end - start),
                        fxo_win_prot(mode), &old))
        return FXO_EFAIL;
    return FXO_OK;
}

int fxo_iso_lock(void *p, size_t size)
{
    if (p == NULL || size == 0)
        return FXO_EINVAL;
    return VirtualLock(p, size) ? FXO_OK : FXO_ENOMEM;
}

int fxo_iso_unlock(void *p, size_t size)
{
    if (p == NULL || size == 0)
        return FXO_EINVAL;
    return VirtualUnlock(p, size) ? FXO_OK : FXO_EFAIL;
}

#else

static int fxo_posix_prot(int mode)
{
    switch (mode) {
    case FXO_PROT_NONE:
        return PROT_NONE;
    case FXO_PROT_RO:
        return PROT_READ;
    case FXO_PROT_RX:
        return PROT_READ | PROT_EXEC;
    case FXO_PROT_RW:
    default:
        return PROT_READ | PROT_WRITE;
    }
}

int fxo_iso_protect(void *p, size_t size, int mode)
{
    long ps = sysconf(_SC_PAGESIZE);
    uintptr_t start, end;

    if (p == NULL || size == 0 || ps <= 0)
        return FXO_EINVAL;
    start = (uintptr_t)p & ~((uintptr_t)ps - 1);
    end = ((uintptr_t)p + size + (uintptr_t)ps - 1) & ~((uintptr_t)ps - 1);
    return mprotect((void *)start, end - start, fxo_posix_prot(mode)) == 0
        ? FXO_OK : FXO_EFAIL;
}

int fxo_iso_lock(void *p, size_t size)
{
    if (p == NULL || size == 0)
        return FXO_EINVAL;
    return mlock(p, size) == 0 ? FXO_OK : FXO_ENOMEM;
}

int fxo_iso_unlock(void *p, size_t size)
{
    if (p == NULL || size == 0)
        return FXO_EINVAL;
    return munlock(p, size) == 0 ? FXO_OK : FXO_EFAIL;
}

#endif

void fxo_iso_scrub(void *p, size_t size)
{
    unsigned char *b = (unsigned char *)p;

    if (b == NULL || size == 0)
        return;
    fxo_iso_zero(b, size);
#if (defined(_M_X64) || defined(_M_IX86) || defined(__x86_64__) \
     || defined(__i386__)) && defined(_MSC_VER)
    {
        size_t i;

        for (i = 0; i < size; i += 64)
            _mm_clflush(b + i);
    }
#endif
}

void fxo_iso_barrier(void)
{
#if defined(_MSC_VER)
    _ReadWriteBarrier();
    MemoryBarrier();
#else
    __asm__ __volatile__("" ::: "memory");
#endif
}

/* -- dimensions 6 and 9: constant time and atomicity ------------------- */

int fxo_iso_ct_equal(const void *a, const void *b, size_t n)
{
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;
    uint32_t diff = 0;
    size_t i;

    if (a == NULL || b == NULL)
        return 0;
    for (i = 0; i < n; i++)
        diff |= (uint32_t)(pa[i] ^ pb[i]);
    /* diff == 0 -> 1, otherwise 0, without a branch. */
    return (int)(1U & ((diff - 1U) >> 8));
}

uint8_t fxo_iso_ct_mask_u8(uint8_t bit)
{
    return (uint8_t)(0U - (uint32_t)(bit & 1U));
}

uint8_t fxo_iso_ct_select_u8(uint8_t bit, uint8_t a, uint8_t b)
{
    uint8_t m = fxo_iso_ct_mask_u8(bit);

    return (uint8_t)(b ^ (m & (uint8_t)(a ^ b)));
}

#if defined(_WIN32)

int32_t fxo_iso_atomic_load(const volatile int32_t *p)
{
    return (int32_t)InterlockedCompareExchange((volatile LONG *)p, 0, 0);
}

void fxo_iso_atomic_store(volatile int32_t *p, int32_t v)
{
    InterlockedExchange((volatile LONG *)p, (LONG)v);
}

int32_t fxo_iso_atomic_add(volatile int32_t *p, int32_t v)
{
    return (int32_t)InterlockedExchangeAdd((volatile LONG *)p, (LONG)v) + v;
}

int32_t fxo_iso_atomic_cas(volatile int32_t *p, int32_t expected,
                           int32_t desired)
{
    return (int32_t)InterlockedCompareExchange((volatile LONG *)p,
                                               (LONG)desired, (LONG)expected);
}

#else

int32_t fxo_iso_atomic_load(const volatile int32_t *p)
{
    return __atomic_load_n(p, __ATOMIC_ACQUIRE);
}

void fxo_iso_atomic_store(volatile int32_t *p, int32_t v)
{
    __atomic_store_n(p, v, __ATOMIC_RELEASE);
}

int32_t fxo_iso_atomic_add(volatile int32_t *p, int32_t v)
{
    return __atomic_add_fetch(p, v, __ATOMIC_SEQ_CST);
}

int32_t fxo_iso_atomic_cas(volatile int32_t *p, int32_t expected,
                           int32_t desired)
{
    __atomic_compare_exchange_n(p, &expected, desired, 0,
                                __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return expected;
}

#endif
