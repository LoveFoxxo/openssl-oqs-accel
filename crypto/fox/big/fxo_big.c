/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/licence.html
 */

#include <stdlib.h>
#include <string.h>

#include "crypto/fox/fxo_iso/fxo_iso.h"
#include "crypto/fox/fxo_big/fxo_big.h"

#define FXO_BIG_LIMB_BITS 32

static int big_ensure(FXO_BIG *a, size_t limbs)
{
    uint32_t *nw;
    size_t cap;

    if (limbs <= a->cap)
        return FXO_OK;
    cap = a->cap == 0 ? 4 : a->cap;
    while (cap < limbs) {
        if (cap > (size_t)-1 / 2)
            return FXO_ENOMEM;
        cap *= 2;
    }
    if (cap > (size_t)-1 / sizeof(uint32_t))
        return FXO_ENOMEM;
    nw = (uint32_t *)realloc(a->w, cap * sizeof(uint32_t));
    if (nw == NULL)
        return FXO_ENOMEM;
    memset(nw + a->cap, 0, (cap - a->cap) * sizeof(uint32_t));
    a->w = nw;
    a->cap = cap;
    return FXO_OK;
}

static void big_trim(FXO_BIG *a)
{
    while (a->n > 0 && a->w[a->n - 1] == 0)
        a->n--;
    if (a->n == 0)
        a->neg = 0;
}

static void big_move(FXO_BIG *dst, FXO_BIG *src)
{
    fxo_big_clear(dst);
    *dst = *src;
    memset(src, 0, sizeof(*src));
}

int fxo_big_init(FXO_BIG *a)
{
    if (a == NULL)
        return FXO_EINVAL;
    memset(a, 0, sizeof(*a));
    return FXO_OK;
}

void fxo_big_clear(FXO_BIG *a)
{
    if (a == NULL)
        return;
    if (a->w != NULL) {
        fxo_iso_zero(a->w, a->cap * sizeof(uint32_t));
        free(a->w);
    }
    memset(a, 0, sizeof(*a));
}

int fxo_big_reserve(FXO_BIG *a, size_t limbs)
{
    if (a == NULL)
        return FXO_EINVAL;
    return big_ensure(a, limbs);
}

int fxo_big_set_u64(FXO_BIG *a, uint64_t v)
{
    if (a == NULL)
        return FXO_EINVAL;
    a->n = 0;
    a->neg = 0;
    if (v == 0)
        return FXO_OK;
    if (big_ensure(a, 2) != FXO_OK)
        return FXO_ENOMEM;
    a->w[0] = (uint32_t)v;
    a->w[1] = (uint32_t)(v >> 32);
    a->n = 2;
    big_trim(a);
    return FXO_OK;
}

int fxo_big_set_u32(FXO_BIG *a, uint32_t v)
{
    return fxo_big_set_u64(a, v);
}

int fxo_big_copy(FXO_BIG *d, const FXO_BIG *s)
{
    if (d == NULL || s == NULL)
        return FXO_EINVAL;
    if (d == s)
        return FXO_OK;
    if (big_ensure(d, s->n) != FXO_OK)
        return FXO_ENOMEM;
    if (s->n != 0)
        memcpy(d->w, s->w, s->n * sizeof(uint32_t));
    d->n = s->n;
    d->neg = s->neg;
    return FXO_OK;
}

int fxo_big_negate(FXO_BIG *a)
{
    if (a == NULL)
        return FXO_EINVAL;
    if (a->n != 0)
        a->neg = !a->neg;
    return FXO_OK;
}

int fxo_big_is_zero(const FXO_BIG *a)
{
    return a == NULL || a->n == 0;
}

size_t fxo_big_bitlen(const FXO_BIG *a)
{
    uint32_t top;
    size_t bits = 0;

    if (a == NULL || a->n == 0)
        return 0;
    top = a->w[a->n - 1];
    while (top != 0) {
        bits++;
        top >>= 1;
    }
    return (a->n - 1) * FXO_BIG_LIMB_BITS + bits;
}

size_t fxo_big_popcount(const FXO_BIG *a)
{
    size_t i, count = 0;

    if (a == NULL)
        return 0;
    for (i = 0; i < a->n; i++) {
        uint32_t v = a->w[i];

        while (v != 0) {
            count += (size_t)(v & 1U);
            v >>= 1;
        }
    }
    return count;
}

int fxo_big_cmp_abs(const FXO_BIG *a, const FXO_BIG *b)
{
    size_t i;

    if (a == NULL || b == NULL)
        return 0;
    if (a->n != b->n)
        return a->n < b->n ? -1 : 1;
    for (i = a->n; i-- > 0;) {
        if (a->w[i] != b->w[i])
            return a->w[i] < b->w[i] ? -1 : 1;
    }
    return 0;
}

int fxo_big_cmp(const FXO_BIG *a, const FXO_BIG *b)
{
    int sa, sb;

    if (a == NULL || b == NULL)
        return 0;
    sa = a->n == 0 ? 0 : (a->neg ? -1 : 1);
    sb = b->n == 0 ? 0 : (b->neg ? -1 : 1);
    if (sa != sb)
        return sa < sb ? -1 : 1;
    if (sa == 0)
        return 0;
    return sa > 0 ? fxo_big_cmp_abs(a, b) : -fxo_big_cmp_abs(a, b);
}

static int big_add_abs(FXO_BIG *t, const FXO_BIG *a, const FXO_BIG *b)
{
    size_t i, n = a->n > b->n ? a->n : b->n;
    uint64_t carry = 0;

    if (big_ensure(t, n + 1) != FXO_OK)
        return FXO_ENOMEM;
    for (i = 0; i < n; i++) {
        uint64_t sum = carry;

        if (i < a->n)
            sum += a->w[i];
        if (i < b->n)
            sum += b->w[i];
        t->w[i] = (uint32_t)sum;
        carry = sum >> 32;
    }
    t->w[n] = (uint32_t)carry;
    t->n = n + (carry != 0 ? 1 : 0);
    t->neg = 0;
    big_trim(t);
    return FXO_OK;
}

/* |a| > |b| is a precondition */
static int big_sub_abs(FXO_BIG *t, const FXO_BIG *a, const FXO_BIG *b)
{
    size_t i;
    int64_t borrow = 0;

    if (big_ensure(t, a->n) != FXO_OK)
        return FXO_ENOMEM;
    for (i = 0; i < a->n; i++) {
        int64_t cur = (int64_t)a->w[i] - borrow - (i < b->n ? b->w[i] : 0);

        if (cur < 0) {
            cur += (int64_t)1 << 32;
            borrow = 1;
        } else {
            borrow = 0;
        }
        t->w[i] = (uint32_t)cur;
    }
    t->n = a->n;
    t->neg = 0;
    big_trim(t);
    return FXO_OK;
}

static int big_add_impl(FXO_BIG *r, const FXO_BIG *a, const FXO_BIG *b,
                        int flip_b)
{
    FXO_BIG t;
    int sa, sb, cmp, ret;

    if (r == NULL || a == NULL || b == NULL)
        return FXO_EINVAL;
    sa = a->n == 0 ? 0 : (a->neg ? -1 : 1);
    sb = b->n == 0 ? 0 : ((b->neg != 0) != (flip_b != 0) ? -1 : 1);
    if (fxo_big_init(&t) != FXO_OK)
        return FXO_EINVAL;
    if (sa == 0) {
        ret = fxo_big_copy(&t, b);
        if (ret == FXO_OK && flip_b && t.n != 0)
            t.neg = !t.neg;
    } else if (sb == 0) {
        ret = fxo_big_copy(&t, a);
    } else if (sa == sb) {
        ret = big_add_abs(&t, a, b);
        if (ret == FXO_OK)
            t.neg = sa < 0;
    } else {
        cmp = fxo_big_cmp_abs(a, b);
        if (cmp == 0) {
            ret = FXO_OK;
        } else if (cmp > 0) {
            ret = big_sub_abs(&t, a, b);
            if (ret == FXO_OK)
                t.neg = sa < 0;
        } else {
            ret = big_sub_abs(&t, b, a);
            if (ret == FXO_OK)
                t.neg = sb < 0;
        }
    }
    if (ret != FXO_OK) {
        fxo_big_clear(&t);
        return ret;
    }
    big_trim(&t);
    big_move(r, &t);
    return FXO_OK;
}

int fxo_big_add(FXO_BIG *r, const FXO_BIG *a, const FXO_BIG *b)
{
    return big_add_impl(r, a, b, 0);
}

int fxo_big_sub(FXO_BIG *r, const FXO_BIG *a, const FXO_BIG *b)
{
    return big_add_impl(r, a, b, 1);
}

int fxo_big_mul(FXO_BIG *r, const FXO_BIG *a, const FXO_BIG *b)
{
    FXO_BIG t;
    size_t i, j, need;

    if (r == NULL || a == NULL || b == NULL)
        return FXO_EINVAL;
    if (a->n == 0 || b->n == 0) {
        FXO_BIG z;

        fxo_big_init(&z);
        big_move(r, &z);
        return FXO_OK;
    }
    if (a->n > (size_t)-1 - b->n)
        return FXO_ERANGE;
    need = a->n + b->n;
    if (fxo_big_init(&t) != FXO_OK)
        return FXO_EINVAL;
    if (big_ensure(&t, need) != FXO_OK) {
        fxo_big_clear(&t);
        return FXO_ENOMEM;
    }
    memset(t.w, 0, need * sizeof(uint32_t));
    for (i = 0; i < a->n; i++) {
        uint64_t carry = 0;

        for (j = 0; j < b->n; j++) {
            uint64_t cur = (uint64_t)a->w[i] * b->w[j]
                + t.w[i + j] + carry;

            t.w[i + j] = (uint32_t)cur;
            carry = cur >> 32;
        }
        t.w[i + b->n] = (uint32_t)carry;
    }
    t.n = need;
    t.neg = (a->neg != 0) != (b->neg != 0);
    big_trim(&t);
    big_move(r, &t);
    return FXO_OK;
}

int fxo_big_shl(FXO_BIG *r, const FXO_BIG *a, size_t bits)
{
    FXO_BIG t;
    size_t words, shift, i, need;

    if (r == NULL || a == NULL)
        return FXO_EINVAL;
    if (a->n == 0) {
        FXO_BIG z;

        fxo_big_init(&z);
        big_move(r, &z);
        return FXO_OK;
    }
    if (bits > (size_t)-1 - FXO_BIG_LIMB_BITS)
        return FXO_ERANGE;
    words = bits / FXO_BIG_LIMB_BITS;
    shift = bits % FXO_BIG_LIMB_BITS;
    if (a->n > (size_t)-1 - words - 1)
        return FXO_ERANGE;
    need = a->n + words + 1;
    if (fxo_big_init(&t) != FXO_OK)
        return FXO_EINVAL;
    if (big_ensure(&t, need) != FXO_OK) {
        fxo_big_clear(&t);
        return FXO_ENOMEM;
    }
    memset(t.w, 0, need * sizeof(uint32_t));
    for (i = 0; i < a->n; i++) {
        uint32_t cur = a->w[i];

        t.w[i + words] |= (uint32_t)(cur << shift);
        if (shift != 0)
            t.w[i + words + 1] |= cur >> (FXO_BIG_LIMB_BITS - shift);
    }
    t.n = need;
    t.neg = a->neg;
    big_trim(&t);
    big_move(r, &t);
    return FXO_OK;
}

int fxo_big_mul_small(FXO_BIG *a, uint32_t m)
{
    uint64_t carry = 0;
    size_t i;

    if (a == NULL)
        return FXO_EINVAL;
    if (m == 0 || a->n == 0) {
        a->n = 0;
        a->neg = 0;
        return FXO_OK;
    }
    if (big_ensure(a, a->n + 1) != FXO_OK)
        return FXO_ENOMEM;
    for (i = 0; i < a->n; i++) {
        uint64_t cur = (uint64_t)a->w[i] * m + carry;

        a->w[i] = (uint32_t)cur;
        carry = cur >> 32;
    }
    a->w[a->n] = (uint32_t)carry;
    a->n++;
    big_trim(a);
    return FXO_OK;
}

int fxo_big_add_small(FXO_BIG *a, uint32_t v)
{
    uint64_t carry = v;
    size_t i;

    if (a == NULL)
        return FXO_EINVAL;
    if (carry == 0)
        return FXO_OK;
    if (big_ensure(a, a->n + 1) != FXO_OK)
        return FXO_ENOMEM;
    for (i = 0; i < a->n && carry != 0; i++) {
        uint64_t cur = (uint64_t)a->w[i] + carry;

        a->w[i] = (uint32_t)cur;
        carry = cur >> 32;
    }
    if (carry != 0) {
        a->w[a->n] = (uint32_t)carry;
        a->n++;
    }
    if (a->n == 0 && v != 0) {
        a->w[0] = v;
        a->n = 1;
    }
    big_trim(a);
    return FXO_OK;
}

uint32_t fxo_big_divmod_small(FXO_BIG *a, uint32_t d)
{
    uint64_t rem = 0;
    size_t i;

    if (a == NULL || d == 0)
        return 0;
    for (i = a->n; i-- > 0;) {
        uint64_t cur = (rem << 32) | a->w[i];

        a->w[i] = (uint32_t)(cur / d);
        rem = cur % d;
    }
    big_trim(a);
    return (uint32_t)rem;
}

int fxo_big_set_bit(FXO_BIG *a, size_t bit)
{
    size_t idx = bit / FXO_BIG_LIMB_BITS;

    if (a == NULL)
        return FXO_EINVAL;
    if (big_ensure(a, idx + 1) != FXO_OK)
        return FXO_ENOMEM;
    a->w[idx] |= (uint32_t)1 << (bit % FXO_BIG_LIMB_BITS);
    if (a->n < idx + 1)
        a->n = idx + 1;
    big_trim(a);
    return FXO_OK;
}

int fxo_big_get_bit(const FXO_BIG *a, size_t bit)
{
    size_t idx = bit / FXO_BIG_LIMB_BITS;

    if (a == NULL || idx >= a->n)
        return 0;
    return (int)((a->w[idx] >> (bit % FXO_BIG_LIMB_BITS)) & 1U);
}

size_t fxo_big_to_bytes(const FXO_BIG *a, uint8_t *out, size_t outlen)
{
    size_t bytes, i;

    if (a == NULL || out == NULL)
        return 0;
    if (a->n == 0)
        return 0;
    bytes = (fxo_big_bitlen(a) + 7) / 8;
    if (outlen < bytes)
        return 0;
    for (i = 0; i < bytes; i++) {
        size_t limb = i / 4;
        unsigned shift = (unsigned)((i % 4) * 8);

        out[bytes - 1 - i] = (uint8_t)(a->w[limb] >> shift);
    }
    return bytes;
}

int fxo_big_from_bytes(FXO_BIG *a, const uint8_t *in, size_t len)
{
    size_t i, limbs;

    if (a == NULL || (in == NULL && len != 0))
        return FXO_EINVAL;
    while (len > 0 && in[0] == 0) {
        in++;
        len--;
    }
    a->n = 0;
    a->neg = 0;
    if (len == 0)
        return FXO_OK;
    limbs = (len + 3) / 4;
    if (big_ensure(a, limbs) != FXO_OK)
        return FXO_ENOMEM;
    memset(a->w, 0, limbs * sizeof(uint32_t));
    for (i = 0; i < len; i++) {
        size_t pos = len - 1 - i;
        unsigned shift = (unsigned)((i % 4) * 8);

        a->w[i / 4] |= (uint32_t)in[pos] << shift;
    }
    a->n = limbs;
    big_trim(a);
    return FXO_OK;
}

int fxo_big_to_dec(const FXO_BIG *a, char *out, size_t outlen)
{
    uint32_t *chunks = NULL;
    FXO_BIG tmp;
    size_t nchunks = 0, cap, i, pos = 0;
    int ret = FXO_EFAIL;

    if (a == NULL || out == NULL || outlen == 0)
        return FXO_EINVAL;
    if (a->n == 0) {
        if (outlen < 2)
            return FXO_ERANGE;
        out[0] = '0';
        out[1] = '\0';
        return FXO_OK;
    }
    cap = a->n * 2 + 4;
    chunks = (uint32_t *)calloc(cap, sizeof(uint32_t));
    if (chunks == NULL)
        return FXO_ENOMEM;
    if (fxo_big_init(&tmp) != FXO_OK)
        goto end;
    if (fxo_big_copy(&tmp, a) != FXO_OK)
        goto end;
    tmp.neg = 0;
    while (tmp.n != 0) {
        if (nchunks == cap) {
            uint32_t *nw = (uint32_t *)realloc(chunks, cap * 2 * sizeof(uint32_t));

            if (nw == NULL)
                goto end;
            chunks = nw;
            cap *= 2;
        }
        chunks[nchunks++] = fxo_big_divmod_small(&tmp, 1000000000U);
    }
    if (a->neg) {
        if (outlen < 2)
            goto end;
        out[pos++] = '-';
    }
    for (i = nchunks; i-- > 0;) {
        char digits[9];
        uint32_t v = chunks[i];
        int d;

        for (d = 8; d >= 0; d--) {
            digits[d] = (char)('0' + v % 10);
            v /= 10;
        }
        if (i == nchunks - 1) {
            int start = 0;

            while (start < 8 && digits[start] == '0')
                start++;
            for (d = start; d < 9; d++) {
                if (pos + 1 >= outlen)
                    goto end;
                out[pos++] = digits[d];
            }
        } else {
            for (d = 0; d < 9; d++) {
                if (pos + 1 >= outlen)
                    goto end;
                out[pos++] = digits[d];
            }
        }
    }
    out[pos] = '\0';
    ret = FXO_OK;
end:
    fxo_big_clear(&tmp);
    if (chunks != NULL) {
        fxo_iso_zero(chunks, cap * sizeof(uint32_t));
        free(chunks);
    }
    return ret;
}

int fxo_big_from_dec(FXO_BIG *a, const char *s)
{
    int neg = 0;

    if (a == NULL || s == NULL)
        return FXO_EINVAL;
    while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r')
        s++;
    if (*s == '+' || *s == '-') {
        neg = *s == '-';
        s++;
    }
    if (*s < '0' || *s > '9')
        return FXO_EINVAL;
    a->n = 0;
    a->neg = 0;
    while (*s >= '0' && *s <= '9') {
        if (fxo_big_mul_small(a, 10) != FXO_OK
            || fxo_big_add_small(a, (uint32_t)(*s - '0')) != FXO_OK)
            return FXO_ENOMEM;
        s++;
    }
    if (neg && a->n != 0)
        a->neg = 1;
    return FXO_OK;
}

int fxo_big_pow(FXO_BIG *r, const FXO_BIG *a, unsigned k)
{
    FXO_BIG base, acc;
    int ret = FXO_EFAIL;

    if (r == NULL || a == NULL)
        return FXO_EINVAL;
    if (fxo_big_init(&base) != FXO_OK || fxo_big_init(&acc) != FXO_OK)
        return FXO_EINVAL;
    if (fxo_big_set_u32(&acc, 1) != FXO_OK
        || fxo_big_copy(&base, a) != FXO_OK)
        goto end;
    while (k != 0) {
        if ((k & 1U) != 0) {
            if (fxo_big_mul(&acc, &acc, &base) != FXO_OK)
                goto end;
        }
        k >>= 1;
        if (k != 0 && fxo_big_mul(&base, &base, &base) != FXO_OK)
            goto end;
    }
    big_move(r, &acc);
    ret = FXO_OK;
end:
    fxo_big_clear(&base);
    fxo_big_clear(&acc);
    return ret;
}

int fxo_cplx_init(FXO_CPLX *z)
{
    if (z == NULL)
        return FXO_EINVAL;
    if (fxo_big_init(&z->re) != FXO_OK)
        return FXO_EINVAL;
    return fxo_big_init(&z->im);
}

void fxo_cplx_clear(FXO_CPLX *z)
{
    if (z == NULL)
        return;
    fxo_big_clear(&z->re);
    fxo_big_clear(&z->im);
}

int fxo_cplx_add(FXO_CPLX *r, const FXO_CPLX *a, const FXO_CPLX *b)
{
    FXO_BIG re, im;
    int ret;

    if (r == NULL || a == NULL || b == NULL)
        return FXO_EINVAL;
    if (fxo_big_init(&re) != FXO_OK || fxo_big_init(&im) != FXO_OK)
        return FXO_EINVAL;
    ret = fxo_big_add(&re, &a->re, &b->re);
    if (ret == FXO_OK)
        ret = fxo_big_add(&im, &a->im, &b->im);
    if (ret == FXO_OK) {
        big_move(&r->re, &re);
        big_move(&r->im, &im);
    }
    fxo_big_clear(&re);
    fxo_big_clear(&im);
    return ret;
}

int fxo_cplx_mul(FXO_CPLX *r, const FXO_CPLX *a, const FXO_CPLX *b)
{
    FXO_BIG ac, bd, ad, bc, re, im;
    int ret = FXO_EFAIL;

    if (r == NULL || a == NULL || b == NULL)
        return FXO_EINVAL;
    fxo_big_init(&ac); fxo_big_init(&bd);
    fxo_big_init(&ad); fxo_big_init(&bc);
    fxo_big_init(&re); fxo_big_init(&im);
    if (fxo_big_mul(&ac, &a->re, &b->re) != FXO_OK
        || fxo_big_mul(&bd, &a->im, &b->im) != FXO_OK
        || fxo_big_mul(&ad, &a->re, &b->im) != FXO_OK
        || fxo_big_mul(&bc, &a->im, &b->re) != FXO_OK
        || fxo_big_sub(&re, &ac, &bd) != FXO_OK
        || fxo_big_add(&im, &ad, &bc) != FXO_OK)
        goto end;
    big_move(&r->re, &re);
    big_move(&r->im, &im);
    ret = FXO_OK;
end:
    fxo_big_clear(&ac); fxo_big_clear(&bd);
    fxo_big_clear(&ad); fxo_big_clear(&bc);
    fxo_big_clear(&re); fxo_big_clear(&im);
    return ret;
}
