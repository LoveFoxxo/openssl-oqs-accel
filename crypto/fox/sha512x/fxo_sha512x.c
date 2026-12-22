/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/licence.html
 */

#include <string.h>

#include "crypto/fox/fxo_iso/fxo_iso.h"
#include "crypto/fox/fxo_sha512x/fxo_sha512x.h"

static const uint64_t fxo_sha512_k[80] = {
    UINT64_C(0x428a2f98d728ae22), UINT64_C(0x7137449123ef65cd),
    UINT64_C(0xb5c0fbcfec4d3b2f), UINT64_C(0xe9b5dba58189dbbc),
    UINT64_C(0x3956c25bf348b538), UINT64_C(0x59f111f1b605d019),
    UINT64_C(0x923f82a4af194f9b), UINT64_C(0xab1c5ed5da6d8118),
    UINT64_C(0xd807aa98a3030242), UINT64_C(0x12835b0145706fbe),
    UINT64_C(0x243185be4ee4b28c), UINT64_C(0x550c7dc3d5ffb4e2),
    UINT64_C(0x72be5d74f27b896f), UINT64_C(0x80deb1fe3b1696b1),
    UINT64_C(0x9bdc06a725c71235), UINT64_C(0xc19bf174cf692694),
    UINT64_C(0xe49b69c19ef14ad2), UINT64_C(0xefbe4786384f25e3),
    UINT64_C(0x0fc19dc68b8cd5b5), UINT64_C(0x240ca1cc77ac9c65),
    UINT64_C(0x2de92c6f592b0275), UINT64_C(0x4a7484aa6ea6e483),
    UINT64_C(0x5cb0a9dcbd41fbd4), UINT64_C(0x76f988da831153b5),
    UINT64_C(0x983e5152ee66dfab), UINT64_C(0xa831c66d2db43210),
    UINT64_C(0xb00327c898fb213f), UINT64_C(0xbf597fc7beef0ee4),
    UINT64_C(0xc6e00bf33da88fc2), UINT64_C(0xd5a79147930aa725),
    UINT64_C(0x06ca6351e003826f), UINT64_C(0x142929670a0e6e70),
    UINT64_C(0x27b70a8546d22ffc), UINT64_C(0x2e1b21385c26c926),
    UINT64_C(0x4d2c6dfc5ac42aed), UINT64_C(0x53380d139d95b3df),
    UINT64_C(0x650a73548baf63de), UINT64_C(0x766a0abb3c77b2a8),
    UINT64_C(0x81c2c92e47edaee6), UINT64_C(0x92722c851482353b),
    UINT64_C(0xa2bfe8a14cf10364), UINT64_C(0xa81a664bbc423001),
    UINT64_C(0xc24b8b70d0f89791), UINT64_C(0xc76c51a30654be30),
    UINT64_C(0xd192e819d6ef5218), UINT64_C(0xd69906245565a910),
    UINT64_C(0xf40e35855771202a), UINT64_C(0x106aa07032bbd1b8),
    UINT64_C(0x19a4c116b8d2d0c8), UINT64_C(0x1e376c085141ab53),
    UINT64_C(0x2748774cdf8eeb99), UINT64_C(0x34b0bcb5e19b48a8),
    UINT64_C(0x391c0cb3c5c95a63), UINT64_C(0x4ed8aa4ae3418acb),
    UINT64_C(0x5b9cca4f7763e373), UINT64_C(0x682e6ff3d6b2b8a3),
    UINT64_C(0x748f82ee5defb2fc), UINT64_C(0x78a5636f43172f60),
    UINT64_C(0x84c87814a1f0ab72), UINT64_C(0x8cc702081a6439ec),
    UINT64_C(0x90befffa23631e28), UINT64_C(0xa4506cebde82bde9),
    UINT64_C(0xbef9a3f7b2c67915), UINT64_C(0xc67178f2e372532b),
    UINT64_C(0xca273eceea26619c), UINT64_C(0xd186b8c721c0c207),
    UINT64_C(0xeada7dd6cde0eb1e), UINT64_C(0xf57d4f7fee6ed178),
    UINT64_C(0x06f067aa72176fba), UINT64_C(0x0a637dc5a2c898a6),
    UINT64_C(0x113f9804bef90dae), UINT64_C(0x1b710b35131c471b),
    UINT64_C(0x28db77f523047d84), UINT64_C(0x32caab7b40c72493),
    UINT64_C(0x3c9ebe0a15c9bebc), UINT64_C(0x431d67c49c100d4c),
    UINT64_C(0x4cc5d4becb3e42b6), UINT64_C(0x597f299cfc657e2a),
    UINT64_C(0x5fcb6fab3ad6faec), UINT64_C(0x6c44198c4a475817)
};

static uint64_t fxo_load_be64(const unsigned char *p)
{
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48)
        | ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32)
        | ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16)
        | ((uint64_t)p[6] << 8) | (uint64_t)p[7];
}

static void fxo_store_be64(unsigned char *p, uint64_t v)
{
    p[0] = (unsigned char)(v >> 56);
    p[1] = (unsigned char)(v >> 48);
    p[2] = (unsigned char)(v >> 40);
    p[3] = (unsigned char)(v >> 32);
    p[4] = (unsigned char)(v >> 24);
    p[5] = (unsigned char)(v >> 16);
    p[6] = (unsigned char)(v >> 8);
    p[7] = (unsigned char)v;
}

static uint64_t fxo_rotr(uint64_t x, unsigned n)
{
    return (x >> n) | (x << (64 - n));
}

static void fxo_sha512_compress(uint64_t h[8], const unsigned char *block)
{
    uint64_t w[80], a, b, c, d, e, f, g, k, t1, t2;
    size_t i;

    for (i = 0; i < 16; i++)
        w[i] = fxo_load_be64(block + 8 * i);
    for (i = 16; i < 80; i++) {
        uint64_t s0 = fxo_rotr(w[i - 15], 1) ^ fxo_rotr(w[i - 15], 8)
            ^ (w[i - 15] >> 7);
        uint64_t s1 = fxo_rotr(w[i - 2], 19) ^ fxo_rotr(w[i - 2], 61)
            ^ (w[i - 2] >> 6);

        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = h[0]; b = h[1]; c = h[2]; d = h[3];
    e = h[4]; f = h[5]; g = h[6]; k = h[7];
    for (i = 0; i < 80; i++) {
        uint64_t S1 = fxo_rotr(e, 14) ^ fxo_rotr(e, 18) ^ fxo_rotr(e, 41);
        uint64_t ch = (e & f) ^ (~e & g);
        uint64_t S0 = fxo_rotr(a, 28) ^ fxo_rotr(a, 34) ^ fxo_rotr(a, 39);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);

        t1 = k + S1 + ch + fxo_sha512_k[i] + w[i];
        t2 = S0 + maj;
        k = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += k;
}

int fxo_sha512_init(FXO_SHA512_CTX *ctx)
{
    if (ctx == NULL)
        return FXO_EINVAL;
    ctx->h[0] = UINT64_C(0x6a09e667f3bcc908);
    ctx->h[1] = UINT64_C(0xbb67ae8584caa73b);
    ctx->h[2] = UINT64_C(0x3c6ef372fe94f82b);
    ctx->h[3] = UINT64_C(0xa54ff53a5f1d36f1);
    ctx->h[4] = UINT64_C(0x510e527fade682d1);
    ctx->h[5] = UINT64_C(0x9b05688c2b3e6c1f);
    ctx->h[6] = UINT64_C(0x1f83d9abfb41bd6b);
    ctx->h[7] = UINT64_C(0x5be0cd19137e2179);
    ctx->nbits_hi = 0;
    ctx->nbits_lo = 0;
    ctx->fill = 0;
    return FXO_OK;
}

int fxo_sha512_update(FXO_SHA512_CTX *ctx, const void *data, size_t len)
{
    const unsigned char *p = (const unsigned char *)data;
    uint64_t add;

    if (ctx == NULL || (data == NULL && len != 0))
        return FXO_EINVAL;
    add = (uint64_t)len << 3;
    ctx->nbits_hi += (uint64_t)len >> 61;
    ctx->nbits_lo += add;
    if (ctx->nbits_lo < add)
        ctx->nbits_hi++;
    while (len > 0) {
        size_t room = FXO_SHA512_BLOCK_LENGTH - ctx->fill;
        size_t take = len < room ? len : room;

        memcpy(ctx->buf + ctx->fill, p, take);
        ctx->fill += take;
        p += take;
        len -= take;
        if (ctx->fill == FXO_SHA512_BLOCK_LENGTH) {
            fxo_sha512_compress(ctx->h, ctx->buf);
            ctx->fill = 0;
        }
    }
    return FXO_OK;
}

int fxo_sha512_final(FXO_SHA512_CTX *ctx,
                     uint8_t out[FXO_SHA512_DIGEST_LENGTH])
{
    unsigned char pad[FXO_SHA512_BLOCK_LENGTH * 2];
    uint64_t nbits_hi = ctx == NULL ? 0 : ctx->nbits_hi;
    uint64_t nbits_lo = ctx == NULL ? 0 : ctx->nbits_lo;
    size_t padlen, i;

    if (ctx == NULL || out == NULL)
        return FXO_EINVAL;
    memset(pad, 0, sizeof(pad));
    pad[0] = 0x80;
    padlen = (ctx->fill < 112) ? 112 - ctx->fill : 240 - ctx->fill;
    fxo_sha512_update(ctx, pad, padlen);
    fxo_store_be64(pad, nbits_hi);
    fxo_store_be64(pad + 8, nbits_lo);
    fxo_sha512_update(ctx, pad, 16);
    for (i = 0; i < 8; i++)
        fxo_store_be64(out + 8 * i, ctx->h[i]);
    fxo_iso_zero(ctx, sizeof(*ctx));
    return FXO_OK;
}

int fxo_sha512(const void *data, size_t len,
               uint8_t out[FXO_SHA512_DIGEST_LENGTH])
{
    FXO_SHA512_CTX ctx;
    int ret;

    if (fxo_sha512_init(&ctx) != FXO_OK)
        return FXO_EINVAL;
    if (fxo_sha512_update(&ctx, data, len) != FXO_OK)
        return FXO_EINVAL;
    ret = fxo_sha512_final(&ctx, out);
    return ret;
}

/* -- extendable output ------------------------------------------------ */

int fxo_xof_init(FXO_XOF *x, const void *key, size_t keylen, const char *label)
{
    static const char domain[] = "FXO-XOF-V1";
    FXO_SHA512_CTX ctx;
    uint8_t lenbuf[8];
    size_t labellen = label == NULL ? 0 : strlen(label);

    if (x == NULL || (key == NULL && keylen != 0) || labellen > 255)
        return FXO_EINVAL;
    memset(x, 0, sizeof(*x));
    if (fxo_sha512_init(&ctx) != FXO_OK)
        return FXO_EFAIL;
    fxo_sha512_update(&ctx, domain, sizeof(domain) - 1);
    lenbuf[0] = (uint8_t)labellen;
    fxo_sha512_update(&ctx, lenbuf, 1);
    if (labellen != 0)
        fxo_sha512_update(&ctx, label, labellen);
    fxo_store_be64(lenbuf, (uint64_t)keylen);
    fxo_sha512_update(&ctx, lenbuf, 8);
    if (keylen != 0)
        fxo_sha512_update(&ctx, key, keylen);
    fxo_sha512_final(&ctx, x->prefix);
    x->ctr_lo = 0;
    x->ctr_hi = 0;
    x->used = sizeof(x->block);
    return FXO_OK;
}

int fxo_xof_squeeze(FXO_XOF *x, void *out, size_t len)
{
    unsigned char *p = (unsigned char *)out;
    unsigned char ctr[16];

    if (x == NULL || (out == NULL && len != 0))
        return FXO_EINVAL;
    while (len > 0) {
        if (x->used == sizeof(x->block)) {
            FXO_SHA512_CTX ctx;

            fxo_store_be64(ctr, x->ctr_hi);
            fxo_store_be64(ctr + 8, x->ctr_lo);
            if (fxo_sha512_init(&ctx) != FXO_OK)
                return FXO_EFAIL;
            fxo_sha512_update(&ctx, x->prefix, sizeof(x->prefix));
            fxo_sha512_update(&ctx, ctr, sizeof(ctr));
            fxo_sha512_final(&ctx, x->block);
            x->used = 0;
            if (++x->ctr_lo == 0)
                ++x->ctr_hi;
        } else {
            size_t take = sizeof(x->block) - x->used;
            size_t want = len < take ? len : take;

            memcpy(p, x->block + x->used, want);
            x->used += want;
            p += want;
            len -= want;
        }
    }
    return FXO_OK;
}

void fxo_xof_cleanup(FXO_XOF *x)
{
    if (x != NULL)
        fxo_iso_zero(x, sizeof(*x));
}

int fxo_xof_tag(const void *key, size_t keylen, const char *label,
                const void *data, size_t datalen,
                char *tag, size_t taglen)
{
    static const char hex[] = "0123456789abcdef";
    uint8_t digest[FXO_SHA512_DIGEST_LENGTH];
    uint8_t stream[FXO_SHA512_DIGEST_LENGTH];
    FXO_SHA512_CTX h;
    FXO_XOF x;
    uint8_t keylen_be[8];
    size_t bytes, i;

    if (tag == NULL || taglen == 0 || (taglen & 1) != 0
        || (key == NULL && keylen != 0)
        || (data == NULL && datalen != 0))
        return FXO_EINVAL;
    bytes = taglen / 2;
    if (bytes > sizeof(stream))
        return FXO_ERANGE;
    /* Bind key, label and payload into one digest; the digest keys the XOF. */
    if (fxo_sha512_init(&h) != FXO_OK)
        return FXO_EFAIL;
    fxo_sha512_update(&h, "FXO-TAG-V1", 10);
    fxo_store_be64(keylen_be, (uint64_t)keylen);
    fxo_sha512_update(&h, keylen_be, sizeof(keylen_be));
    if (keylen != 0)
        fxo_sha512_update(&h, key, keylen);
    fxo_sha512_update(&h, data, datalen);
    fxo_sha512_final(&h, digest);
    if (fxo_xof_init(&x, digest, sizeof(digest), label) != FXO_OK) {
        fxo_iso_zero(digest, sizeof(digest));
        return FXO_EFAIL;
    }
    if (fxo_xof_squeeze(&x, stream, bytes) != FXO_OK) {
        fxo_xof_cleanup(&x);
        fxo_iso_zero(digest, sizeof(digest));
        return FXO_EFAIL;
    }
    for (i = 0; i < bytes; i++) {
        tag[2 * i] = hex[stream[i] >> 4];
        tag[2 * i + 1] = hex[stream[i] & 0x0f];
    }
    tag[taglen] = '\0';
    fxo_xof_cleanup(&x);
    fxo_iso_zero(stream, sizeof(stream));
    fxo_iso_zero(digest, sizeof(digest));
    return FXO_OK;
}
