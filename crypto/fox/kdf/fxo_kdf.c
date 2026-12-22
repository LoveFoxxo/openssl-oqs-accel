/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/licence.html
 */

/*
 * fxo_kdf -- memory-hard derivation over 64 byte blocks.
 *
 * Layout: H0 is a digest of (password, salt, parameters).  Memory is filled
 * from an XOF stream keyed by H0, then mixed t_cost times, each block read
 * from an index derived from its own contents.  The final digest covers the
 * whole memory in order, so any changed block changes the output.
 *
 * Trade-off, stated explicitly: indexing is data dependent, which is what
 * makes the memory hard to outsource to a cheaper device; it is also the
 * only non-constant-time step here.  Password material never reaches it
 * unmixed.
 */

#include <string.h>

#include "crypto/fox/fxo_iso/fxo_iso.h"
#include "crypto/fox/fxo_sha512x/fxo_sha512x.h"
#include "crypto/fox/fxo_kdf/fxo_kdf.h"

#define KDF_BLOCK 64U

int fxo_kdf_params_check(const FXO_KDF_PARAMS *p)
{
    if (p == NULL)
        return FXO_EINVAL;
    if (p->m_kib < FXO_KDF_MIN_M_KIB || p->m_kib > FXO_KDF_MAX_M_KIB)
        return FXO_ERANGE;
    if (p->t_cost < 1 || p->t_cost > FXO_KDF_MAX_T_COST)
        return FXO_ERANGE;
    return FXO_OK;
}

static uint64_t load_le64(const uint8_t *p)
{
    uint64_t v = 0;
    int i;

    for (i = 7; i >= 0; i--)
        v = (v << 8) | p[i];
    return v;
}

int fxo_kdf_derive(const void *pass, size_t plen,
                   const void *salt, size_t slen,
                   const FXO_KDF_PARAMS *p, void *out, size_t outlen)
{
    uint8_t h0[FXO_SHA512_DIGEST_LENGTH];
    uint8_t params_le[8];
    uint8_t *mem = NULL;
    size_t nblocks, bytes, i, round;
    FXO_XOF x;
    FXO_SHA512_CTX ctx;
    uint8_t final[FXO_SHA512_DIGEST_LENGTH];
    int ret = FXO_EFAIL;

    if ((pass == NULL && plen != 0) || salt == NULL || out == NULL
        || outlen == 0)
        return FXO_EINVAL;
    if (slen < FXO_KDF_SALT_MIN)
        return FXO_EINVAL;
    ret = fxo_kdf_params_check(p);
    if (ret != FXO_OK)
        return ret;

    bytes = (size_t)p->m_kib * 1024U;
    nblocks = bytes / KDF_BLOCK;
    /* power-of-two block count keeps the index mask cheap and unbiased */
    while ((nblocks & (nblocks - 1)) != 0)
        nblocks &= nblocks - 1;

    mem = (uint8_t *)fxo_iso_alloc(bytes);
    if (mem == NULL)
        return FXO_ENOMEM;
    ret = FXO_EFAIL;

    params_le[0] = (uint8_t)(p->m_kib >> 24);
    params_le[1] = (uint8_t)(p->m_kib >> 16);
    params_le[2] = (uint8_t)(p->m_kib >> 8);
    params_le[3] = (uint8_t)p->m_kib;
    params_le[4] = (uint8_t)(p->t_cost >> 24);
    params_le[5] = (uint8_t)(p->t_cost >> 16);
    params_le[6] = (uint8_t)(p->t_cost >> 8);
    params_le[7] = (uint8_t)p->t_cost;

    if (fxo_sha512_init(&ctx) != FXO_OK)
        goto end;
    fxo_sha512_update(&ctx, "FXO-KDF-V1", 10);
    fxo_sha512_update(&ctx, params_le, sizeof(params_le));
    {
        uint8_t lenbuf[8];
        int k;

        for (k = 0; k < 8; k++)
            lenbuf[k] = (uint8_t)((uint64_t)slen >> (56 - 8 * k));
        fxo_sha512_update(&ctx, lenbuf, sizeof(lenbuf));
    }
    fxo_sha512_update(&ctx, salt, slen);
    fxo_sha512_update(&ctx, pass, plen);
    fxo_sha512_final(&ctx, h0);

    if (fxo_xof_init(&x, h0, sizeof(h0), "FXO-KDF-FILL") != FXO_OK)
        goto end;
    if (fxo_xof_squeeze(&x, mem, bytes) != FXO_OK) {
        fxo_xof_cleanup(&x);
        goto end;
    }
    fxo_xof_cleanup(&x);

    for (round = 0; round < p->t_cost; round++) {
        for (i = 0; i < nblocks; i++) {
            size_t j = (size_t)(load_le64(mem + i * KDF_BLOCK)
                                & (uint64_t)(nblocks - 1));

            if (j == i)
                j ^= 1U;
            if (fxo_sha512_init(&ctx) != FXO_OK)
                goto end;
            fxo_sha512_update(&ctx, mem + i * KDF_BLOCK, KDF_BLOCK);
            fxo_sha512_update(&ctx, mem + j * KDF_BLOCK, KDF_BLOCK);
            fxo_sha512_final(&ctx, final);
            memcpy(mem + i * KDF_BLOCK, final, KDF_BLOCK);
        }
    }

    if (fxo_sha512_init(&ctx) != FXO_OK)
        goto end;
    fxo_sha512_update(&ctx, "FXO-KDF-FINAL", 13);
    for (i = 0; i < nblocks; i++)
        fxo_sha512_update(&ctx, mem + i * KDF_BLOCK, KDF_BLOCK);
    fxo_sha512_final(&ctx, final);

    if (fxo_xof_init(&x, final, sizeof(final), "FXO-KDF-OUT") != FXO_OK)
        goto end;
    if (fxo_xof_squeeze(&x, out, outlen) != FXO_OK) {
        fxo_xof_cleanup(&x);
        goto end;
    }
    fxo_xof_cleanup(&x);
    ret = FXO_OK;
end:
    if (mem != NULL)
        fxo_iso_free(mem, bytes);
    fxo_iso_zero(h0, sizeof(h0));
    fxo_iso_zero(final, sizeof(final));
    fxo_iso_zero(&ctx, sizeof(ctx));
    return ret;
}
