/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 * Licensed under the Apache License 2.0.
 */

#include <gtest/gtest.h>

#include <cstring>
#include <string>

#include "crypto/fox/fxo_big/fxo_big.h"

static std::string dec(const FXO_BIG *a)
{
    char buf[512];

    EXPECT_EQ(fxo_big_to_dec(a, buf, sizeof(buf)), FXO_OK);
    return std::string(buf);
}

TEST(fxo_big, SetAndBitLength)
{
    FXO_BIG a;

    ASSERT_EQ(fxo_big_init(&a), FXO_OK);
    ASSERT_EQ(fxo_big_set_u64(&a, 1), FXO_OK);
    EXPECT_EQ(fxo_big_bitlen(&a), 1u);
    ASSERT_EQ(fxo_big_set_u64(&a, 0xffffffffffffffffULL), FXO_OK);
    EXPECT_EQ(fxo_big_bitlen(&a), 64u);
    EXPECT_EQ(dec(&a), "18446744073709551615");
    fxo_big_clear(&a);
}

TEST(fxo_big, ShiftAndMultiply)
{
    FXO_BIG one, big, prod;

    ASSERT_EQ(fxo_big_init(&one), FXO_OK);
    ASSERT_EQ(fxo_big_init(&big), FXO_OK);
    ASSERT_EQ(fxo_big_init(&prod), FXO_OK);
    ASSERT_EQ(fxo_big_set_u32(&one, 1), FXO_OK);
    ASSERT_EQ(fxo_big_shl(&big, &one, 100), FXO_OK);
    EXPECT_EQ(dec(&big), "1267650600228229401496703205376");
    ASSERT_EQ(fxo_big_shl(&prod, &big, 50), FXO_OK);
    EXPECT_EQ(fxo_big_bitlen(&prod), 151u);
    ASSERT_EQ(fxo_big_mul(&prod, &big, &big), FXO_OK);
    EXPECT_EQ(fxo_big_bitlen(&prod), 201u);
    fxo_big_clear(&one);
    fxo_big_clear(&big);
    fxo_big_clear(&prod);
}

TEST(fxo_big, SignedArithmetic)
{
    FXO_BIG a, b, r;

    ASSERT_EQ(fxo_big_init(&a), FXO_OK);
    ASSERT_EQ(fxo_big_init(&b), FXO_OK);
    ASSERT_EQ(fxo_big_init(&r), FXO_OK);
    ASSERT_EQ(fxo_big_set_u32(&a, 3), FXO_OK);
    ASSERT_EQ(fxo_big_set_u32(&b, 5), FXO_OK);
    ASSERT_EQ(fxo_big_sub(&r, &a, &b), FXO_OK);
    EXPECT_EQ(dec(&r), "-2");
    ASSERT_EQ(fxo_big_add(&r, &r, &b), FXO_OK);
    EXPECT_EQ(dec(&r), "3");
    ASSERT_EQ(fxo_big_set_u32(&r, 0), FXO_OK);
    fxo_big_clear(&a);
    fxo_big_clear(&b);
    fxo_big_clear(&r);
}

TEST(fxo_big, PowAndDecimalRoundTrip)
{
    FXO_BIG a, p;
    const char *text = "123456789012345678901234567890";

    ASSERT_EQ(fxo_big_init(&a), FXO_OK);
    ASSERT_EQ(fxo_big_init(&p), FXO_OK);
    ASSERT_EQ(fxo_big_set_u32(&a, 3), FXO_OK);
    ASSERT_EQ(fxo_big_pow(&p, &a, 5), FXO_OK);
    EXPECT_EQ(dec(&p), "243");
    ASSERT_EQ(fxo_big_from_dec(&a, text), FXO_OK);
    EXPECT_EQ(dec(&a), text);
    ASSERT_EQ(fxo_big_from_dec(&p, "-77"), FXO_OK);
    EXPECT_EQ(dec(&p), "-77");
    fxo_big_clear(&a);
    fxo_big_clear(&p);
}

TEST(fxo_big, ByteRoundTrip)
{
    FXO_BIG a;
    uint8_t buf[16], out[16];
    const uint8_t in[4] = { 0x01, 0x23, 0x45, 0x67 };

    ASSERT_EQ(fxo_big_init(&a), FXO_OK);
    ASSERT_EQ(fxo_big_from_bytes(&a, in, sizeof(in)), FXO_OK);
    EXPECT_EQ(dec(&a), "19088743");
    ASSERT_EQ(fxo_big_to_bytes(&a, out, sizeof(out)), 4u);
    EXPECT_EQ(0, memcmp(in, out, 4));
    ASSERT_EQ(fxo_big_shl(&a, &a, 65), FXO_OK);
    ASSERT_EQ(fxo_big_to_bytes(&a, buf, sizeof(buf)), 12u);
    fxo_big_clear(&a);
}

TEST(fxo_big, ComplexMultiply)
{
    FXO_CPLX a, b, r;

    ASSERT_EQ(fxo_cplx_init(&a), FXO_OK);
    ASSERT_EQ(fxo_cplx_init(&b), FXO_OK);
    ASSERT_EQ(fxo_cplx_init(&r), FXO_OK);
    ASSERT_EQ(fxo_big_set_u32(&a.re, 3), FXO_OK);
    ASSERT_EQ(fxo_big_set_u32(&a.im, 4), FXO_OK);
    ASSERT_EQ(fxo_big_set_u32(&b.re, 1), FXO_OK);
    ASSERT_EQ(fxo_big_set_u32(&b.im, 2), FXO_OK);
    ASSERT_EQ(fxo_cplx_mul(&r, &a, &b), FXO_OK);
    EXPECT_EQ(dec(&r.re), "-5");
    EXPECT_EQ(dec(&r.im), "10");
    fxo_cplx_clear(&a);
    fxo_cplx_clear(&b);
    fxo_cplx_clear(&r);
}
