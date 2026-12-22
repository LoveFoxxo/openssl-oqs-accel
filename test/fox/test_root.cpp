/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 * Licensed under the Apache License 2.0.
 */

#include <gtest/gtest.h>

#include <cstring>

#include "crypto/fox/fxo_big/fxo_big.h"
#include "crypto/fox/fxo_root/fxo_root.h"

static int perfect_power_of(const char *dec, unsigned max_k, unsigned *k)
{
    FXO_BIG n;
    int ret;

    EXPECT_EQ(fxo_big_init(&n), FXO_OK);
    EXPECT_EQ(fxo_big_from_dec(&n, dec), FXO_OK);
    ret = fxo_root_is_perfect_power(&n, max_k, k);
    fxo_big_clear(&n);
    return ret;
}

TEST(fxo_root, DetectsPerfectPowers)
{
    unsigned k = 0;

    EXPECT_EQ(perfect_power_of("9", 8, &k), 1);
    EXPECT_EQ(k, 2u);
    EXPECT_EQ(perfect_power_of("27", 8, &k), 1);
    EXPECT_EQ(k, 3u);
    EXPECT_EQ(perfect_power_of("65536", 8, &k), 1);
    EXPECT_EQ(k, 2u);
    EXPECT_EQ(perfect_power_of("1000003", 8, &k), 0);
    EXPECT_EQ(perfect_power_of("18446744073709551617", 8, &k), 0);
}

TEST(fxo_root, DeriveIsDeterministic)
{
    uint8_t a[32], b[32], c[32];
    FXO_ROOT_STATS sa, sb;

    ASSERT_EQ(fxo_root_derive("seed", 4, 256, 16, a, sizeof(a), &sa), FXO_OK);
    ASSERT_EQ(fxo_root_derive("seed", 4, 256, 16, b, sizeof(b), &sb), FXO_OK);
    ASSERT_EQ(fxo_root_derive("seed!", 5, 256, 16, c, sizeof(c), nullptr), FXO_OK);
    EXPECT_EQ(0, memcmp(a, b, sizeof(a)));
    EXPECT_NE(0, memcmp(a, c, sizeof(c)));
    EXPECT_GE(sa.attempts, 1u);
    /* top bit set, odd */
    EXPECT_NE(a[0] & 0x80, 0);
    EXPECT_EQ(a[31] & 1, 1);
}

TEST(fxo_root, DerivedValueIsStructurallyClean)
{
    uint8_t a[64];
    FXO_BIG n;
    size_t pop = 0, bits = 512;

    ASSERT_EQ(fxo_root_derive("seed", 4, 512, 32, a, sizeof(a), nullptr), FXO_OK);
    ASSERT_EQ(fxo_big_init(&n), FXO_OK);
    ASSERT_EQ(fxo_big_from_bytes(&n, a, sizeof(a)), FXO_OK);
    EXPECT_EQ(fxo_big_bitlen(&n), bits);
    pop = fxo_big_popcount(&n);
    EXPECT_GE(pop, bits * 4 / 10);
    EXPECT_LE(pop, bits * 6 / 10);
    EXPECT_EQ(fxo_root_is_perfect_power(&n, 32, nullptr), 0);
    fxo_big_clear(&n);
}

TEST(fxo_root, RejectsBadArguments)
{
    uint8_t out[8];

    EXPECT_EQ(fxo_root_derive("s", 1, 32, 16, out, sizeof(out), nullptr),
              FXO_EINVAL);
    EXPECT_EQ(fxo_root_derive("s", 1, 256, 16, out, sizeof(out), nullptr),
              FXO_ERANGE);
    EXPECT_EQ(fxo_root_derive(nullptr, 0, 256, 1, out, sizeof(out), nullptr),
              FXO_EINVAL);
}
