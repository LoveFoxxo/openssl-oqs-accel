/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 * Licensed under the Apache License 2.0.
 */

#include <gtest/gtest.h>

#include <cstring>

#include "crypto/fox/fxo_random/fxo_random.h"

namespace {

void fill(uint8_t *p, size_t n, uint8_t base)
{
    for (size_t i = 0; i < n; i++)
        p[i] = static_cast<uint8_t>(base + i);
}

}  // namespace

TEST(fxo_random, Selftest)
{
    EXPECT_EQ(fxo_random_selftest(), FXO_OK);
}

TEST(fxo_random, DeterministicPerSeed)
{
    uint8_t entropy[32], nonce[16], a[128], b[128], c[128];
    FXO_DRBG *x = nullptr, *y = nullptr, *z = nullptr;

    fill(entropy, sizeof(entropy), 1);
    fill(nonce, sizeof(nonce), 2);
    ASSERT_EQ(fxo_drbg_new(&x, entropy, sizeof(entropy), nonce, sizeof(nonce),
                           "p", 1), FXO_OK);
    ASSERT_EQ(fxo_drbg_new(&y, entropy, sizeof(entropy), nonce, sizeof(nonce),
                           "p", 1), FXO_OK);
    ASSERT_EQ(fxo_drbg_generate(x, a, sizeof(a), nullptr, 0), FXO_OK);
    ASSERT_EQ(fxo_drbg_generate(y, b, sizeof(b), nullptr, 0), FXO_OK);
    EXPECT_EQ(0, memcmp(a, b, sizeof(a)));

    nonce[0] ^= 0xff;
    ASSERT_EQ(fxo_drbg_new(&z, entropy, sizeof(entropy), nonce, sizeof(nonce),
                           "p", 1), FXO_OK);
    ASSERT_EQ(fxo_drbg_generate(z, c, sizeof(c), nullptr, 0), FXO_OK);
    EXPECT_NE(0, memcmp(a, c, sizeof(a)));
    fxo_drbg_free(x);
    fxo_drbg_free(y);
    fxo_drbg_free(z);
}

TEST(fxo_random, ReseedChangesStream)
{
    uint8_t entropy[32], more[32], nonce[16], a[64], b[64], c[64];
    FXO_DRBG *x = nullptr, *y = nullptr;

    fill(entropy, sizeof(entropy), 0x10);
    fill(more, sizeof(more), 0x80);
    fill(nonce, sizeof(nonce), 0x20);
    ASSERT_EQ(fxo_drbg_new(&x, entropy, sizeof(entropy), nonce, sizeof(nonce),
                           nullptr, 0), FXO_OK);
    ASSERT_EQ(fxo_drbg_new(&y, entropy, sizeof(entropy), nonce, sizeof(nonce),
                           nullptr, 0), FXO_OK);
    ASSERT_EQ(fxo_drbg_generate(x, a, sizeof(a), nullptr, 0), FXO_OK);
    ASSERT_EQ(fxo_drbg_reseed(x, more, sizeof(more), nullptr, 0), FXO_OK);
    ASSERT_EQ(fxo_drbg_generate(x, b, sizeof(b), nullptr, 0), FXO_OK);
    ASSERT_EQ(fxo_drbg_generate(y, c, sizeof(c), nullptr, 0), FXO_OK);
    EXPECT_NE(0, memcmp(b, c, sizeof(b)));
    fxo_drbg_free(x);
    fxo_drbg_free(y);
}

TEST(fxo_random, RejectsWeakSeeds)
{
    uint8_t entropy[16], nonce[16];
    FXO_DRBG *d = nullptr;

    fill(entropy, sizeof(entropy), 3);
    fill(nonce, sizeof(nonce), 4);
    EXPECT_EQ(fxo_drbg_new(&d, entropy, sizeof(entropy), nonce, sizeof(nonce),
                           nullptr, 0), FXO_EINVAL);
    EXPECT_EQ(fxo_drbg_generate(nullptr, entropy, 4, nullptr, 0), FXO_EINVAL);
    fxo_drbg_free(nullptr);
}

TEST(fxo_random, OsEntropy)
{
    uint8_t buf[64], zero[64];

    memset(zero, 0, sizeof(zero));
    ASSERT_EQ(fxo_random_bytes(buf, sizeof(buf)), FXO_OK);
    EXPECT_NE(0, memcmp(buf, zero, sizeof(buf)));
}
