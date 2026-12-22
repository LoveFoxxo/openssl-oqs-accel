/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 * Licensed under the Apache License 2.0.
 */

#include <gtest/gtest.h>

#include <cstring>

#include "crypto/fox/fxo_kdf/fxo_kdf.h"

static const FXO_KDF_PARAMS params = { 64, 2 };

TEST(fxo_kdf, Deterministic)
{
    uint8_t salt[16], a[32], b[32];

    memset(salt, 0x42, sizeof(salt));
    ASSERT_EQ(fxo_kdf_derive("password", 8, salt, sizeof(salt), &params,
                             a, sizeof(a)), FXO_OK);
    ASSERT_EQ(fxo_kdf_derive("password", 8, salt, sizeof(salt), &params,
                             b, sizeof(b)), FXO_OK);
    EXPECT_EQ(0, memcmp(a, b, sizeof(a)));
}

TEST(fxo_kdf, EveryInputChangesOutput)
{
    uint8_t salt[16], a[32], b[32];

    memset(salt, 0x42, sizeof(salt));
    ASSERT_EQ(fxo_kdf_derive("password", 8, salt, sizeof(salt), &params,
                             a, sizeof(a)), FXO_OK);

    ASSERT_EQ(fxo_kdf_derive("passwore", 8, salt, sizeof(salt), &params,
                             b, sizeof(b)), FXO_OK);
    EXPECT_NE(0, memcmp(a, b, sizeof(a)));

    salt[0] ^= 1;
    ASSERT_EQ(fxo_kdf_derive("password", 8, salt, sizeof(salt), &params,
                             b, sizeof(b)), FXO_OK);
    EXPECT_NE(0, memcmp(a, b, sizeof(a)));

    {
        FXO_KDF_PARAMS p2 = { 64, 3 };

        ASSERT_EQ(fxo_kdf_derive("password", 8, salt, sizeof(salt), &p2,
                                 b, sizeof(b)), FXO_OK);
        EXPECT_NE(0, memcmp(a, b, sizeof(a)));
    }
}

TEST(fxo_kdf, OutputLengthsAndParameters)
{
    uint8_t salt[16], out[96];

    memset(salt, 0x11, sizeof(salt));
    memset(out, 0xcc, sizeof(out));
    ASSERT_EQ(fxo_kdf_derive("pw", 2, salt, sizeof(salt), &params, out, 64),
              FXO_OK);
    for (size_t i = 64; i < sizeof(out); i++)
        EXPECT_EQ(out[i], 0xcc);        /* beyond requested length untouched */

    FXO_KDF_PARAMS bad = { 0, 1 };
    EXPECT_EQ(fxo_kdf_derive("pw", 2, salt, sizeof(salt), &bad, out, 16),
              FXO_ERANGE);
    bad.m_kib = 64;
    bad.t_cost = 0;
    EXPECT_EQ(fxo_kdf_params_check(&bad), FXO_ERANGE);
    EXPECT_EQ(fxo_kdf_derive("pw", 2, salt, 8, &params, out, 16), FXO_EINVAL);
}
