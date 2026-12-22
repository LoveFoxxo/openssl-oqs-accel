/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 * Licensed under the Apache License 2.0.
 */

#include <gtest/gtest.h>

#include <cstring>

#include "crypto/fox/fxo_lap/fxo_lap.h"

TEST(fxo_lap, RoundTripAllLaneCounts)
{
    uint32_t in[FXO_LAP_MAX_LANES], mid[FXO_LAP_MAX_LANES];
    uint32_t out[FXO_LAP_MAX_LANES];
    const uint32_t decays[] = { 3, 5, 7, 9, 0x80000001u };

    for (size_t lanes = 1; lanes <= FXO_LAP_MAX_LANES; lanes++) {
        for (size_t i = 0; i < lanes; i++)
            in[i] = 0x9e3779b9u * (uint32_t)(i + 1) + 0x1234567u;
        for (uint32_t d : decays) {
            ASSERT_EQ(fxo_lap_forward(in, lanes, d, mid), FXO_OK);
            ASSERT_EQ(fxo_lap_inverse(mid, lanes, d, out), FXO_OK);
            EXPECT_EQ(0, memcmp(in, out, lanes * sizeof(uint32_t)))
                << "lanes=" << lanes << " decay=" << d;
        }
    }
}

TEST(fxo_lap, InPlaceAndComplex)
{
    uint32_t buf[8], copy[8], re[8], im[8], ore[8], oim[8];

    for (size_t i = 0; i < 8; i++) {
        re[i] = (uint32_t)(i * 3 + 1);
        im[i] = (uint32_t)(i * 5 + 2);
    }
    memcpy(buf, re, sizeof(buf));
    memcpy(copy, re, sizeof(copy));
    ASSERT_EQ(fxo_lap_forward(buf, 8, 11, buf), FXO_OK);
    ASSERT_EQ(fxo_lap_forward(copy, 8, 11, copy), FXO_OK);
    EXPECT_EQ(0, memcmp(buf, copy, sizeof(buf)));

    ASSERT_EQ(fxo_lap_forward_cplx(re, im, 8, 11, ore, oim), FXO_OK);
    ASSERT_EQ(fxo_lap_inverse_cplx(ore, oim, 8, 11, re, im), FXO_OK);
    for (size_t i = 0; i < 8; i++) {
        EXPECT_EQ(re[i], (uint32_t)(i * 3 + 1));
        EXPECT_EQ(im[i], (uint32_t)(i * 5 + 2));
    }
}

TEST(fxo_lap, RejectsDegenerateParameters)
{
    uint32_t buf[4] = { 1, 2, 3, 4 };

    EXPECT_EQ(fxo_lap_forward(buf, 4, 4, buf), FXO_EINVAL);   /* even decay */
    EXPECT_EQ(fxo_lap_forward(buf, 0, 3, buf), FXO_EINVAL);
    EXPECT_EQ(fxo_lap_forward(buf, FXO_LAP_MAX_LANES + 1, 3, buf), FXO_EINVAL);
    EXPECT_EQ(fxo_lap_forward(nullptr, 4, 3, buf), FXO_EINVAL);
}

TEST(fxo_lap, CoefficientsDependOnLaneOrder)
{
    uint32_t a[4] = { 1, 2, 3, 4 }, b[4] = { 4, 3, 2, 1 };
    uint32_t ta[4], tb[4];

    ASSERT_EQ(fxo_lap_forward(a, 4, 3, ta), FXO_OK);
    ASSERT_EQ(fxo_lap_forward(b, 4, 3, tb), FXO_OK);
    EXPECT_NE(0, memcmp(ta, tb, sizeof(ta)));
    /* lane 0 is a pure gain: y0 = x0 */
    EXPECT_EQ(ta[0], a[0]);
    EXPECT_EQ(tb[0], b[0]);
}
