/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 * Licensed under the Apache License 2.0.
 */

#include <gtest/gtest.h>

#include <cstring>
#include <vector>

#include "crypto/fox/fxo_iso/fxo_iso.h"

TEST(fxo_iso, ZeroAndOverflow)
{
    unsigned char buf[16];

    memset(buf, 0x5a, sizeof(buf));
    fxo_iso_zero(buf, sizeof(buf));
    for (unsigned char c : buf)
        EXPECT_EQ(c, 0);

    uint64_t r = 0;
    EXPECT_EQ(fxo_iso_add_overflow_u64(UINT64_MAX, 1, &r), 1);
    EXPECT_EQ(fxo_iso_add_overflow_u64(2, 3, &r), 0);
    EXPECT_EQ(r, 5u);
    EXPECT_EQ(fxo_iso_mul_overflow_u64(UINT64_MAX, 2, &r), 1);
    EXPECT_EQ(fxo_iso_mul_overflow_u64(6, 7, &r), 0);
    EXPECT_EQ(r, 42u);
}

TEST(fxo_iso, AllocIsZeroedAndWiped)
{
    unsigned char *p = static_cast<unsigned char *>(fxo_iso_alloc(4096));

    ASSERT_NE(p, nullptr);
    for (size_t i = 0; i < 4096; i++)
        ASSERT_EQ(p[i], 0);
    memset(p, 0xa5, 4096);
    fxo_iso_free(p, 4096);

    unsigned char *q = static_cast<unsigned char *>(fxo_iso_alloc_aligned(64, 64));

    ASSERT_NE(q, nullptr);
    EXPECT_EQ(reinterpret_cast<uintptr_t>(q) % 64, 0u);
    fxo_iso_free(q, 64);
    EXPECT_EQ(fxo_iso_alloc(0), nullptr);
}

TEST(fxo_iso, ConstantTime)
{
    unsigned char a[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    unsigned char b[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };

    EXPECT_EQ(fxo_iso_ct_equal(a, b, sizeof(a)), 1);
    b[7] ^= 1;
    EXPECT_EQ(fxo_iso_ct_equal(a, b, sizeof(a)), 0);
    EXPECT_EQ(fxo_iso_ct_select_u8(1, 0xaa, 0x55), 0xaa);
    EXPECT_EQ(fxo_iso_ct_select_u8(0, 0xaa, 0x55), 0x55);
    EXPECT_EQ(fxo_iso_ct_mask_u8(1), 0xff);
    EXPECT_EQ(fxo_iso_ct_mask_u8(0), 0x00);
}

TEST(fxo_iso, ProtectionAndAtomics)
{
    size_t ps = 4096;
    unsigned char *p = static_cast<unsigned char *>(fxo_iso_alloc(ps));

    ASSERT_NE(p, nullptr);
    p[0] = 1;
    EXPECT_EQ(fxo_iso_protect(p, ps, FXO_PROT_RO), FXO_OK);
    EXPECT_EQ(fxo_iso_protect(p, ps, FXO_PROT_RW), FXO_OK);
    p[0] = 2;
    EXPECT_EQ(fxo_iso_protect(p, ps, FXO_PROT_RX), FXO_OK);
    EXPECT_EQ(fxo_iso_protect(p, ps, FXO_PROT_RW), FXO_OK);
    fxo_iso_free(p, ps);

    volatile int32_t v = 1;
    EXPECT_EQ(fxo_iso_atomic_load(&v), 1);
    EXPECT_EQ(fxo_iso_atomic_add(&v, 4), 5);
    EXPECT_EQ(fxo_iso_atomic_cas(&v, 5, 9), 5);
    EXPECT_EQ(fxo_iso_atomic_load(&v), 9);
    fxo_iso_atomic_store(&v, 0);
    EXPECT_EQ(fxo_iso_atomic_load(&v), 0);
}

TEST(fxo_iso, ScrubDoesNotCrash)
{
    unsigned char buf[200];

    memset(buf, 0x77, sizeof(buf));
    fxo_iso_scrub(buf, sizeof(buf));
    fxo_iso_barrier();
    for (unsigned char c : buf)
        EXPECT_EQ(c, 0);
}
