/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 * Licensed under the Apache License 2.0.
 */

#include <gtest/gtest.h>

#include <cstring>

#include "crypto/fox/fxo_box/fxo_box.h"

TEST(fxo_box, CapabilityIsStableAndNonZero)
{
    uint64_t a = 0, b = 0;

    ASSERT_EQ(fxo_box_capability(&a), FXO_OK);
    ASSERT_EQ(fxo_box_capability(&b), FXO_OK);
    EXPECT_EQ(a, b);
    EXPECT_NE(a, 0u);
}

TEST(fxo_box, OpenRequiresCapability)
{
    FXO_BOX *box = nullptr;
    void *data = nullptr;
    size_t size = 0;
    uint64_t cap = 0;

    ASSERT_EQ(fxo_box_new(&box, 100), FXO_OK);
    ASSERT_EQ(fxo_box_size(box), 100u);
    ASSERT_EQ(fxo_box_capability(&cap), FXO_OK);

    EXPECT_EQ(fxo_box_open(box, cap ^ 1, &data, &size), FXO_EDENIED);
    EXPECT_EQ(data, nullptr);

    ASSERT_EQ(fxo_box_open(box, cap, &data, &size), FXO_OK);
    ASSERT_NE(data, nullptr);
    EXPECT_EQ(size, 100u);
    EXPECT_EQ(fxo_box_open(box, cap, &data, &size), FXO_ESTATE);

    const char secret[] = "top-secret-key-material";
    ASSERT_EQ(fxo_box_write(box, cap, 0, secret, sizeof(secret)), FXO_OK);
    EXPECT_EQ(fxo_box_write(box, cap ^ 1, 0, secret, sizeof(secret)),
              FXO_EDENIED);
    EXPECT_EQ(fxo_box_write(box, cap, 95, secret, sizeof(secret)), FXO_ERANGE);
    EXPECT_EQ(0, memcmp(static_cast<unsigned char *>(data), secret,
                        sizeof(secret)));
    fxo_box_free(box);
}

TEST(fxo_box, SealWipesAndDigestIsStable)
{
    FXO_BOX *box = nullptr;
    void *data = nullptr;
    size_t size = 0;
    uint64_t cap = 0;
    uint8_t before[64], after[64], sealed[64];

    ASSERT_EQ(fxo_box_new(&box, 64), FXO_OK);
    ASSERT_EQ(fxo_box_capability(&cap), FXO_OK);
    ASSERT_EQ(fxo_box_open(box, cap, &data, &size), FXO_OK);
    memset(data, 0x5a, size);
    ASSERT_EQ(fxo_box_digest(box, before), FXO_OK);
    ASSERT_EQ(fxo_box_close(box), FXO_OK);
    ASSERT_EQ(fxo_box_digest(box, after), FXO_OK);
    ASSERT_EQ(fxo_box_digest(box, sealed), FXO_OK);
    EXPECT_EQ(0, memcmp(after, sealed, sizeof(after)));   /* stable when sealed */
    EXPECT_NE(0, memcmp(before, after, sizeof(before)));  /* content wiped */

    ASSERT_EQ(fxo_box_open(box, cap, &data, &size), FXO_OK);
    for (size_t i = 0; i < size; i++)
        ASSERT_EQ(static_cast<unsigned char *>(data)[i], 0);
    fxo_box_free(box);
}

TEST(fxo_box, RejectsBadArguments)
{
    FXO_BOX *box = nullptr;
    void *data = nullptr;
    size_t size = 0;

    EXPECT_EQ(fxo_box_new(nullptr, 16), FXO_EINVAL);
    EXPECT_EQ(fxo_box_new(&box, 0), FXO_EINVAL);
    EXPECT_EQ(fxo_box_open(nullptr, 1, &data, &size), FXO_EINVAL);
    EXPECT_EQ(fxo_box_close(nullptr), FXO_EINVAL);
    EXPECT_EQ(fxo_box_capability(nullptr), FXO_EINVAL);
    fxo_box_free(nullptr);
}
