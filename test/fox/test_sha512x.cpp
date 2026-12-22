/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 * Licensed under the Apache License 2.0.
 */

#include <gtest/gtest.h>

#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

#include "crypto/fox/fxo_sha512x/fxo_sha512x.h"

static std::string hex(const uint8_t *p, size_t n)
{
    static const char digits[] = "0123456789abcdef";
    std::string out;

    for (size_t i = 0; i < n; i++) {
        out.push_back(digits[p[i] >> 4]);
        out.push_back(digits[p[i] & 0x0f]);
    }
    return out;
}

static std::string digest_of(const std::string &s)
{
    uint8_t out[FXO_SHA512_DIGEST_LENGTH];

    EXPECT_EQ(fxo_sha512(s.data(), s.size(), out), FXO_OK);
    return hex(out, sizeof(out));
}

TEST(fxo_sha512x, KnownVectors)
{
    EXPECT_EQ(digest_of(""),
              "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
              "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e");
    EXPECT_EQ(digest_of("abc"),
              "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
              "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
    EXPECT_EQ(digest_of("The quick brown fox jumps over the lazy dog"),
              "07e547d9586f6a73f73fbac0435ed76951218fb7d0c8d788a309d785436bbb64"
              "2e93a252a954f23912547d1e8a3b5ed6e1bfd7097821233fa0538f3db854fee6");
}

TEST(fxo_sha512x, StreamingMatchesOneShot)
{
    std::vector<uint8_t> data(100000);

    for (size_t i = 0; i < data.size(); i++)
        data[i] = static_cast<uint8_t>(i * 7 + 3);
    uint8_t one[FXO_SHA512_DIGEST_LENGTH], many[FXO_SHA512_DIGEST_LENGTH];
    ASSERT_EQ(fxo_sha512(data.data(), data.size(), one), FXO_OK);

    FXO_SHA512_CTX ctx;
    ASSERT_EQ(fxo_sha512_init(&ctx), FXO_OK);
    size_t off = 0, step = 1;
    while (off < data.size()) {
        size_t take = std::min(step, data.size() - off);

        ASSERT_EQ(fxo_sha512_update(&ctx, data.data() + off, take), FXO_OK);
        off += take;
        step = step * 3 + 1;
    }
    ASSERT_EQ(fxo_sha512_final(&ctx, many), FXO_OK);
    EXPECT_EQ(0, memcmp(one, many, sizeof(one)));
}

TEST(fxo_sha512x, XofIsPrefixConsistent)
{
    FXO_XOF a, b;
    uint8_t big[256], small[100];

    ASSERT_EQ(fxo_xof_init(&a, "key", 3, "label"), FXO_OK);
    ASSERT_EQ(fxo_xof_squeeze(&a, big, sizeof(big)), FXO_OK);
    ASSERT_EQ(fxo_xof_init(&b, "key", 3, "label"), FXO_OK);
    ASSERT_EQ(fxo_xof_squeeze(&b, small, 10), FXO_OK);
    ASSERT_EQ(fxo_xof_squeeze(&b, small + 10, sizeof(small) - 10), FXO_OK);
    EXPECT_EQ(0, memcmp(big, small, sizeof(small)));
    fxo_xof_cleanup(&a);
    fxo_xof_cleanup(&b);
}

TEST(fxo_sha512x, XofDomainSeparation)
{
    FXO_XOF a, b;
    uint8_t x[64], y[64];

    ASSERT_EQ(fxo_xof_init(&a, "key", 3, "label-a"), FXO_OK);
    ASSERT_EQ(fxo_xof_init(&b, "key", 3, "label-b"), FXO_OK);
    ASSERT_EQ(fxo_xof_squeeze(&a, x, sizeof(x)), FXO_OK);
    ASSERT_EQ(fxo_xof_squeeze(&b, y, sizeof(y)), FXO_OK);
    EXPECT_NE(0, memcmp(x, y, sizeof(x)));
    fxo_xof_cleanup(&a);
    fxo_xof_cleanup(&b);

    ASSERT_EQ(fxo_xof_init(&a, "key", 3, "label"), FXO_OK);
    ASSERT_EQ(fxo_xof_init(&b, "key2", 4, "label"), FXO_OK);
    ASSERT_EQ(fxo_xof_squeeze(&a, x, sizeof(x)), FXO_OK);
    ASSERT_EQ(fxo_xof_squeeze(&b, y, sizeof(y)), FXO_OK);
    EXPECT_NE(0, memcmp(x, y, sizeof(x)));
    fxo_xof_cleanup(&a);
    fxo_xof_cleanup(&b);
}

TEST(fxo_sha512x, TagProperties)
{
    char t1[33], t2[33], t3[33];

    ASSERT_EQ(fxo_xof_tag("k", 1, "v1", "payload", 7, t1, 32), FXO_OK);
    ASSERT_EQ(fxo_xof_tag("k", 1, "v1", "payload", 7, t2, 32), FXO_OK);
    ASSERT_EQ(fxo_xof_tag("k", 1, "v1", "payloaX", 7, t3, 32), FXO_OK);
    EXPECT_STREQ(t1, t2);
    EXPECT_STRNE(t1, t3);
    EXPECT_EQ(strlen(t1), 32u);
    for (size_t i = 0; i < 32; i++)
        EXPECT_TRUE((t1[i] >= '0' && t1[i] <= '9') || (t1[i] >= 'a' && t1[i] <= 'f'));
    EXPECT_EQ(fxo_xof_tag("k", 1, "v1", "payload", 7, t1, 31), FXO_EINVAL);
    EXPECT_EQ(fxo_xof_tag("k", 1, "v1", "payload", 7, t1, 130), FXO_ERANGE);
}
