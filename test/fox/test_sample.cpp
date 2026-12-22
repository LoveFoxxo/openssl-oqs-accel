/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 * Licensed under the Apache License 2.0.
 */

#include <gtest/gtest.h>

#include <cstring>
#include <set>
#include <vector>

#include "crypto/fox/fxo_sample/fxo_sample.h"
#include "crypto/fox/fxo_sha512x/fxo_sha512x.h"

namespace {

struct StreamCtx {
    FXO_XOF xof;
};

int stream_rng(void *ctx, void *out, size_t len)
{
    StreamCtx *s = static_cast<StreamCtx *>(ctx);

    return fxo_xof_squeeze(&s->xof, out, len) == FXO_OK ? 0 : -1;
}

class FxoRng {
public:
    explicit FxoRng(const char *seed)
    {
        ctx_.xof = FXO_XOF{};
        EXPECT_EQ(fxo_xof_init(&ctx_.xof, seed, strlen(seed), "test-rng"), FXO_OK);
        rng_.fn = stream_rng;
        rng_.ctx = &ctx_;
    }
    ~FxoRng()
    {
        fxo_xof_cleanup(&ctx_.xof);
    }
    FXO_RNG *get()
    {
        return &rng_;
    }

private:
    StreamCtx ctx_;
    FXO_RNG rng_{};
};

}  // namespace

TEST(fxo_sample, StaysInRangeAndCoversIt)
{
    FxoRng src("range");
    const uint64_t bound = 7;
    std::vector<unsigned> hits(bound, 0);

    for (int i = 0; i < 2000; i++) {
        uint64_t v = 0;

        ASSERT_EQ(fxo_sample_u64(src.get(), bound, &v), FXO_OK);
        ASSERT_LT(v, bound);
        hits[v]++;
    }
    for (unsigned h : hits)
        EXPECT_GT(h, 100u);
}

TEST(fxo_sample, RejectsZeroBound)
{
    FxoRng src("zero");
    uint64_t v;

    EXPECT_EQ(fxo_sample_u64(src.get(), 0, &v), FXO_EINVAL);
}

TEST(fxo_sample, ShuffleIsPermutation)
{
    FxoRng src("shuffle");
    unsigned data[16];

    for (unsigned i = 0; i < 16; i++)
        data[i] = i;
    ASSERT_EQ(fxo_sample_shuffle(src.get(), data, 16, sizeof(data[0])), FXO_OK);
    std::set<unsigned> seen;
    for (unsigned v : data) {
        EXPECT_EQ(seen.count(v), 0u);
        seen.insert(v);
    }
    EXPECT_EQ(seen.size(), 16u);
}

TEST(fxo_sample, DistinctValues)
{
    FxoRng src("distinct");
    uint32_t out[64];
    std::set<uint32_t> seen;

    ASSERT_EQ(fxo_sample_distinct(src.get(), 100, out, 64), FXO_OK);
    for (uint32_t v : out) {
        ASSERT_LT(v, 100u);
        EXPECT_EQ(seen.count(v), 0u);
        seen.insert(v);
    }
    EXPECT_EQ(seen.size(), 64u);
    EXPECT_EQ(fxo_sample_distinct(src.get(), 10, out, 64), FXO_EINVAL);
}
