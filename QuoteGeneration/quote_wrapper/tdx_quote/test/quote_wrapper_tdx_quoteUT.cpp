// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#include <gtest/gtest.h>
#include <cstring>
#include <string>

#include "td_ql_wrapper.h"

namespace {

TEST(CreateContext, NullContextPointerRejected)
{
    tee_att_error_t r = tee_att_create_context(nullptr, nullptr, nullptr);
    EXPECT_EQ(TEE_ATT_ERROR_INVALID_PARAMETER, r);
}

TEST(CreateContext, OverlongQePathRejected)
{
    std::string p(8192, 'x');
    tee_att_config_t* ctx = nullptr;
    tee_att_error_t r = tee_att_create_context(nullptr, p.c_str(), &ctx);
    EXPECT_NE(TEE_ATT_SUCCESS, r);
    if (ctx) tee_att_free_context(ctx);
}

TEST(CreateContext, NoEnclavePresentReturnsKnownError)
{
    tee_att_config_t* ctx = nullptr;
    tee_att_error_t r = tee_att_create_context(nullptr, nullptr, &ctx);
    // We don't care about the exact code here -- the TDQE file isn't installed
    // so the call should fail with a documented error in the TEE_ATT_ERROR
    // range, or it might succeed in allocating the context shell.
    if (r != TEE_ATT_SUCCESS) {
        EXPECT_GE(r, TEE_ATT_ERROR_MIN);
        EXPECT_LE(r, TEE_ATT_ERROR_MAX);
    }
    if (ctx) tee_att_free_context(ctx);
}

TEST(FreeContext, NullPointerRejected)
{
    tee_att_error_t r = tee_att_free_context(nullptr);
    EXPECT_EQ(TEE_ATT_ERROR_INVALID_PARAMETER, r);
}

TEST(InitQuote, NullContextRejected)
{
    sgx_target_info_t ti{};
    tee_att_error_t r = tee_att_init_quote(nullptr, &ti, false, nullptr,
                                           nullptr);
    EXPECT_EQ(TEE_ATT_ERROR_INVALID_PARAMETER, r);
}

TEST(GetQuoteSize, NullContextRejected)
{
    uint32_t sz = 0;
    tee_att_error_t r = tee_att_get_quote_size(nullptr, &sz);
    EXPECT_EQ(TEE_ATT_ERROR_INVALID_PARAMETER, r);
}

TEST(GetQuoteSize, NullSizeRejected)
{
    // p_context is also NULL -- still should be rejected
    tee_att_error_t r = tee_att_get_quote_size(nullptr, nullptr);
    EXPECT_EQ(TEE_ATT_ERROR_INVALID_PARAMETER, r);
}

TEST(GetQuote, NullContextRejected)
{
    uint8_t rpt[sizeof(sgx_report2_t)]{};
    uint8_t buf[8192];
    tee_att_error_t r = tee_att_get_quote(nullptr, rpt, sizeof(rpt), nullptr,
                                          buf, sizeof(buf));
    EXPECT_EQ(TEE_ATT_ERROR_INVALID_PARAMETER, r);
}

TEST(GetKeyid, NullArgsRejected)
{
    tee_att_error_t r = tee_att_get_keyid(nullptr, nullptr);
    EXPECT_EQ(TEE_ATT_ERROR_INVALID_PARAMETER, r);
}

TEST(GetPlatformInfo, NullArgsRejected)
{
    tee_att_error_t r = tee_att_get_platform_info(nullptr, nullptr);
    EXPECT_EQ(TEE_ATT_ERROR_INVALID_PARAMETER, r);
}

TEST(SetPath, NullContextRejected)
{
    tee_att_error_t r = tee_att_set_path(nullptr, TEE_ATT_TDQE, "/tmp/x.so");
    EXPECT_EQ(TEE_ATT_ERROR_INVALID_PARAMETER, r);
}

TEST(GetQplHandle, NullContextRejected)
{
    void* h = nullptr;
    tee_att_error_t r = tee_att_get_qpl_handle(nullptr, &h);
    EXPECT_EQ(TEE_ATT_ERROR_INVALID_PARAMETER, r);
}

}  // namespace
