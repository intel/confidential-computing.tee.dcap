// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#include <gtest/gtest.h>
#include <cstring>

#include "pck_cert_selection.h"

namespace {

// Minimal valid-shape TCBInfo (will fail parsing inside but lets us reach the
// validation branches in PCKSorter / TCBManager).
constexpr const char* kBadJson = "{not-json}";

TEST(PckCertSelect, NullPlatformSvnRejected)
{
    const char* pem[] = {"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"};
    uint32_t best = 0;
    EXPECT_EQ(PCK_CERT_SELECT_INVALID_ARG,
              pck_cert_select(nullptr, 0, 0, kBadJson, pem, 1, &best));
}

TEST(PckCertSelect, NullTcbInfoRejected)
{
    cpu_svn_t svn{};
    const char* pem[] = {"x"};
    uint32_t best = 0;
    EXPECT_EQ(PCK_CERT_SELECT_INVALID_ARG,
              pck_cert_select(&svn, 0, 0, nullptr, pem, 1, &best));
}

TEST(PckCertSelect, NullPemArrayRejected)
{
    cpu_svn_t svn{};
    uint32_t best = 0;
    EXPECT_EQ(PCK_CERT_SELECT_INVALID_ARG,
              pck_cert_select(&svn, 0, 0, kBadJson, nullptr, 1, &best));
}

TEST(PckCertSelect, ZeroNcertsRejected)
{
    cpu_svn_t svn{};
    const char* pem[] = {"x"};
    uint32_t best = 0;
    EXPECT_EQ(PCK_CERT_SELECT_INVALID_ARG,
              pck_cert_select(&svn, 0, 0, kBadJson, pem, 0, &best));
}

TEST(PckCertSelect, NullBestIndexRejected)
{
    cpu_svn_t svn{};
    const char* pem[] = {"x"};
    EXPECT_EQ(PCK_CERT_SELECT_INVALID_ARG,
              pck_cert_select(&svn, 0, 0, kBadJson, pem, 1, nullptr));
}

TEST(PckCertSelect, MalformedJsonProducesError)
{
    cpu_svn_t svn{};
    const char* pem[] = {"-----BEGIN CERTIFICATE-----\nXXXX\n-----END CERTIFICATE-----\n"};
    uint32_t best = 0;
    pck_cert_selection_res_t r =
        pck_cert_select(&svn, 0, 0, kBadJson, pem, 1, &best);
    EXPECT_NE(PCK_CERT_SELECT_SUCCESS, r);
}

TEST(PlatformSgxHwConfig, NullPlatformSvnRejected)
{
    uint32_t cfg = 0;
    EXPECT_EQ(PCK_CERT_SELECT_INVALID_ARG,
              platform_sgx_hw_config(nullptr, kBadJson, &cfg));
}

TEST(PlatformSgxHwConfig, NullTcbInfoRejected)
{
    cpu_svn_t svn{};
    uint32_t cfg = 0;
    EXPECT_EQ(PCK_CERT_SELECT_INVALID_ARG,
              platform_sgx_hw_config(&svn, nullptr, &cfg));
}

TEST(PlatformSgxHwConfig, NullConfigIdRejected)
{
    cpu_svn_t svn{};
    EXPECT_EQ(PCK_CERT_SELECT_INVALID_ARG,
              platform_sgx_hw_config(&svn, kBadJson, nullptr));
}

TEST(PlatformSgxHwConfig, MalformedJsonProducesError)
{
    cpu_svn_t svn{};
    uint32_t cfg = 0;
    pck_cert_selection_res_t r =
        platform_sgx_hw_config(&svn, kBadJson, &cfg);
    EXPECT_NE(PCK_CERT_SELECT_SUCCESS, r);
}

}  // namespace
