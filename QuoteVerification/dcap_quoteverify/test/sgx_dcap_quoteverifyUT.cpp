// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#include <gtest/gtest.h>
#include "sgx_dcap_quoteverify.h"

#include <cstdint>
#include <vector>

namespace {

constexpr uint32_t kMinQuoteSize = 1020;  // QUOTE_MIN_SIZE

std::vector<uint8_t> MakeDummyQuote(size_t n = kMinQuoteSize + 16)
{
    return std::vector<uint8_t>(n, 0u);
}

}  // namespace

TEST(SgxDcapQuoteverifyTest, SetEnclaveLoadPolicy_ValidPolicy_ReturnsSuccess)
{
    quote3_error_t r = sgx_qv_set_enclave_load_policy(SGX_QL_PERSISTENT);
    EXPECT_TRUE(r == SGX_QL_SUCCESS ||
                r == SGX_QL_UNSUPPORTED_LOADING_POLICY)
        << "unexpected: 0x" << std::hex << r;
}

TEST(SgxDcapQuoteverifyTest, SetEnclaveLoadPolicy_OutOfRange_Rejected)
{
    auto bad = static_cast<sgx_ql_request_policy_t>(0xFFFF);
    EXPECT_EQ(SGX_QL_UNSUPPORTED_LOADING_POLICY,
              sgx_qv_set_enclave_load_policy(bad));
}

TEST(SgxQvGetQuoteSupplementalDataSize, NullPtr_Rejected)
{
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              sgx_qv_get_quote_supplemental_data_size(nullptr));
}

TEST(SgxQvGetQuoteSupplementalDataSize, ValidPtr_ReturnsSomething)
{
    uint32_t sz = 0;
    quote3_error_t r = sgx_qv_get_quote_supplemental_data_size(&sz);
    // A successful call must report a non-zero supplemental data size; a
    // failure (e.g. no enclave in the environment) is also acceptable, but
    // it must not claim success with a zero size.
    if (r == SGX_QL_SUCCESS) {
        EXPECT_GT(sz, 0u);
    }
}

TEST(TeeGetSupplementalDataVersionAndSize, NullQuote_Rejected)
{
    uint32_t v = 0, s = 0;
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              tee_get_supplemental_data_version_and_size(
                  nullptr, kMinQuoteSize, &v, &s));
}

TEST(TeeGetSupplementalDataVersionAndSize, ZeroSize_Rejected)
{
    auto q = MakeDummyQuote();
    uint32_t v = 0, s = 0;
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              tee_get_supplemental_data_version_and_size(
                  q.data(), 0, &v, &s));
}

TEST(TeeGetSupplementalDataVersionAndSize, TooSmall_Rejected)
{
    auto q = MakeDummyQuote(16);
    uint32_t v = 0, s = 0;
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              tee_get_supplemental_data_version_and_size(
                  q.data(), 16, &v, &s));
}

TEST(TeeGetSupplementalDataVersionAndSize, BothOutNull_Rejected)
{
    auto q = MakeDummyQuote();
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              tee_get_supplemental_data_version_and_size(
                  q.data(), static_cast<uint32_t>(q.size()),
                  nullptr, nullptr));
}

TEST(SgxQvSetPath, NullPath_Rejected)
{
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              sgx_qv_set_path(SGX_QV_QVE_PATH, nullptr));
}

TEST(SgxQvSetPath, NonExistentPath_Rejected)
{
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              sgx_qv_set_path(SGX_QV_QVE_PATH,
                              "/nonexistent/path/qve.signed.so"));
}

TEST(SgxQvSetPath, DirectoryNotRegularFile_Rejected)
{
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              sgx_qv_set_path(SGX_QV_QVE_PATH, "/tmp"));
}

TEST(SgxQvSetPath, BadPathType_Rejected)
{
    auto bad = static_cast<sgx_qv_path_type_t>(0xFF);
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              sgx_qv_set_path(bad, "/etc/hostname"));
}

TEST(SgxQvVerifyQuote, NullQuote_Rejected)
{
    uint32_t status = 0;
    sgx_ql_qv_result_t result;
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              sgx_qv_verify_quote(nullptr, 0, nullptr, 0,
                                  &status, &result, nullptr, 0, nullptr));
}

TEST(SgxQvVerifyQuote, MissingStatusPtr_Rejected)
{
    auto q = MakeDummyQuote();
    sgx_ql_qv_result_t result;
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              sgx_qv_verify_quote(q.data(),
                                  static_cast<uint32_t>(q.size()),
                                  nullptr, 0,
                                  nullptr, &result,
                                  nullptr, 0, nullptr));
}

TEST(SgxQvVerifyQuote, MissingResultPtr_Rejected)
{
    auto q = MakeDummyQuote();
    uint32_t status = 0;
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              sgx_qv_verify_quote(q.data(),
                                  static_cast<uint32_t>(q.size()),
                                  nullptr, 0,
                                  &status, nullptr,
                                  nullptr, 0, nullptr));
}

TEST(SgxQvVerifyQuote, TooSmallQuote_Rejected)
{
    auto q = MakeDummyQuote(16);
    uint32_t status = 0;
    sgx_ql_qv_result_t result;
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              sgx_qv_verify_quote(q.data(), 16, nullptr, 0,
                                  &status, &result,
                                  nullptr, 0, nullptr));
}

TEST(SgxQvVerifyQuote, SupplementalSizeWithoutBuffer_Rejected)
{
    auto q = MakeDummyQuote();
    uint32_t status = 0;
    sgx_ql_qv_result_t result;
    quote3_error_t r = sgx_qv_verify_quote(q.data(),
                                           static_cast<uint32_t>(q.size()),
                                           nullptr, 0,
                                           &status, &result,
                                           nullptr, 1024, nullptr);
    EXPECT_NE(SGX_QL_SUCCESS, r);
}
