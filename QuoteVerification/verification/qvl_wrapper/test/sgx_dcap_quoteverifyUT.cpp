// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#include <gtest/gtest.h>
#include "sgx_dcap_quoteverify.h"

#include <cstdint>
#include <ios>
#include <vector>

namespace {

constexpr uint32_t kMinQuoteSize = 1020;  // QUOTE_MIN_SIZE

std::vector<uint8_t> MakeDummyQuote(size_t n = kMinQuoteSize + 16)
{
    return std::vector<uint8_t>(n, 0u);
}

// Mirrors qvl_common_defs.h; spelled out here so the test states the contract it pins.
constexpr uint32_t kSgxQuoteType = 0x0;
constexpr uint32_t kCollateralVersion3 = 0x3;

sgx_ql_qve_collateral_t MakeCollateral(uint32_t tee_type, uint32_t version)
{
    sgx_ql_qve_collateral_t c{};
    c.tee_type = tee_type;
    c.version = version;
    return c;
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

// tee_verify_quote_env reinterpret_casts an opaque buffer, so the header gate is
// the only thing standing between a wrong-but-right-sized blob and a struct walk.
// A rejected header returns INVALID_PARAMETER; an accepted one gets past the gate
// and fails later for an unrelated reason, which is what tells the two apart.
//
// tee_verify_quote_qvt_env is deliberately not covered here: it also returns
// INVALID_PARAMETER when the supplemental-data size check fails, so with a dummy
// quote both outcomes collapse to the same code and a test there would pass with
// or without the gate.
namespace {

quote3_error_t verify_quote_env_with(const uint8_t *p_collateral, uint32_t size)
{
    auto q = MakeDummyQuote();
    uint32_t status = 0;
    sgx_ql_qv_result_t result = SGX_QL_QV_RESULT_UNSPECIFIED;
    return tee_verify_quote_env(q.data(), static_cast<uint32_t>(q.size()),
                                p_collateral, size,
                                1, &status, &result,
                                nullptr, nullptr, TEE_ATT_ENV_LIV);
}

const uint8_t *as_bytes(const sgx_ql_qve_collateral_t &c)
{
    return reinterpret_cast<const uint8_t *>(&c);
}

constexpr uint32_t kCollateralSize = sizeof(sgx_ql_qve_collateral_t);

}  // namespace

// Past the gate the dummy quote fails downstream as SGX_QL_ERROR_UNEXPECTED, so that
// code - not merely "something other than the rejection" - is what passing looks like here.
constexpr quote3_error_t kPastTheGate = SGX_QL_ERROR_UNEXPECTED;

TEST(CollateralHeaderGate, VerifyQuoteEnv_SupportedHeaderPassesGate)
{
    const auto c = MakeCollateral(kSgxQuoteType, kCollateralVersion3);
    EXPECT_EQ(kPastTheGate, verify_quote_env_with(as_bytes(c), kCollateralSize));
}

TEST(CollateralHeaderGate, VerifyQuoteEnv_UnknownTeeTypeRejected)
{
    const auto c = MakeCollateral(0x42u, kCollateralVersion3);
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER, verify_quote_env_with(as_bytes(c), kCollateralSize));
}

// An unsupported version is what QvlCore would have reported distinctly, and the
// already-released tee_verify_quote/_qvt reach this gate, so the code must survive.
// 0x00010004 is major 4 / minor 1: close to an accepted value, still not one.
TEST(CollateralHeaderGate, VerifyQuoteEnv_UnsupportedVersionsKeepTheirOwnErrorCode)
{
    for (uint32_t v : {0x0u, 0x2u, 0x5u, 0x00010004u}) {
        const auto c = MakeCollateral(kSgxQuoteType, v);
        EXPECT_EQ(SGX_QL_COLLATERAL_VERSION_NOT_SUPPORTED,
                  verify_quote_env_with(as_bytes(c), kCollateralSize)) << "version 0x" << std::hex << v;
    }
}

// The whole accepted allow-list, so narrowing it cannot pass unnoticed.
TEST(CollateralHeaderGate, VerifyQuoteEnv_SupportedVersionsPassTheVersionGate)
{
    for (uint32_t v : {0x1u, 0x3u, 0x00010003u, 0x4u}) {
        const auto c = MakeCollateral(kSgxQuoteType, v);
        EXPECT_EQ(kPastTheGate,
                  verify_quote_env_with(as_bytes(c), kCollateralSize)) << "version 0x" << std::hex << v;
    }
}

// The released API, not the _env variant: this is the signature a customer calls,
// and it reaches the gate through tee_verify_quote_env.
TEST(CollateralHeaderGate, VerifyQuote_UnsupportedVersionKeepsItsOwnErrorCode)
{
    const auto c = MakeCollateral(kSgxQuoteType, 0x2u);
    auto q = MakeDummyQuote();
    uint32_t status = 0;
    sgx_ql_qv_result_t result = SGX_QL_QV_RESULT_UNSPECIFIED;

    EXPECT_EQ(SGX_QL_COLLATERAL_VERSION_NOT_SUPPORTED,
              tee_verify_quote(q.data(), static_cast<uint32_t>(q.size()),
                               as_bytes(c), 1, &status, &result, nullptr, nullptr));
}

TEST(CollateralHeaderGate, VerifyQuoteEnv_RightHeaderWrongSizeRejected)
{
    const auto c = MakeCollateral(kSgxQuoteType, kCollateralVersion3);
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER, verify_quote_env_with(as_bytes(c), kCollateralSize - 1));
}

// The version is classified before the layout matcher runs, so a buffer that is
// wrong on both counts reports the version rather than the size.
TEST(CollateralHeaderGate, VerifyQuoteEnv_UnsupportedVersionOutranksWrongSize)
{
    const auto c = MakeCollateral(kSgxQuoteType, 0x2u);
    EXPECT_EQ(SGX_QL_COLLATERAL_VERSION_NOT_SUPPORTED,
              verify_quote_env_with(as_bytes(c), kCollateralSize - 1));
}

// Below version + tee_type there is nothing to classify, supported version or not.
TEST(CollateralHeaderGate, VerifyQuoteEnv_TooShortToClassifyRejected)
{
    const auto c = MakeCollateral(kSgxQuoteType, kCollateralVersion3);
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER, verify_quote_env_with(as_bytes(c), sizeof(uint32_t)));
}

// Seeded with the values a caller would misread as "verified", so the assertions
// fail if the rejection path stops writing them.
TEST(CollateralHeaderGate, VerifyQuote_RejectedHeaderLeavesOutputsConservative)
{
    const auto c = MakeCollateral(kSgxQuoteType, 0x2u);
    auto q = MakeDummyQuote();
    uint32_t status = 0;
    sgx_ql_qv_result_t result = SGX_QL_QV_RESULT_OK;

    EXPECT_EQ(SGX_QL_COLLATERAL_VERSION_NOT_SUPPORTED,
              tee_verify_quote(q.data(), static_cast<uint32_t>(q.size()),
                               as_bytes(c), 1, &status, &result, nullptr, nullptr));
    EXPECT_EQ(1u, status);
    EXPECT_EQ(SGX_QL_QV_RESULT_UNSPECIFIED, result);
}

// The quote check is the first thing the entrypoint does, so this is the path
// that pins "seeded before any validation" rather than "seeded before the gate".
TEST(CollateralHeaderGate, VerifyQuote_RejectedQuoteLeavesOutputsConservative)
{
    const auto c = MakeCollateral(kSgxQuoteType, kCollateralVersion3);
    uint32_t status = 0;
    sgx_ql_qv_result_t result = SGX_QL_QV_RESULT_OK;

    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              tee_verify_quote(nullptr, kMinQuoteSize,
                               as_bytes(c), 1, &status, &result, nullptr, nullptr));
    EXPECT_EQ(1u, status);
    EXPECT_EQ(SGX_QL_QV_RESULT_UNSPECIFIED, result);

    auto q = MakeDummyQuote(16);
    status = 0;
    result = SGX_QL_QV_RESULT_OK;

    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              tee_verify_quote(q.data(), static_cast<uint32_t>(q.size()),
                               as_bytes(c), 1, &status, &result, nullptr, nullptr));
    EXPECT_EQ(1u, status);
    EXPECT_EQ(SGX_QL_QV_RESULT_UNSPECIFIED, result);
}

TEST(CollateralHeaderGate, VerifyQuoteEnv_NullWithNonZeroSizeRejected)
{
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER, verify_quote_env_with(nullptr, kCollateralSize));
}

// NULL collateral is the documented "retrieve it yourself" request, not an error.
TEST(CollateralHeaderGate, VerifyQuoteEnv_NullWithZeroSizePassesGate)
{
    EXPECT_NE(SGX_QL_ERROR_INVALID_PARAMETER, verify_quote_env_with(nullptr, 0));
}
