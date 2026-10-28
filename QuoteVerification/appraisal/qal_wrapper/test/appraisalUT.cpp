// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#include <gtest/gtest.h>
#include <cstring>
#include <cstdlib>

#include "wrapped_sgx_dcap_qal.h"
#include "qal_common.h"

namespace {

TEST(AppraiseToken, NullTokenRejected)
{
    uint32_t sz = 0;
    uint8_t* out = nullptr;
    uint8_t* qaps[1] = {nullptr};
    quote3_error_t r = tee_appraise_verification_token(
        nullptr, qaps, 1, /*check_date*/ 1, nullptr, &sz, &out);
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER, r);
}

TEST(AppraiseToken, ZeroCheckDateRejected)
{
    uint8_t token[8]{};
    uint32_t sz = 0;
    uint8_t* out = nullptr;
    uint8_t* qaps[1] = {nullptr};
    quote3_error_t r = tee_appraise_verification_token(
        token, qaps, 1, /*check_date*/ 0, nullptr, &sz, &out);
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER, r);
}

TEST(AppraiseToken, NullOutSizeRejected)
{
    uint8_t token[8]{};
    uint8_t* out = nullptr;
    uint8_t* qaps[1] = {nullptr};
    quote3_error_t r = tee_appraise_verification_token(
        token, qaps, 1, 1, nullptr, nullptr, &out);
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER, r);
}

TEST(AppraiseToken, ZeroQapsCountRejected)
{
    uint8_t token[8]{};
    uint32_t sz = 0;
    uint8_t* out = nullptr;
    uint8_t* qaps[1] = {nullptr};
    quote3_error_t r = tee_appraise_verification_token(
        token, qaps, 0, 1, nullptr, &sz, &out);
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER, r);
}

TEST(AppraiseToken, NullQapEntryRejected)
{
    uint8_t token[8]{};
    uint32_t sz = 0;
    uint8_t* out = nullptr;
    uint8_t* qaps[2] = {token, nullptr};
    quote3_error_t r = tee_appraise_verification_token(
        token, qaps, 2, 1, nullptr, &sz, &out);
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER, r);
}

TEST(FreeAppraisalToken, NullRejected)
{
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER, tee_free_appraisal_token(nullptr));
}

TEST(FreeAppraisalToken, MallocedPointerSucceeds)
{
    uint8_t* p = static_cast<uint8_t*>(malloc(16));
    ASSERT_NE(nullptr, p);
    EXPECT_EQ(SGX_QL_SUCCESS, tee_free_appraisal_token(p));
}

TEST(AuthenticateResult, NullArgsRejected)
{
    tee_policy_auth_result_t res{};
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              tee_authenticate_appraisal_result(nullptr, nullptr, &res));
}

TEST(AuthenticateResultEx, NullResultRejected)
{
    uint8_t token[8]{};
    tee_policy_bundle_t bundle{};
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              tee_authenticate_appraisal_result_ex(nullptr, 0, token, &bundle,
                                                   nullptr, nullptr,
                                                   nullptr, nullptr));
}

TEST(AuthenticatePolicyOwner, NullTokenRejected)
{
    const uint8_t* keys[1] = {reinterpret_cast<const uint8_t*>("x")};
    tee_policy_auth_result_t res{};
    EXPECT_EQ(TEE_ERROR_INVALID_PARAMETER,
              tee_authenticate_policy_owner(nullptr, 0, nullptr, keys, 1,
                                            nullptr, nullptr, &res, nullptr));
}

TEST(AuthenticatePolicyOwner, NullKeyListRejected)
{
    uint8_t token[8]{};
    tee_policy_auth_result_t res{};
    EXPECT_EQ(TEE_ERROR_INVALID_PARAMETER,
              tee_authenticate_policy_owner(nullptr, 0, token, nullptr, 0,
                                            nullptr, nullptr, &res, nullptr));
}

TEST(QaeGetTargetInfo, NullRejected)
{
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER, tee_qae_get_target_info(nullptr));
}

TEST(FreeAppraisalToken, NullPointerRejected)
{
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER, tee_free_appraisal_token(nullptr));
}

TEST(AuthenticateResultEx, NullPoliciesRejected)
{
    uint8_t token[8]{};
    tee_policy_auth_result_t res{};
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              tee_authenticate_appraisal_result_ex(nullptr, 0, token, nullptr,
                                                   nullptr, nullptr,
                                                   &res, nullptr));
}

TEST(AuthenticateResultEx, NullTokenRejected)
{
    tee_policy_bundle_t bundle{};
    tee_policy_auth_result_t res{};
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              tee_authenticate_appraisal_result_ex(nullptr, 0, nullptr, &bundle,
                                                   nullptr, nullptr,
                                                   &res, nullptr));
}

TEST(AuthenticateResultEx, NonNullTdIdentityRejected)
{
    uint8_t token[8]{};
    uint8_t td_id[8]{};
    tee_policy_bundle_t bundle{};
    tee_policy_auth_result_t res{};
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              tee_authenticate_appraisal_result_ex(nullptr, 0, token, &bundle,
                                                   td_id, nullptr,
                                                   &res, nullptr));
}

TEST(AuthenticateResultEx, NonNullTdMappingRejected)
{
    uint8_t token[8]{};
    uint8_t tbl[8]{};
    tee_policy_bundle_t bundle{};
    tee_policy_auth_result_t res{};
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              tee_authenticate_appraisal_result_ex(nullptr, 0, token, &bundle,
                                                   nullptr, tbl,
                                                   &res, nullptr));
}

TEST(AuthenticateResultEx, QuoteWithZeroSizeRejected)
{
    uint8_t token[8]{};
    uint8_t quote[8]{};
    tee_policy_bundle_t bundle{};
    tee_policy_auth_result_t res{};
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              tee_authenticate_appraisal_result_ex(quote, 0, token, &bundle,
                                                   nullptr, nullptr,
                                                   &res, nullptr));
}

TEST(AuthenticateResultEx, NullQuoteWithNonZeroSizeRejected)
{
    uint8_t token[8]{};
    tee_policy_bundle_t bundle{};
    tee_policy_auth_result_t res{};
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              tee_authenticate_appraisal_result_ex(nullptr, 16, token, &bundle,
                                                   nullptr, nullptr,
                                                   &res, nullptr));
}

TEST(AuthenticateResultEx, CustomizedPolicyWithoutPayloadRejected)
{
    uint8_t token[8]{};
    tee_policy_bundle_t bundle{};
    bundle.platform_policy.pt = CUSTOMIZED;
    bundle.platform_policy.p_policy = nullptr;
    tee_policy_auth_result_t res{};
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              tee_authenticate_appraisal_result_ex(nullptr, 0, token, &bundle,
                                                   nullptr, nullptr,
                                                   &res, nullptr));
}

TEST(AuthenticateResultEx, DefaultStrictPolicyWithPayloadRejected)
{
    uint8_t token[8]{};
    uint8_t payload[4]{};
    tee_policy_bundle_t bundle{};
    bundle.tdqe_policy.pt = DEFAULT_STRICT;
    bundle.tdqe_policy.p_policy = payload;
    tee_policy_auth_result_t res{};
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              tee_authenticate_appraisal_result_ex(nullptr, 0, token, &bundle,
                                                   nullptr, nullptr,
                                                   &res, nullptr));
}

TEST(AuthenticateResultEx, ReservedSlotPopulatedRejected)
{
    uint8_t token[8]{};
    uint8_t payload[4]{};
    tee_policy_bundle_t bundle{};
    bundle.reserved[0].p_policy = payload;
    tee_policy_auth_result_t res{};
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              tee_authenticate_appraisal_result_ex(nullptr, 0, token, &bundle,
                                                   nullptr, nullptr,
                                                   &res, nullptr));
}

TEST(AuthenticatePolicyOwner, NullResultRejected)
{
    uint8_t token[8]{};
    const uint8_t* keys[1] = {reinterpret_cast<const uint8_t*>("x")};
    EXPECT_EQ(TEE_ERROR_INVALID_PARAMETER,
              tee_authenticate_policy_owner(nullptr, 0, token, keys, 1,
                                            nullptr, nullptr, nullptr, nullptr));
}

TEST(AuthenticatePolicyOwner, EmptyKeyListRejected)
{
    uint8_t token[8]{};
    const uint8_t* keys[1] = {reinterpret_cast<const uint8_t*>("x")};
    tee_policy_auth_result_t res{};
    EXPECT_EQ(TEE_ERROR_INVALID_PARAMETER,
              tee_authenticate_policy_owner(nullptr, 0, token, keys, 0,
                                            nullptr, nullptr, &res, nullptr));
}

TEST(AuthenticatePolicyOwner, NullKeyEntryRejected)
{
    uint8_t token[8]{};
    const uint8_t* keys[2] = {reinterpret_cast<const uint8_t*>("x"), nullptr};
    tee_policy_auth_result_t res{};
    EXPECT_EQ(TEE_ERROR_INVALID_PARAMETER,
              tee_authenticate_policy_owner(nullptr, 0, token, keys, 2,
                                            nullptr, nullptr, &res, nullptr));
}

TEST(AuthenticatePolicyOwner, QuoteWithZeroSizeRejected)
{
    uint8_t token[8]{};
    uint8_t quote[8]{};
    const uint8_t* keys[1] = {reinterpret_cast<const uint8_t*>("x")};
    tee_policy_auth_result_t res{};
    EXPECT_EQ(TEE_ERROR_INVALID_PARAMETER,
              tee_authenticate_policy_owner(quote, 0, token, keys, 1,
                                            nullptr, nullptr, &res, nullptr));
}

TEST(AuthenticatePolicyOwner, NullQuoteWithNonZeroSizeRejected)
{
    uint8_t token[8]{};
    const uint8_t* keys[1] = {reinterpret_cast<const uint8_t*>("x")};
    tee_policy_auth_result_t res{};
    EXPECT_EQ(TEE_ERROR_INVALID_PARAMETER,
              tee_authenticate_policy_owner(nullptr, 16, token, keys, 1,
                                            nullptr, nullptr, &res, nullptr));
}

TEST(AuthenticatePolicyOwner, TdIdentityRejected)
{
    uint8_t token[8]{};
    uint8_t td_id[8]{};
    const uint8_t* keys[1] = {reinterpret_cast<const uint8_t*>("x")};
    tee_policy_auth_result_t res{};
    EXPECT_EQ(TEE_ERROR_INVALID_PARAMETER,
              tee_authenticate_policy_owner(nullptr, 0, token, keys, 1,
                                            td_id, nullptr, &res, nullptr));
}

TEST(AuthenticatePolicyOwner, TdMappingRejected)
{
    uint8_t token[8]{};
    uint8_t tbl[8]{};
    const uint8_t* keys[1] = {reinterpret_cast<const uint8_t*>("x")};
    tee_policy_auth_result_t res{};
    EXPECT_EQ(TEE_ERROR_INVALID_PARAMETER,
              tee_authenticate_policy_owner(nullptr, 0, token, keys, 1,
                                            nullptr, tbl, &res, nullptr));
}

}  // namespace
