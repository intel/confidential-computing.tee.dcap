// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#include <gtest/gtest.h>
#include <cstring>
#include <cstdlib>

#include "wrapped_sgx_dcap_qal.h"
#include "qae_wrapper.h"
#include "mock/gmock_thunks.h"

namespace {

using ::testing::_;
using ::testing::DoAll;
using ::testing::Return;
using ::testing::SetArgPointee;
using dcap_qal_test::QalEngineMockScope;
using dcap_qal_test::QplMockScope;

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

// Host path (no QAE report info): parse -> optional default-policy fetch -> evaluate.
class AppraiseTokenHost : public ::testing::Test {
protected:
    quote3_error_t appraise()
    {
        return tee_appraise_verification_token(token_, qaps_, 1, kCheckDate, nullptr, &size_, &out_);
    }
    void parse_ok(bool need_default_policy)
    {
        EXPECT_CALL(*engine_, qal_appraisal_parse(token_, qaps_, 1, _, _, _))
            .WillOnce(DoAll(SetArgPointee<3>(ctx_), SetArgPointee<5>(need_default_policy),
                            Return(QAL_SUCCESS)));
    }

    static constexpr time_t kCheckDate = 1700000000;
    uint8_t token_[8]{};
    uint8_t *qaps_[1] = {token_};
    uint32_t size_ = 0;
    uint8_t *out_ = nullptr;
    uint8_t policy_[4]{};
    int ctx_storage_ = 0;  // opaque handle; only the mocks see it
    qal_appraisal_ctx_t *ctx_ = reinterpret_cast<qal_appraisal_ctx_t *>(&ctx_storage_);
    QalEngineMockScope engine_;
    QplMockScope qpl_;
};

TEST_F(AppraiseTokenHost, ParseFailureIsReturnedWithoutEvaluating)
{
    EXPECT_CALL(*engine_, qal_appraisal_parse(_, _, _, _, _, _)).WillOnce(Return(QAL_ERROR_UNEXPECTED));
    EXPECT_CALL(*engine_, qal_appraisal_evaluate(_, _, _, _, _, _)).Times(0);
    EXPECT_CALL(*engine_, qal_appraisal_ctx_free(_)).Times(0);
    EXPECT_EQ(SGX_QL_ERROR_UNEXPECTED, appraise());
}

TEST_F(AppraiseTokenHost, NoDefaultPolicyNeededEvaluatesAndForwardsOutputs)
{
    uint8_t result[3]{};
    parse_ok(false);
    EXPECT_CALL(*qpl_, tee_dcap_get_default_platform_policy(_, _, _, _)).Times(0);
    EXPECT_CALL(*engine_, qal_appraisal_evaluate(ctx_, nullptr, 0u, kCheckDate, &size_, &out_))
        .WillOnce(DoAll(SetArgPointee<4>(3u), SetArgPointee<5>(result), Return(QAL_SUCCESS)));
    EXPECT_CALL(*engine_, qal_appraisal_ctx_free(ctx_)).Times(1);
    EXPECT_EQ(SGX_QL_SUCCESS, appraise());
    EXPECT_EQ(3u, size_);
    EXPECT_EQ(result, out_);
}

TEST_F(AppraiseTokenHost, PolicyFetchFailureFallsBackToStrictPolicy)
{
    parse_ok(true);
    EXPECT_CALL(*qpl_, tee_dcap_get_default_platform_policy(_, QAL_FMSPC_SIZE, _, _))
        .WillOnce(Return(SGX_QL_ERROR_UNEXPECTED));
    EXPECT_CALL(*engine_, qal_appraisal_evaluate(ctx_, nullptr, 0u, kCheckDate, _, _))
        .WillOnce(Return(QAL_SUCCESS));
    EXPECT_CALL(*qpl_, tee_dcap_free_platform_policy(_)).Times(0);
    EXPECT_CALL(*engine_, qal_appraisal_ctx_free(ctx_)).Times(1);
    EXPECT_EQ(SGX_QL_SUCCESS, appraise());
}

TEST_F(AppraiseTokenHost, PolicyFetchOutOfMemoryFreesContextWithoutEvaluating)
{
    parse_ok(true);
    EXPECT_CALL(*qpl_, tee_dcap_get_default_platform_policy(_, _, _, _))
        .WillOnce(Return(SGX_QL_ERROR_OUT_OF_MEMORY));
    EXPECT_CALL(*engine_, qal_appraisal_evaluate(_, _, _, _, _, _)).Times(0);
    EXPECT_CALL(*engine_, qal_appraisal_ctx_free(ctx_)).Times(1);
    EXPECT_EQ(SGX_QL_ERROR_OUT_OF_MEMORY, appraise());
}

TEST_F(AppraiseTokenHost, PolicyAndContextAreReleasedWhenEvaluationFails)
{
    parse_ok(true);
    EXPECT_CALL(*qpl_, tee_dcap_get_default_platform_policy(_, QAL_FMSPC_SIZE, _, _))
        .WillOnce(DoAll(SetArgPointee<2>(policy_), SetArgPointee<3>(sizeof(policy_)),
                        Return(SGX_QL_SUCCESS)));
    EXPECT_CALL(*engine_, qal_appraisal_evaluate(ctx_, policy_, sizeof(policy_), kCheckDate, _, _))
        .WillOnce(Return(QAL_ERROR_INVALID_PARAMETER));
    EXPECT_CALL(*qpl_, tee_dcap_free_platform_policy(policy_)).Times(1);
    EXPECT_CALL(*engine_, qal_appraisal_ctx_free(ctx_)).Times(1);
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER, appraise());
}

// Host path: QAL's qal_error_t reaches the caller as the quote3_error_t of the same meaning.
TEST(AuthenticateResultExHost, QalQuoteHashMismatchIsReturnedAsQuote3Error)
{
    QalEngineMockScope engine;
    uint8_t quote[16]{};
    uint8_t token[8]{};
    tee_policy_bundle_t bundle{};
    tee_policy_auth_result_t res = TEE_AUTH_FAILURE;
    EXPECT_CALL(*engine, qal_authenticate_appraisal_result(quote, sizeof(quote), _, &bundle, _))
        .WillOnce(DoAll(SetArgPointee<4>(TEE_AUTH_SUCCESS), Return(QAL_ERROR_QUOTE_HASH_MISMATCH)));
    EXPECT_EQ(SGX_QL_QUOTE_HASH_MISMATCH,
              tee_authenticate_appraisal_result_ex(quote, sizeof(quote), token, &bundle,
                                                   nullptr, nullptr, &res, nullptr));
    EXPECT_EQ(TEE_AUTH_SUCCESS, res);
}

}  // namespace
