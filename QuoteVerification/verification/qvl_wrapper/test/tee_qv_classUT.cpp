// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#include <gtest/gtest.h>
#include <gmock/gmock.h>

#include <cstring>

#include "sgx_dcap_quoteverify.h"
#include "tee_qv_class.h"
#include "qvl_intel_root_pub_key.h"
#include "mock/gmock_thunks.h"

using ::testing::_;
using ::testing::DoAll;
using ::testing::Return;
using ::testing::SetArgPointee;

TEST(TeeQvClassTest, SgxQv_GetSupplementalDataSize_CallsQvlOnceAndPropagatesResult)
{
    dcap_qv_test::QvlMockScope qvl;

    constexpr uint32_t kExpectedSize = 0x1234u;
    EXPECT_CALL(*qvl, qvl_core_get_quote_supplemental_data_size(_))
        .Times(1)
        .WillOnce(DoAll(SetArgPointee<0>(kExpectedSize),
                        Return(SGX_QL_SUCCESS)));

    sgx_qv qv;
    uint32_t data_size = 0;
    EXPECT_EQ(SGX_QL_SUCCESS, qv.tee_get_supplemental_data_size(&data_size));
    EXPECT_EQ(kExpectedSize, data_size);
}

// The environment -> trust anchor handoff is the whole point of this layer, so
// pin which key each environment forwards rather than just that the call happens.
namespace {

using ::testing::SaveArg;

struct ForwardedAnchor {
    const uint8_t *key = nullptr;
    uint32_t size = 0;
};

// Drives sgx_qv::tee_verify_collaterals and captures what reached QvlCore.
ForwardedAnchor forward_collaterals(dcap_qv_test::QvlMockScope &qvl,
                                    tee_attestation_env_t att_env,
                                    quote3_error_t *p_ret)
{
    ForwardedAnchor seen;
    EXPECT_CALL(*qvl, qvl_core_verify_collaterals(_, _, _, _, _, _))
        .Times(1)
        .WillOnce(DoAll(SaveArg<2>(&seen.key),
                        SaveArg<3>(&seen.size),
                        Return(SGX_QL_SUCCESS)));

    sgx_ql_qve_collateral_t collateral{};
    char fmspc[FMSPC_SIZE] = {0};
    uint32_t expiration_status = 1;

    sgx_qv qv;
    *p_ret = qv.tee_verify_collaterals(&collateral, 1, att_env, fmspc, &expiration_status);
    return seen;
}

void expect_anchor(tee_attestation_env_t att_env,
                   const uint8_t *expected, uint32_t expected_size)
{
    dcap_qv_test::QvlMockScope qvl;
    quote3_error_t ret = TEE_ERROR_UNEXPECTED;

    const ForwardedAnchor seen = forward_collaterals(qvl, att_env, &ret);

    EXPECT_EQ(SGX_QL_SUCCESS, ret);
    ASSERT_NE(nullptr, seen.key);
    EXPECT_EQ(expected_size, seen.size);
    EXPECT_EQ(0, std::memcmp(seen.key, expected, expected_size));
}

} // namespace

TEST(TeeQvClassTest, SgxQv_VerifyCollaterals_LiveForwardsLiveAnchor)
{
    expect_anchor(TEE_ATT_ENV_LIV, INTEL_ROOT_PUB_KEY, sizeof(INTEL_ROOT_PUB_KEY));
}

TEST(TeeQvClassTest, SgxQv_VerifyCollaterals_SandboxForwardsSandboxAnchor)
{
    expect_anchor(TEE_ATT_ENV_SBX, INTEL_ROOT_PUB_KEY_SBX, sizeof(INTEL_ROOT_PUB_KEY_SBX));
}

TEST(TeeQvClassTest, SgxQv_VerifyCollaterals_ValidationForwardsValidationAnchor)
{
    expect_anchor(TEE_ATT_ENV_VAL, INTEL_ROOT_PUB_KEY_VAL, sizeof(INTEL_ROOT_PUB_KEY_VAL));
}

// Fail closed: an environment we cannot map must not reach QvlCore at all,
// rather than reaching it with some default anchor.
TEST(TeeQvClassTest, SgxQv_VerifyCollaterals_UnknownEnvironmentRejectedBeforeQvl)
{
    dcap_qv_test::QvlMockScope qvl;
    EXPECT_CALL(*qvl, qvl_core_verify_collaterals(_, _, _, _, _, _)).Times(0);

    const tee_attestation_env_t env = static_cast<tee_attestation_env_t>(99);
    sgx_ql_qve_collateral_t collateral{};
    char fmspc[FMSPC_SIZE] = {0};
    uint32_t expiration_status = 1;

    sgx_qv qv;
    EXPECT_EQ(TEE_ERROR_INVALID_PARAMETER,
              qv.tee_verify_collaterals(&collateral, 1, env, fmspc, &expiration_status));
}

// The enum translation is the other half of this boundary: pin which low-level
// value each public one maps to, so a swapped pair cannot pass unnoticed.
namespace {

void expect_ll_env(tee_attestation_env_t att_env, ll_qvl_attestation_env_t expected)
{
    dcap_qv_test::QvlMockScope qvl;

    ll_qvl_attestation_env_t seen = static_cast<ll_qvl_attestation_env_t>(-1);
    EXPECT_CALL(*qvl, qvl_core_map_model_to_fmspc(_, _, _))
        .Times(1)
        .WillOnce(DoAll(SaveArg<1>(&seen), Return(TEE_SUCCESS)));

    char fmspc[FMSPC_SIZE] = {0};
    sgx_qv qv;
    EXPECT_EQ(TEE_SUCCESS, qv.tee_map_model_to_fmspc("00000000FX060C0000000080", att_env, fmspc));
    EXPECT_EQ(expected, seen);
}

} // namespace

TEST(TeeQvClassTest, SgxQv_MapModelToFmspc_LiveForwardsLiveEnv)
{
    expect_ll_env(TEE_ATT_ENV_LIV, LL_QVL_ATT_ENV_LIV);
}

TEST(TeeQvClassTest, SgxQv_MapModelToFmspc_SandboxForwardsSandboxEnv)
{
    expect_ll_env(TEE_ATT_ENV_SBX, LL_QVL_ATT_ENV_SBX);
}

TEST(TeeQvClassTest, SgxQv_MapModelToFmspc_ValidationForwardsValidationEnv)
{
    expect_ll_env(TEE_ATT_ENV_VAL, LL_QVL_ATT_ENV_VAL);
}

TEST(TeeQvClassTest, SgxQv_MapModelToFmspc_UnknownEnvironmentRejectedBeforeQvl)
{
    dcap_qv_test::QvlMockScope qvl;
    EXPECT_CALL(*qvl, qvl_core_map_model_to_fmspc(_, _, _)).Times(0);

    char fmspc[FMSPC_SIZE] = {0};
    sgx_qv qv;
    EXPECT_EQ(TEE_ERROR_INVALID_PARAMETER,
              qv.tee_map_model_to_fmspc("00000000FX060C0000000080",
                                        static_cast<tee_attestation_env_t>(99), fmspc));
}

// An untrusted token cannot prove freshness, so it must not echo a caller nonce.
TEST(TeeQvClassTest, SgxQv_GetVerifyToken_DoesNotForwardCallerNonce)
{
    dcap_qv_test::QvlMockScope qvl;
    const sgx_quote_nonce_t *seen_nonce = reinterpret_cast<const sgx_quote_nonce_t *>(1);
    EXPECT_CALL(*qvl, qvl_token_verify_quote_qvt(_, _, _, _, _, _, _, _, _, _, _))
        .Times(1)
        .WillOnce(DoAll(SaveArg<6>(&seen_nonce), Return(SGX_QL_SUCCESS)));

    uint8_t quote[1] = {0};
    sgx_ql_qve_collateral_t collateral{};
    sgx_ql_qe_report_info_t report_info{};
    std::memset(report_info.nonce.rand, 0xA5, sizeof(report_info.nonce.rand));
    uint32_t token_size = 0;
    uint8_t *token = nullptr;

    sgx_qv qv;
    EXPECT_EQ(SGX_QL_SUCCESS,
              qv.tee_get_verify_token(quote, sizeof(quote), 1, &collateral, &report_info,
                                      nullptr, 0, &token_size, &token, TEE_ATT_ENV_LIV));
    EXPECT_EQ(nullptr, seen_nonce);
}
