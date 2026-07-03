// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#include <gtest/gtest.h>
#include <gmock/gmock.h>

#include "sgx_dcap_pcs_com.h"
#include "mock/gmock_thunks.h"

using ::testing::_;
using ::testing::Return;

namespace
{
    // Route the production code's function-pointer dispatch to the gmock thunk
    // for the duration of one test, then restore.
    struct QplFreeFnScope
    {
        sgx_free_quote_verification_collateral_func_t saved;
        QplFreeFnScope() : saved(p_sgx_ql_free_quote_verification_collateral)
        {
            p_sgx_ql_free_quote_verification_collateral =
                &sgx_ql_free_quote_verification_collateral;
        }
        ~QplFreeFnScope() { p_sgx_ql_free_quote_verification_collateral = saved; }
    };
}

TEST(SgxDcapPcsComTest, FreeVerificationCollateral_NullInput_ReturnsInvalidParameter)
{
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              sgx_dcap_free_verification_collateral(nullptr));
}

TEST(SgxDcapPcsComTest, FreeVerificationCollateral_NonNullInput_DelegatesToQplOnce)
{
    QplFreeFnScope fn_scope;
    dcap_qv_test::QplMockScope qpl;

    sgx_ql_qve_collateral_t fake_collateral{};
    EXPECT_CALL(*qpl, sgx_ql_free_quote_verification_collateral(&fake_collateral))
        .Times(1)
        .WillOnce(Return(SGX_QL_SUCCESS));

    EXPECT_EQ(SGX_QL_SUCCESS,
              sgx_dcap_free_verification_collateral(&fake_collateral));
}
