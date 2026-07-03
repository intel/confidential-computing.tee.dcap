// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#include <gtest/gtest.h>
#include <gmock/gmock.h>

#include "sgx_dcap_quoteverify.h"
#include "tee_qv_class.h"
#include "mock/gmock_thunks.h"

using ::testing::_;
using ::testing::DoAll;
using ::testing::Return;
using ::testing::SetArgPointee;

TEST(TeeQvClassTest, SgxQv_GetSupplementalDataSize_CallsQvlOnceAndPropagatesResult)
{
    dcap_qv_test::QvlMockScope qvl;

    constexpr uint32_t kExpectedSize = 0x1234u;
    EXPECT_CALL(*qvl, sgx_qvl_get_quote_supplemental_data_size(_))
        .Times(1)
        .WillOnce(DoAll(SetArgPointee<0>(kExpectedSize),
                        Return(SGX_QL_SUCCESS)));

    sgx_qv qv;
    uint32_t data_size = 0;
    EXPECT_EQ(SGX_QL_SUCCESS, qv.tee_get_supplemental_data_size(&data_size));
    EXPECT_EQ(kExpectedSize, data_size);
}
