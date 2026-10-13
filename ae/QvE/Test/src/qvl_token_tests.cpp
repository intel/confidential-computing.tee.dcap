/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <gtest/gtest.h>

#include "qvl_token_internal.h"
#include "sgx_qve_def.h"

namespace intel::dcap::qvl_token::internal {

class TdxQeIdentityGeneratorTest : public testing::Test {
protected:
    static constexpr time_t kVerificationDate = 1735686000; // 2024-12-31 23:00:00 UTC

    char request_id[REQUEST_ID_LEN] = {0};
    sgx_ql_qv_supplemental_t supplemental{};
    rapidjson::Document doc;

    void SetUp() override {
        doc.SetArray();
    }

    void generate(const sgx_ql_qv_supplemental_t *p_supplemental) {
        tdx_qe_identity_generator(request_id, kVerificationDate, p_supplemental, doc, doc.GetAllocator());
        ASSERT_EQ(1u, doc.Size());
        ASSERT_TRUE(doc[0].HasMember("measurement"));
    }
};

TEST_F(TdxQeIdentityGeneratorTest, TcbEvalNumIsQeIdentityEvalNum) {
    supplemental.qe_iden_tcb_eval_ref_num = 17;
    supplemental.tcb_eval_ref_num = 16;

    ASSERT_NO_FATAL_FAILURE(generate(&supplemental));

    const auto &measurement = doc[0]["measurement"];
    ASSERT_TRUE(measurement.HasMember("tcb_eval_num"));
    EXPECT_EQ(17u, measurement["tcb_eval_num"].GetUint());
}

TEST_F(TdxQeIdentityGeneratorTest, NoSupplementalDataOmitsTcbEvalNum) {
    ASSERT_NO_FATAL_FAILURE(generate(nullptr));

    EXPECT_FALSE(doc[0]["measurement"].HasMember("tcb_eval_num"));
}

} // namespace intel::dcap::qvl_token::internal
