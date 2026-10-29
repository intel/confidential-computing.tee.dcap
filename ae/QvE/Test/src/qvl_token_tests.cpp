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

    void generate(const sgx_ql_qv_supplemental_t *p_supplemental,
                  const sgx_quote_nonce_t *p_caller_nonce = nullptr) {
        tdx_qe_identity_generator(request_id, p_caller_nonce, kVerificationDate, p_supplemental, doc, doc.GetAllocator());
        ASSERT_EQ(1u, doc.Size());
        ASSERT_TRUE(doc[0].HasMember("measurement"));
        ASSERT_TRUE(doc[0].HasMember("audit"));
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

TEST_F(TdxQeIdentityGeneratorTest, CallerNonceIsBase64InAudit) {
    sgx_quote_nonce_t nonce{};
    for (uint8_t i = 0; i < sizeof(nonce.rand); i++) {
        nonce.rand[i] = i;
    }

    ASSERT_NO_FATAL_FAILURE(generate(&supplemental, &nonce));

    const auto &audit = doc[0]["audit"];
    ASSERT_TRUE(audit.HasMember("caller_nonce"));
    EXPECT_STREQ("AAECAwQFBgcICQoLDA0ODw==", audit["caller_nonce"].GetString());
}

TEST_F(TdxQeIdentityGeneratorTest, AllZeroCallerNonceIsStillEmitted) {
    const sgx_quote_nonce_t nonce{};

    ASSERT_NO_FATAL_FAILURE(generate(&supplemental, &nonce));

    const auto &audit = doc[0]["audit"];
    ASSERT_TRUE(audit.HasMember("caller_nonce"));
    EXPECT_STREQ("AAAAAAAAAAAAAAAAAAAAAA==", audit["caller_nonce"].GetString());
}

TEST_F(TdxQeIdentityGeneratorTest, NoCallerNonceOmitsField) {
    ASSERT_NO_FATAL_FAILURE(generate(&supplemental));

    const auto &audit = doc[0]["audit"];
    EXPECT_TRUE(audit.HasMember("request_id"));
    EXPECT_FALSE(audit.HasMember("caller_nonce"));
}

} // namespace intel::dcap::qvl_token::internal
