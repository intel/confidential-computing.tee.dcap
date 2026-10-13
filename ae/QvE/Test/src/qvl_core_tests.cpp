/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <gtest/gtest.h>
#include <gmock/gmock.h>

#include "qvl_core_internal.h"
#include "sgx_qve_def.h"

#include "MockCertificate.h"
#include "MockCertificateChain.h"
#include "MockEnclaveIdentity.h"
#include "MockPckCertificate.h"
#include "MockTcbInfo.h"
#include "mock/TestQuote.h"

using namespace intel::sgx::dcap;
using namespace intel::sgx::dcap::parser;
using namespace intel::sgx::dcap::parser::json;
using namespace testing;

namespace intel::dcap::qvl_core::internal {

class QveSetQuoteSupplementalDataTest : public Test {
protected:
    static constexpr time_t kTcbDate = 1735686000; // 2024-12-31 23:00:00 UTC

    NiceMock<MockCertificateChain> chain;
    std::shared_ptr<NiceMock<MockCertificate>> root_cert = std::make_shared<NiceMock<MockCertificate>>();
    std::shared_ptr<NiceMock<MockPckCertificate>> pck_cert = std::make_shared<NiceMock<MockPckCertificate>>();
    NiceMock<MockTcbInfo> tcb_info;
    NiceMock<MockEnclaveIdentity> qe_identity;
    TestQuote quote;

    x509::Tcb cert_tcb{std::vector<uint8_t>(16, 0), std::vector<uint8_t>(16, 10), 5};
    std::set<TcbLevel, std::greater<TcbLevel>> tcb_levels;
    std::vector<uint8_t> root_pub_key = std::vector<uint8_t>(65, 0x04);
    std::vector<uint8_t> ppid = std::vector<uint8_t>(16, 0xAA);
    std::vector<uint8_t> pce_id = {0x00, 0x00};

    verification_collateral_info_t ver_collat_info{};
    supplemental_dates_t supplemental_dates{};
    const char *crls[2] = {"root_ca_crl", "pck_crl"};
    sgx_ql_qv_supplemental_t supplemental{};

    void SetUp() override {
        ON_CALL(chain, getRootCert()).WillByDefault(Return(root_cert));
        ON_CALL(chain, getPckCert()).WillByDefault(Return(pck_cert));
        ON_CALL(*root_cert, getPubKey()).WillByDefault(ReturnRef(root_pub_key));
        ON_CALL(*pck_cert, getTcb()).WillByDefault(ReturnRef(cert_tcb));
        ON_CALL(*pck_cert, getPpid()).WillByDefault(ReturnRef(ppid));
        ON_CALL(*pck_cert, getPceId()).WillByDefault(ReturnRef(pce_id));
        ON_CALL(*pck_cert, getSgxType()).WillByDefault(Return(x509::Standard));

        tcb_levels.insert(TcbLevel("", std::vector<TcbComponent>(16, TcbComponent(5)), {}, 3, "UpToDate", kTcbDate, {}));
        ON_CALL(tcb_info, getVersion()).WillByDefault(Return(3));
        ON_CALL(tcb_info, getId()).WillByDefault(Return("SGX"));
        ON_CALL(tcb_info, getTcbLevels()).WillByDefault(ReturnRef(tcb_levels));

        ON_CALL(qe_identity, getVersion()).WillByDefault(Return(2));
        ON_CALL(qe_identity, getTcbLevel(_))
            .WillByDefault(Return(IdentityTcbLevel(0, kTcbDate, TcbStatus::UpToDate, {})));

        ver_collat_info.launch_tcb_date = kTcbDate;

        supplemental.major_version = SUPPLEMENTAL_DATA_VERSION;
        supplemental.minor_version = 0;
    }

    quote3_error_t setSupplementalData(uint32_t tcb_info_eval_num, uint32_t qe_identity_eval_num) {
        ON_CALL(tcb_info, getTcbEvaluationDataNumber()).WillByDefault(Return(tcb_info_eval_num));
        ON_CALL(qe_identity, getTcbEvaluationDataNumber()).WillByDefault(Return(qe_identity_eval_num));
        return qve_set_quote_supplemental_data(quote, &chain, &tcb_info, qe_identity, ver_collat_info,
                                               crls, supplemental_dates,
                                               reinterpret_cast<uint8_t *>(&supplemental));
    }
};

TEST_F(QveSetQuoteSupplementalDataTest, QeIdentityEvalNumLowerThanTcbInfo) {
    ASSERT_EQ(SGX_QL_SUCCESS, setSupplementalData(17, 16));

    EXPECT_EQ(16u, supplemental.qe_iden_tcb_eval_ref_num);
    EXPECT_EQ(16u, supplemental.tcb_eval_ref_num);
}

TEST_F(QveSetQuoteSupplementalDataTest, QeIdentityEvalNumHigherThanTcbInfo) {
    ASSERT_EQ(SGX_QL_SUCCESS, setSupplementalData(16, 17));

    EXPECT_EQ(17u, supplemental.qe_iden_tcb_eval_ref_num);
    EXPECT_EQ(16u, supplemental.tcb_eval_ref_num);
}

TEST_F(QveSetQuoteSupplementalDataTest, QeIdentityEvalNumEqualToTcbInfo) {
    ASSERT_EQ(SGX_QL_SUCCESS, setSupplementalData(18, 18));

    EXPECT_EQ(18u, supplemental.qe_iden_tcb_eval_ref_num);
    EXPECT_EQ(18u, supplemental.tcb_eval_ref_num);
}

TEST_F(QveSetQuoteSupplementalDataTest, QeIdentityEvalNumClearedOnFailure) {
    ON_CALL(qe_identity, getVersion()).WillByDefault(Return(1));

    EXPECT_EQ(SGX_QL_QEIDENTITY_UNSUPPORTED_FORMAT, setSupplementalData(16, 17));

    EXPECT_EQ(0u, supplemental.qe_iden_tcb_eval_ref_num);
    EXPECT_EQ(0u, supplemental.tcb_eval_ref_num);
}

TEST_F(QveSetQuoteSupplementalDataTest, QeIdentityEvalNumClearedOnFailureAfterItIsSet) {
    ppid.resize(15); // PPID is checked after the eval numbers are written

    EXPECT_EQ(SGX_QL_PCK_CERT_UNSUPPORTED_FORMAT, setSupplementalData(16, 17));

    EXPECT_EQ(0u, supplemental.qe_iden_tcb_eval_ref_num);
    EXPECT_EQ(0u, supplemental.tcb_eval_ref_num);
}

} // namespace intel::dcap::qvl_core::internal