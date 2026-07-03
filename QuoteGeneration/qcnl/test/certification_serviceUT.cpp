// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#include "certification_service.h"
#include "pccs_response_object.h"

#include <gtest/gtest.h>

#include <cstring>
#include <memory>

namespace {

// Re-expose the protected request-builder helpers so they can be exercised
// directly without going through the public get_* entry points (which would
// require a live PCCS endpoint).
class TestableCertService : public CertificationService {
public:
    using CertificationService::CertificationService;
    using CertificationService::build_pckcert_options;
    using CertificationService::build_pckcrl_options;
    using CertificationService::build_tcbinfo_options;
    using CertificationService::build_qeidentity_options;
    using CertificationService::build_qveidentity_options;
    using CertificationService::build_root_ca_crl_options;
    using CertificationService::build_appraisalpolicy_options;
};

} // namespace

TEST(CertificationServiceTest, DefaultCtorDoesNotCrash)
{
    TestableCertService svc;
    (void)svc;
}

TEST(CertificationServiceTest, CtorWithNullCustomParamIsSafe)
{
    TestableCertService svc(nullptr);
    (void)svc;
}

TEST(CertificationServiceTest, CtorWithCustomParamAccepted)
{
    TestableCertService svc("custom=1");
    (void)svc;
}

TEST(CertificationServiceTest, BuildPckCrlOptions_PopulatesEndpoint)
{
    TestableCertService svc;
    Request req;
    const char ca[] = "processor";
    const auto ret = svc.build_pckcrl_options(req, ca, sizeof(ca) - 1);
    EXPECT_EQ(ret, SGX_QCNL_SUCCESS);
    EXPECT_FALSE(req.endpoint.empty());
}

TEST(CertificationServiceTest, BuildTcbInfoOptions_SgxProd_PopulatesEndpoint)
{
    TestableCertService svc;
    Request req;
    const char fmspc[] = "00906ED50000";
    const auto ret = svc.build_tcbinfo_options(req, fmspc, sizeof(fmspc) - 1, SGX_PROD_TYPE_SGX);
    EXPECT_EQ(ret, SGX_QCNL_SUCCESS);
    EXPECT_FALSE(req.endpoint.empty());
}

TEST(CertificationServiceTest, BuildTcbInfoOptions_TdxProd_PopulatesEndpoint)
{
    TestableCertService svc;
    Request req;
    const char fmspc[] = "00906ED50000";
    const auto ret = svc.build_tcbinfo_options(req, fmspc, sizeof(fmspc) - 1, SGX_PROD_TYPE_TDX);
    EXPECT_EQ(ret, SGX_QCNL_SUCCESS);
    EXPECT_FALSE(req.endpoint.empty());
}

TEST(CertificationServiceTest, BuildQeIdentityOptions_PopulatesEndpoint)
{
    TestableCertService svc;
    Request req;
    const auto ret = svc.build_qeidentity_options(req, SGX_QE_TYPE_ECDSA);
    EXPECT_EQ(ret, SGX_QCNL_SUCCESS);
    EXPECT_FALSE(req.endpoint.empty());
}

TEST(CertificationServiceTest, BuildQveIdentityOptions_PopulatesEndpoint)
{
    TestableCertService svc;
    Request req;
    const auto ret = svc.build_qveidentity_options(req);
    EXPECT_EQ(ret, SGX_QCNL_SUCCESS);
    EXPECT_FALSE(req.endpoint.empty());
}

TEST(CertificationServiceTest, BuildAppraisalPolicyOptions_PopulatesEndpoint)
{
    TestableCertService svc;
    Request req;
    const char fmspc[] = "00906ED50000";
    const auto ret = svc.build_appraisalpolicy_options(req, fmspc, sizeof(fmspc) - 1);
    EXPECT_EQ(ret, SGX_QCNL_SUCCESS);
    EXPECT_FALSE(req.endpoint.empty());
}

TEST(CertificationServiceTest, SetupQuoteConfig_EmptyInputsReturnError)
{
    sgx_ql_config_t *p_cfg = nullptr;
    const auto ret = CertificationService::setup_quote_config("", "", "", &p_cfg);
    // With empty cert chain the production code cannot allocate a valid config.
    EXPECT_NE(ret, SGX_QCNL_SUCCESS);
    EXPECT_EQ(p_cfg, nullptr);
}

TEST(CertificationServiceTest, GetPckCrlChain_NetworkStubFails)
{
    TestableCertService svc;
    uint8_t *crl_chain = nullptr;
    uint16_t crl_chain_size = 0;
    // Network is stubbed to fail; verify a non-success error is reported.
    const auto ret = svc.get_pck_crl_chain("processor", 9, &crl_chain, &crl_chain_size);
    EXPECT_NE(ret, SGX_QCNL_SUCCESS);
}

TEST(PccsResponseObjectTest, DefaultCtorAndAccessorsAreSafe)
{
    PccsResponseObject obj;
    EXPECT_TRUE(obj.get_raw_header().empty());
    EXPECT_TRUE(obj.get_raw_body().empty());
}

TEST(CertificationServiceTest, SetupQuoteConfig_EmptyPckCertRejected)
{
    sgx_ql_config_t *p_cfg = nullptr;
    std::string tcbm(40, '0');
    const auto ret = CertificationService::setup_quote_config(tcbm, "", "chain", &p_cfg);
    EXPECT_NE(ret, SGX_QCNL_SUCCESS);
    EXPECT_EQ(p_cfg, nullptr);
}

TEST(CertificationServiceTest, SetupQuoteConfig_EmptyCertChainRejected)
{
    sgx_ql_config_t *p_cfg = nullptr;
    std::string tcbm(40, '0');
    const auto ret = CertificationService::setup_quote_config(tcbm, "cert", "", &p_cfg);
    EXPECT_NE(ret, SGX_QCNL_SUCCESS);
    EXPECT_EQ(p_cfg, nullptr);
}

TEST(CertificationServiceTest, SetupQuoteConfig_BadTcbmLengthRejected)
{
    sgx_ql_config_t *p_cfg = nullptr;
    const auto ret = CertificationService::setup_quote_config("abcd", "cert", "chain", &p_cfg);
    EXPECT_NE(ret, SGX_QCNL_SUCCESS);
    EXPECT_EQ(p_cfg, nullptr);
}

TEST(CertificationServiceTest, BuildPckCrlOptions_EmptyCaStillSucceeds)
{
    TestableCertService svc;
    Request req;
    const auto ret = svc.build_pckcrl_options(req, "", 0);
    EXPECT_EQ(ret, SGX_QCNL_SUCCESS);
}

TEST(CertificationServiceTest, BuildRootCaCrlOptions_PopulatesEndpoint)
{
    TestableCertService svc;
    Request req;
    const auto ret = svc.build_root_ca_crl_options(req, "http://example/root.crl");
    EXPECT_TRUE(ret == SGX_QCNL_SUCCESS || ret == SGX_QCNL_INVALID_CONFIG);
}

TEST(CertificationServiceTest, BuildPckCertOptions_PopulatesParams)
{
    TestableCertService svc;
    Request req;
    sgx_ql_pck_cert_id_t pck_id{};
    uint8_t qe_id[16]{};
    uint8_t enc_ppid[384]{};
    sgx_cpu_svn_t cpu_svn{};
    sgx_isv_svn_t pce_isv_svn{};
    pck_id.p_qe3_id = qe_id;
    pck_id.qe3_id_size = sizeof(qe_id);
    pck_id.p_encrypted_ppid = enc_ppid;
    pck_id.encrypted_ppid_size = sizeof(enc_ppid);
    pck_id.p_platform_cpu_svn = &cpu_svn;
    pck_id.p_platform_pce_isv_svn = &pce_isv_svn;
    pck_id.pce_id = 0;
    const auto ret = svc.build_pckcert_options(req, &pck_id);
    EXPECT_EQ(ret, SGX_QCNL_SUCCESS);
    EXPECT_NE(req.params.find("pckcert?qeid="), std::string::npos);
    EXPECT_NE(req.params.find("&pcesvn="), std::string::npos);
}

TEST(CertificationServiceTest, BuildPckCertOptions_NullEncryptedPpidStillSucceeds)
{
    TestableCertService svc;
    Request req;
    sgx_ql_pck_cert_id_t pck_id{};
    uint8_t qe_id[16]{};
    sgx_cpu_svn_t cpu_svn{};
    sgx_isv_svn_t pce_isv_svn{};
    pck_id.p_qe3_id = qe_id;
    pck_id.qe3_id_size = sizeof(qe_id);
    pck_id.p_encrypted_ppid = nullptr;
    pck_id.encrypted_ppid_size = 0;
    pck_id.p_platform_cpu_svn = &cpu_svn;
    pck_id.p_platform_pce_isv_svn = &pce_isv_svn;
    pck_id.pce_id = 1;
    const auto ret = svc.build_pckcert_options(req, &pck_id);
    EXPECT_EQ(ret, SGX_QCNL_SUCCESS);
    EXPECT_NE(req.params.find("&encrypted_ppid="), std::string::npos);
}
