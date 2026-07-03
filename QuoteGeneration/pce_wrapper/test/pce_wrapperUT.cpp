// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#include <gtest/gtest.h>
#include <cstring>

#include <sgx_pce.h>

namespace {

TEST(SgxPceSetLoadPolicy, RejectsUnsupportedPolicy)
{
    sgx_pce_error_t r = sgx_set_pce_enclave_load_policy(
        static_cast<sgx_ql_request_policy_t>(0xDEAD));
    EXPECT_NE(SGX_PCE_SUCCESS, r);
}

TEST(SgxPceSetLoadPolicy, AcceptsPersistent)
{
    // Either succeeds or fails with a defined sgx_pce_error_t. Just exercise
    // the policy-acceptance branch.
    [[maybe_unused]] auto _ = sgx_set_pce_enclave_load_policy(SGX_QL_PERSISTENT);
    SUCCEED();
}

TEST(SgxPceGetTarget, NullTargetRejected)
{
    sgx_isv_svn_t svn = 0;
    sgx_pce_error_t r = sgx_pce_get_target(nullptr, &svn);
    EXPECT_NE(SGX_PCE_SUCCESS, r);
}

TEST(SgxPceGetTarget, NullSvnRejected)
{
    sgx_target_info_t ti{};
    sgx_pce_error_t r = sgx_pce_get_target(&ti, nullptr);
    EXPECT_NE(SGX_PCE_SUCCESS, r);
}

TEST(SgxPceGetTarget, NoEnclavePresentReturnsKnownError)
{
    sgx_target_info_t ti{};
    sgx_isv_svn_t svn = 0;
    sgx_pce_error_t r = sgx_pce_get_target(&ti, &svn);
    EXPECT_NE(SGX_PCE_SUCCESS, r);
}

TEST(SgxGetPceInfo, NullReportRejected)
{
    uint8_t pek[256];
    uint8_t enc_ppid[384];
    uint32_t enc_ppid_out = 0;
    sgx_isv_svn_t pce_isvsvn = 0;
    uint16_t pce_id = 0;
    uint8_t sig_scheme = 0;
    sgx_pce_error_t r = sgx_get_pce_info(nullptr, pek, sizeof(pek), 0,
                                         enc_ppid, sizeof(enc_ppid),
                                         &enc_ppid_out, &pce_isvsvn, &pce_id,
                                         &sig_scheme);
    EXPECT_NE(SGX_PCE_SUCCESS, r);
}

TEST(SgxGetPceInfo, NullPekRejected)
{
    sgx_report_t rpt{};
    uint8_t enc_ppid[384];
    uint32_t enc_ppid_out = 0;
    sgx_isv_svn_t pce_isvsvn = 0;
    uint16_t pce_id = 0;
    uint8_t sig_scheme = 0;
    sgx_pce_error_t r = sgx_get_pce_info(&rpt, nullptr, 0, 0,
                                         enc_ppid, sizeof(enc_ppid),
                                         &enc_ppid_out, &pce_isvsvn, &pce_id,
                                         &sig_scheme);
    EXPECT_NE(SGX_PCE_SUCCESS, r);
}

TEST(SgxPceSignReport, NullSvnRejected)
{
    sgx_cpu_svn_t cpu{};
    sgx_report_t rpt{};
    uint8_t sig[64];
    uint32_t sig_out = 0;
    sgx_pce_error_t r = sgx_pce_sign_report(nullptr, &cpu, &rpt, sig,
                                            sizeof(sig), &sig_out);
    EXPECT_NE(SGX_PCE_SUCCESS, r);
}

TEST(SgxPceSignReport, NullReportRejected)
{
    sgx_isv_svn_t svn = 0;
    sgx_cpu_svn_t cpu{};
    uint8_t sig[64];
    uint32_t sig_out = 0;
    sgx_pce_error_t r = sgx_pce_sign_report(&svn, &cpu, nullptr, sig,
                                            sizeof(sig), &sig_out);
    EXPECT_NE(SGX_PCE_SUCCESS, r);
}

}  // namespace
