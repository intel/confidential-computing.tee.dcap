// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#include <gtest/gtest.h>
#include <cstring>
#include <string>

#include "sgx_dcap_ql_wrapper.h"
#include "sgx_ql_lib_common.h"

namespace {

TEST(SgxQe, GetTargetInfoNullRejected)
{
    quote3_error_t r = sgx_qe_get_target_info(nullptr);
    EXPECT_NE(SGX_QL_SUCCESS, r);
}

TEST(SgxQe, GetQuoteSizeNullRejected)
{
    quote3_error_t r = sgx_qe_get_quote_size(nullptr);
    EXPECT_NE(SGX_QL_SUCCESS, r);
}

TEST(SgxQe, GetQuoteNullReportRejected)
{
    uint8_t buf[4096];
    quote3_error_t r = sgx_qe_get_quote(nullptr, sizeof(buf), buf);
    EXPECT_NE(SGX_QL_SUCCESS, r);
}

TEST(SgxQe, GetQuoteNullBufferRejected)
{
    sgx_report_t rpt{};
    quote3_error_t r = sgx_qe_get_quote(&rpt, 4096, nullptr);
    EXPECT_NE(SGX_QL_SUCCESS, r);
}

TEST(SgxQe, SetEnclaveLoadPolicyRejectsUnknown)
{
    quote3_error_t r = sgx_qe_set_enclave_load_policy(
        static_cast<sgx_ql_request_policy_t>(0xDEAD));
    // Wrapper either forwards to sgx_ql_core_wrapper (which validates) or
    // returns an error from the dlopen failure -- either way, not SUCCESS.
    EXPECT_NE(SGX_QL_SUCCESS, r);
}

TEST(SgxQe, SetEnclaveLoadPolicyAcceptsPersistent)
{
    quote3_error_t r = sgx_qe_set_enclave_load_policy(SGX_QL_PERSISTENT);
    EXPECT_NE(SGX_QL_UNSUPPORTED_LOADING_POLICY, r);
}

TEST(SgxQe, CleanupByPolicyDoesNotCrash)
{
    // Whatever the return, the call must complete without segfault.
    [[maybe_unused]] auto _ = sgx_qe_cleanup_by_policy();
    SUCCEED();
}

TEST(SgxQlSetPath, NullPathRejected)
{
    quote3_error_t r = sgx_ql_set_path(SGX_QL_QE3_PATH, nullptr);
    // In in-proc mode null is rejected with INVALID_PARAMETER; on hosts
    // running aesm (out-of-proc) the function short-circuits with
    // UNSUPPORTED_MODE before reaching the null check. Either is a
    // valid non-success rejection.
    EXPECT_TRUE(r == SGX_QL_ERROR_INVALID_PARAMETER ||
                r == SGX_QL_UNSUPPORTED_MODE)
        << "unexpected return: 0x" << std::hex << r;
}

TEST(SgxQlSetPath, OverlongPathRejected)
{
    std::string p(8192, 'x');
    quote3_error_t r = sgx_ql_set_path(SGX_QL_QE3_PATH, p.c_str());
    EXPECT_NE(SGX_QL_SUCCESS, r);
}

TEST(SgxQlSetPath, UnknownPathTypeRejected)
{
    quote3_error_t r = sgx_ql_set_path(static_cast<sgx_ql_path_type_t>(0xDEAD),
                                       "/tmp/x.so");
    EXPECT_NE(SGX_QL_SUCCESS, r);
}

TEST(SgxQlSetTraceCallback, NullCallbackAcceptedOrRejected)
{
    // Either accepting a NULL clear or rejecting it -- the call must not crash.
    [[maybe_unused]] auto _ = sgx_ql_set_trace_callback(nullptr, SGX_QL_LOG_INFO);
    SUCCEED();
}

}  // namespace
