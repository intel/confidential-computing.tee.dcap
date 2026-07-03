// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#include "gmock_thunks.h"

namespace dcap_quote_test {
SgxPceMock *g_pce_mock = nullptr;
}

using dcap_quote_test::g_pce_mock;

extern "C" {

sgx_pce_error_t sgx_set_pce_enclave_load_policy(sgx_ql_request_policy_t p)
{
    return g_pce_mock ? g_pce_mock->sgx_set_pce_enclave_load_policy(p)
                      : SGX_PCE_UNEXPECTED;
}

sgx_pce_error_t sgx_pce_get_target(sgx_target_info_t *a, sgx_isv_svn_t *b)
{
    return g_pce_mock ? g_pce_mock->sgx_pce_get_target(a, b)
                      : SGX_PCE_UNEXPECTED;
}

sgx_pce_error_t sgx_get_pce_info(const sgx_report_t *a, const uint8_t *b,
                                 uint32_t c, uint8_t d, uint8_t *e,
                                 uint32_t f, uint32_t *g, sgx_isv_svn_t *h,
                                 uint16_t *i, uint8_t *j)
{
    return g_pce_mock
        ? g_pce_mock->sgx_get_pce_info(a, b, c, d, e, f, g, h, i, j)
        : SGX_PCE_UNEXPECTED;
}

sgx_pce_error_t sgx_pce_sign_report(const sgx_isv_svn_t *a,
                                    const sgx_cpu_svn_t *b,
                                    const sgx_report_t *c, uint8_t *d,
                                    uint32_t e, uint32_t *f)
{
    return g_pce_mock ? g_pce_mock->sgx_pce_sign_report(a, b, c, d, e, f)
                      : SGX_PCE_UNEXPECTED;
}

sgx_pce_error_t sgx_set_pce_path(const char *p)
{
    return g_pce_mock ? g_pce_mock->sgx_set_pce_path(p) : SGX_PCE_UNEXPECTED;
}

}  // extern "C"
