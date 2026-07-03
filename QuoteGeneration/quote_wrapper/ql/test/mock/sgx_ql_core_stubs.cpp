// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#include "gmock_thunks.h"

namespace dcap_ql_test {
SgxQlCoreMock *g_ql_core_mock = nullptr;
SgxPceMock    *g_pce_mock     = nullptr;
}  // namespace dcap_ql_test

using dcap_ql_test::g_ql_core_mock;
using dcap_ql_test::g_pce_mock;

extern "C" {

quote3_error_t sgx_ql_set_enclave_load_policy(sgx_ql_request_policy_t p)
{
    return g_ql_core_mock ? g_ql_core_mock->sgx_ql_set_enclave_load_policy(p)
                          : SGX_QL_ERROR_UNEXPECTED;
}

quote3_error_t sgx_ql_init_quote(sgx_ql_att_key_id_t *a, sgx_target_info_t *b,
                                 bool c, size_t *d, uint8_t *e)
{
    return g_ql_core_mock ? g_ql_core_mock->sgx_ql_init_quote(a, b, c, d, e)
                          : SGX_QL_ERROR_UNEXPECTED;
}

quote3_error_t sgx_ql_get_quote_size(sgx_ql_att_key_id_t *a, uint32_t *b)
{
    return g_ql_core_mock ? g_ql_core_mock->sgx_ql_get_quote_size(a, b)
                          : SGX_QL_ERROR_UNEXPECTED;
}

quote3_error_t sgx_ql_get_quote(const sgx_report_t *a, sgx_ql_att_key_id_t *b,
                                sgx_ql_qe_report_info_t *c, uint8_t *d,
                                uint32_t e)
{
    return g_ql_core_mock ? g_ql_core_mock->sgx_ql_get_quote(a, b, c, d, e)
                          : SGX_QL_ERROR_UNEXPECTED;
}

quote3_error_t sgx_set_qe3_path(const char *p)
{
    return g_ql_core_mock ? g_ql_core_mock->sgx_set_qe3_path(p)
                          : SGX_QL_ERROR_UNEXPECTED;
}

quote3_error_t sgx_set_qpl_path(const char *p)
{
    return g_ql_core_mock ? g_ql_core_mock->sgx_set_qpl_path(p)
                          : SGX_QL_ERROR_UNEXPECTED;
}

quote3_error_t sgx_set_ide_path(const char *p)
{
    return g_ql_core_mock ? g_ql_core_mock->sgx_set_ide_path(p)
                          : SGX_QL_ERROR_UNEXPECTED;
}

quote3_error_t sgx_ql_get_keyid(sgx_att_key_id_ext_t *k)
{
    return g_ql_core_mock ? g_ql_core_mock->sgx_ql_get_keyid(k)
                          : SGX_QL_ERROR_UNEXPECTED;
}

// libsgx_pce_logic
sgx_pce_error_t sgx_set_pce_path(const char *p)
{
    return g_pce_mock ? g_pce_mock->sgx_set_pce_path(p) : SGX_PCE_UNEXPECTED;
}

}  // extern "C"
