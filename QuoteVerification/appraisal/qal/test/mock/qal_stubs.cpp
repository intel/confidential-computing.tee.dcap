// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#include "gmock_thunks.h"

namespace dcap_qal_test {
QaeMock       *g_qae_mock        = nullptr;
QalJsonMock   *g_qal_json_mock   = nullptr;
QalAuthMock   *g_qal_auth_mock   = nullptr;
OpaEngineMock *g_opa_engine_mock = nullptr;
}  // namespace dcap_qal_test

using dcap_qal_test::g_qae_mock;
using dcap_qal_test::g_qal_json_mock;
using dcap_qal_test::g_qal_auth_mock;
using dcap_qal_test::g_opa_engine_mock;

// ---- qae_wrapper.h ---------------------------------------------------------
extern "C" quote3_error_t load_enclave(sgx_enclave_id_t *eid,
                                       sgx_target_info_t *ti)
{
    return g_qae_mock ? g_qae_mock->load_enclave(eid, ti)
                      : SGX_QL_ERROR_UNEXPECTED;
}

extern "C" void unload_enclave(sgx_enclave_id_t eid, bool force)
{
    if (g_qae_mock) g_qae_mock->unload_enclave(eid, force);
}

extern "C" quote3_error_t ecall_appraise_quote_result(
    sgx_enclave_id_t a, const uint8_t *b, uint8_t **c, uint8_t d,
    const time_t e, sgx_ql_qe_report_info_t *f, uint32_t *g, uint8_t **h)
{
    return g_qae_mock
        ? g_qae_mock->ecall_appraise_quote_result(a, b, c, d, e, f, g, h)
        : SGX_QL_ERROR_UNEXPECTED;
}

extern "C" quote3_error_t ecall_authenticate_appraisal_result(
    sgx_enclave_id_t a, const uint8_t *b, uint32_t c, const uint8_t *d,
    const tee_policy_bundle_t *e, tee_policy_auth_result_t *f,
    sgx_ql_qe_report_info_t *g)
{
    return g_qae_mock
        ? g_qae_mock->ecall_authenticate_appraisal_result(a, b, c, d, e, f, g)
        : SGX_QL_ERROR_UNEXPECTED;
}

extern "C" quote3_error_t ecall_authenticate_policy_owner(
    sgx_enclave_id_t a, const uint8_t *b, uint32_t c, const uint8_t *d,
    const uint8_t **e, uint32_t f, tee_policy_auth_result_t *g,
    sgx_ql_qe_report_info_t *h)
{
    return g_qae_mock
        ? g_qae_mock->ecall_authenticate_policy_owner(a, b, c, d, e, f, g, h)
        : SGX_QL_ERROR_UNEXPECTED;
}

// ---- qal_json.h ------------------------------------------------------------
quote3_error_t construct_complete_json(const uint8_t *a, uint8_t **b,
                                       uint8_t c, std::string &d)
{
    return g_qal_json_mock
        ? g_qal_json_mock->construct_complete_json(a, b, c, d)
        : SGX_QL_ERROR_UNEXPECTED;
}

// ---- qal_trace.h -----------------------------------------------------------
void qal_set_logging_callback(qal_logging_callback_t, int)
{
}

// Always off: these tests exercise the mocked engine, not its diagnostics.
int qal_trace_enabled(int)
{
    return 0;
}

// ---- qal_auth.h ------------------------------------------------------------
quote3_error_t authenticate_appraisal_result_internal(
    const uint8_t *a, uint32_t b, const char *c,
    const tee_policy_bundle_t *d, tee_policy_auth_result_t *e)
{
    return g_qal_auth_mock
        ? g_qal_auth_mock->authenticate_appraisal_result_internal(
              a, b, c, d, e)
        : SGX_QL_ERROR_UNEXPECTED;
}

quote3_error_t authenticate_policy_owner_internal(
    const uint8_t *a, uint32_t b, const char *c,
    const char **d, uint32_t e, tee_policy_auth_result_t *f)
{
    return g_qal_auth_mock
        ? g_qal_auth_mock->authenticate_policy_owner_internal(
              a, b, c, d, e, f)
        : SGX_QL_ERROR_UNEXPECTED;
}

// ---- OPAEvaluateEngine -----------------------------------------------------
OPAEvaluateEngine::OPAEvaluateEngine()  {}
OPAEvaluateEngine::~OPAEvaluateEngine() {}

quote3_error_t OPAEvaluateEngine::prepare_wasm(uint32_t stack_size,
                                               uint32_t heap_size)
{
    return g_opa_engine_mock
        ? g_opa_engine_mock->prepare_wasm(stack_size, heap_size)
        : SGX_QL_ERROR_UNEXPECTED;
}

quote3_error_t OPAEvaluateEngine::start_eval(const uint8_t *buf, uint32_t sz,
                                             time_t when, uint32_t *out_sz,
                                             uint8_t **out_token)
{
    return g_opa_engine_mock
        ? g_opa_engine_mock->start_eval(buf, sz, when, out_sz, out_token)
        : SGX_QL_ERROR_UNEXPECTED;
}
