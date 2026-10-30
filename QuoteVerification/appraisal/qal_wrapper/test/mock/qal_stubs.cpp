// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#include "gmock_thunks.h"

namespace dcap_qal_test {
QaeMock       *g_qae_mock        = nullptr;
QalEngineMock *g_qal_engine_mock = nullptr;
QplMock       *g_qpl_mock        = nullptr;
}  // namespace dcap_qal_test

using dcap_qal_test::g_qae_mock;
using dcap_qal_test::g_qal_engine_mock;
using dcap_qal_test::g_qpl_mock;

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

// ---- qal_engine.h ----------------------------------------------------------
extern "C" quote3_error_t qal_appraisal_parse(const uint8_t *a, uint8_t **b,
                                              uint8_t c, qal_appraisal_ctx_t **d,
                                              uint8_t *e, bool *f)
{
    return g_qal_engine_mock
        ? g_qal_engine_mock->qal_appraisal_parse(a, b, c, d, e, f)
        : SGX_QL_ERROR_UNEXPECTED;
}

extern "C" quote3_error_t qal_appraisal_evaluate(qal_appraisal_ctx_t *a,
                                                 const uint8_t *b, uint32_t c,
                                                 time_t d, uint32_t *e,
                                                 uint8_t **f)
{
    return g_qal_engine_mock
        ? g_qal_engine_mock->qal_appraisal_evaluate(a, b, c, d, e, f)
        : SGX_QL_ERROR_UNEXPECTED;
}

extern "C" void qal_appraisal_ctx_free(qal_appraisal_ctx_t *a)
{
    if (g_qal_engine_mock) g_qal_engine_mock->qal_appraisal_ctx_free(a);
}

extern "C" quote3_error_t qal_authenticate_appraisal_result(
    const uint8_t *a, uint32_t b, const char *c,
    const tee_policy_bundle_t *d, tee_policy_auth_result_t *e)
{
    return g_qal_engine_mock
        ? g_qal_engine_mock->qal_authenticate_appraisal_result(a, b, c, d, e)
        : SGX_QL_ERROR_UNEXPECTED;
}

extern "C" quote3_error_t qal_authenticate_policy_owner(
    const uint8_t *a, uint32_t b, const char *c,
    const char **d, uint32_t e, tee_policy_auth_result_t *f)
{
    return g_qal_engine_mock
        ? g_qal_engine_mock->qal_authenticate_policy_owner(a, b, c, d, e, f)
        : SGX_QL_ERROR_UNEXPECTED;
}

// ---- qal_logging.h ---------------------------------------------------------
void qal_set_logging_callback(qal_logging_callback_t, qal_log_level_t)
{
}

// ---- sgx_dcap_pcs_com.h (untrusted QPL) ------------------------------------
quote3_error_t tee_dcap_get_default_platform_policy(const uint8_t *a,
                                                    const uint16_t b,
                                                    uint8_t **c, uint32_t *d)
{
    return g_qpl_mock
        ? g_qpl_mock->tee_dcap_get_default_platform_policy(a, b, c, d)
        : SGX_QL_ERROR_UNEXPECTED;
}

quote3_error_t tee_dcap_free_platform_policy(uint8_t *a)
{
    // Mirror the real implementation, which rejects NULL.
    if (a == NULL)
        return SGX_QL_ERROR_INVALID_PARAMETER;
    return g_qpl_mock ? g_qpl_mock->tee_dcap_free_platform_policy(a)
                      : SGX_QL_SUCCESS;
}
