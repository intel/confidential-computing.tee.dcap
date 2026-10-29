// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#include "gmock_thunks.h"

namespace dcap_qv_test {
QvlMock *g_qvl_mock = nullptr;
QplMock *g_qpl_mock = nullptr;
DlMock  *g_dl_mock  = nullptr;
}  // namespace dcap_qv_test

using dcap_qv_test::g_qvl_mock;
using dcap_qv_test::g_qpl_mock;
using dcap_qv_test::g_dl_mock;

extern "C" {

// ---- QVL (sgx_qvl_*) -------------------------------------------------------

quote3_error_t qvl_core_get_quote_supplemental_data_size(uint32_t *p_data_size)
{
    if (g_qvl_mock) {
        return g_qvl_mock->qvl_core_get_quote_supplemental_data_size(p_data_size);
    }
    return SGX_QL_ERROR_UNEXPECTED;
}

quote3_error_t qvl_core_get_quote_supplemental_data_version(uint32_t *p_version)
{
    if (g_qvl_mock) {
        return g_qvl_mock->qvl_core_get_quote_supplemental_data_version(p_version);
    }
    if (p_version) *p_version = 0;
    return SGX_QL_SUCCESS;
}

quote3_error_t qvl_core_verify_quote(
    const uint8_t *a, uint32_t b,
    const struct _sgx_ql_qve_collateral_t *c,
    const time_t e,
    uint32_t *f, sgx_ql_qv_result_t *g,
    uint32_t h, uint8_t *i,
    const uint8_t *j, uint32_t k)
{
    if (g_qvl_mock) {
        return g_qvl_mock->qvl_core_verify_quote(a, b, c, e, f, g, h, i, j, k);
    }
    return SGX_QL_SUCCESS;
}

quote3_error_t qvl_core_verify_collaterals(
    const struct _sgx_ql_qve_collateral_t *a,
    const time_t b,
    const uint8_t *c, uint32_t d,
    const char *e, uint32_t *f)
{
    if (g_qvl_mock) {
        return g_qvl_mock->qvl_core_verify_collaterals(a, b, c, d, e, f);
    }
    return SGX_QL_SUCCESS;
}

quote3_error_t qvl_core_map_model_to_fmspc(
    const char *a, ll_qvl_attestation_env_t b, char *c)
{
    if (g_qvl_mock) {
        return g_qvl_mock->qvl_core_map_model_to_fmspc(a, b, c);
    }
    return TEE_ERROR_UNEXPECTED;
}

quote3_error_t qvl_token_verify_quote_qvt(
    const uint8_t *a, uint32_t b,
    time_t c,
    const struct _sgx_ql_qve_collateral_t *d,
    const uint8_t *f, uint32_t g,
    const sgx_quote_nonce_t *n,
    uint32_t *h, uint8_t **i,
    const uint8_t *j, uint32_t k)
{
    if (g_qvl_mock) {
        return g_qvl_mock->qvl_token_verify_quote_qvt(a, b, c, d, f, g, n, h, i, j, k);
    }
    return SGX_QL_SUCCESS;
}

quote3_error_t sgx_qvl_get_fmspc_ca_from_quote(
    const uint8_t *a, uint32_t b,
    unsigned char *c, uint32_t d,
    unsigned char *e, uint32_t f)
{
    if (g_qvl_mock) {
        return g_qvl_mock->sgx_qvl_get_fmspc_ca_from_quote(a, b, c, d, e, f);
    }
    return SGX_QL_SUCCESS;
}

quote3_error_t sgx_dcap_retrieve_verification_collateral_internal(
    const char *a, uint16_t b,
    const char *c, const char *d,
    struct _sgx_ql_qve_collateral_t **e)
{
    if (g_qvl_mock) {
        return g_qvl_mock->sgx_dcap_retrieve_verification_collateral_internal(
            a, b, c, d, e);
    }
    return SGX_QL_SUCCESS;
}

// ---- QPL -------------------------------------------------------------------

quote3_error_t sgx_ql_free_quote_verification_collateral(
    sgx_ql_qve_collateral_t *p_quote_collateral)
{
    if (g_qpl_mock) {
        return g_qpl_mock->sgx_ql_free_quote_verification_collateral(p_quote_collateral);
    }
    return SGX_QL_ERROR_UNEXPECTED;
}

// ---- libdl -----------------------------------------------------------------

void *dlopen(const char *filename, int flag)
{
    return g_dl_mock ? g_dl_mock->dlopen(filename, flag) : nullptr;
}

void *dlsym(void *handle, const char *symbol)
{
    return g_dl_mock ? g_dl_mock->dlsym(handle, symbol) : nullptr;
}

int dlclose(void *handle)
{
    return g_dl_mock ? g_dl_mock->dlclose(handle) : 0;
}

char *dlerror(void)
{
    return g_dl_mock
        ? g_dl_mock->dlerror()
        : const_cast<char *>("stubbed dlerror: open disabled in unit tests");
}

}  // extern "C"
