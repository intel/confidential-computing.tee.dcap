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

quote3_error_t sgx_qvl_get_quote_supplemental_data_size(uint32_t *p_data_size)
{
    if (g_qvl_mock) {
        return g_qvl_mock->sgx_qvl_get_quote_supplemental_data_size(p_data_size);
    }
    return SGX_QL_ERROR_UNEXPECTED;
}

quote3_error_t sgx_qvl_get_quote_supplemental_data_version(uint32_t *p_version)
{
    if (g_qvl_mock) {
        return g_qvl_mock->sgx_qvl_get_quote_supplemental_data_version(p_version);
    }
    if (p_version) *p_version = 0;
    return SGX_QL_SUCCESS;
}

quote3_error_t sgx_qvl_verify_quote(
    const uint8_t *a, uint32_t b,
    const struct _sgx_ql_qve_collateral_t *c,
    const time_t d,
    uint32_t *e, sgx_ql_qv_result_t *f,
    sgx_ql_qe_report_info_t *g,
    uint32_t h, uint8_t *i)
{
    if (g_qvl_mock) {
        return g_qvl_mock->sgx_qvl_verify_quote(a, b, c, d, e, f, g, h, i);
    }
    return SGX_QL_SUCCESS;
}

quote3_error_t tee_qvl_verify_quote_qvt(
    const uint8_t *a, uint32_t b,
    time_t c,
    const struct _sgx_ql_qve_collateral_t *d,
    sgx_ql_qe_report_info_t *e,
    const uint8_t *f, uint32_t g,
    uint32_t *h, uint8_t **i)
{
    if (g_qvl_mock) {
        return g_qvl_mock->tee_qvl_verify_quote_qvt(a, b, c, d, e, f, g, h, i);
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
