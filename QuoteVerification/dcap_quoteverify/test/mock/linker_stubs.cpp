// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#include <cstdint>
#include <ctime>
#include "sgx_ql_lib_common.h"
#include "sgx_ql_quote.h"
#include "sgx_qve_header.h"
#include "sgx_report.h"
#include "qvl_core.h"

extern "C" {

// ---- QPL provider entry points (normally satisfied by libdcap_quoteprov) ----
quote3_error_t sgx_ql_get_quote_verification_collateral(
    const uint8_t *, uint16_t, const char *,
    sgx_ql_qve_collateral_t **)                              { return SGX_QL_ERROR_UNEXPECTED; }
// sgx_ql_free_quote_verification_collateral lives in mock/gmock_thunks.cpp
// so individual tests can install a QplMock and verify call counts.
quote3_error_t sgx_ql_get_qve_identity(
    char **, uint32_t *, char **, uint32_t *,
    uint8_t **, uint16_t *)                                  { return SGX_QL_ERROR_UNEXPECTED; }
quote3_error_t sgx_ql_get_root_ca_crl(uint8_t **, uint16_t *){ return SGX_QL_ERROR_UNEXPECTED; }
quote3_error_t sgx_ql_free_qve_identity(char *, char *)      { return SGX_QL_ERROR_UNEXPECTED; }
quote3_error_t sgx_ql_free_root_ca_crl(uint8_t *)            { return SGX_QL_ERROR_UNEXPECTED; }
quote3_error_t tdx_ql_get_quote_verification_collateral(
    const uint8_t *, uint16_t, const char *,
    sgx_ql_qve_collateral_t **)                              { return SGX_QL_ERROR_UNEXPECTED; }
quote3_error_t tdx_ql_free_quote_verification_collateral(
    sgx_ql_qve_collateral_t *)                               { return SGX_QL_ERROR_UNEXPECTED; }
quote3_error_t tee_get_default_platform_policy(
    const uint8_t *, uint16_t, uint8_t **, uint32_t *)       { return SGX_QL_ERROR_UNEXPECTED; }
quote3_error_t tee_free_platform_policy(uint8_t *)           { return SGX_QL_ERROR_UNEXPECTED; }

// ---- QVL parser/attestation symbols ----
quote3_error_t qvl_get_fmspc_ca_from_quote(
    const uint8_t *, uint32_t,
    unsigned char *, uint32_t,
    unsigned char *, uint32_t)                               { return SGX_QL_ERROR_UNEXPECTED; }
quote3_error_t get_fmspc_ca_from_quote(
    const uint8_t *, uint32_t,
    unsigned char *, uint32_t,
    unsigned char *, uint32_t)                               { return SGX_QL_ERROR_UNEXPECTED; }
quote3_error_t qvl_map_model_to_fmspc(
    const char *, const tee_attestation_env_t *, char *)      { return TEE_ERROR_UNEXPECTED; }
quote3_error_t qvl_tdx_evaluate_tcb(
    const uint8_t *, uint32_t, uint16_t, const uint8_t *,
    const char *, const char *, sgx_ql_qv_result_t *,
    time_t *, char *)                                         { return TEE_ERROR_UNEXPECTED; }
quote3_error_t qvl_verify_collaterals(
    const sgx_ql_qve_collateral_t *, time_t,
    const tee_attestation_env_t *, const char *, uint32_t *)  { return TEE_ERROR_UNEXPECTED; }

// ---- QvE-side ECALL trampolines (normally generated from QvE.edl) ----
quote3_error_t sgx_qve_verify_quote(
    uint64_t, const uint8_t *, uint32_t,
    const sgx_ql_qve_collateral_t *, time_t,
    uint32_t *, sgx_ql_qv_result_t *,
    sgx_ql_qe_report_info_t *, uint32_t, uint8_t *)          { return SGX_QL_ERROR_UNEXPECTED; }
quote3_error_t tee_qve_verify_quote_qvt(
    uint64_t, const uint8_t *, uint32_t, time_t,
    const sgx_ql_qve_collateral_t *,
    sgx_ql_qe_report_info_t *,
    const uint8_t *, uint32_t,
    uint32_t *, uint8_t **)                                  { return SGX_QL_ERROR_UNEXPECTED; }
quote3_error_t sgx_qve_get_quote_supplemental_data_size(uint64_t, uint32_t *)
                                                              { return SGX_QL_ERROR_UNEXPECTED; }
quote3_error_t sgx_qve_get_quote_supplemental_data_version(uint64_t, uint32_t *)
                                                              { return SGX_QL_ERROR_UNEXPECTED; }

}  // extern "C"

// ---- C++-linkage helpers also pulled in by the production sources ----
extern "C" bool sgx_qv_set_qve_path(const char *) { return false; }
bool get_qve_path(char *, size_t) { return false; }
quote3_error_t tee_qae_get_target_info(sgx_target_info_t *) { return SGX_QL_ERROR_UNEXPECTED; }

// Force the QPL-loaded check to succeed in tests so SUTs proceed to the
// dispatched function pointer, which tests assign to a mock thunk.
extern "C" bool __wrap_sgx_dcap_load_qpl() { return true; }
