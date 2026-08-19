/*
 * Copyright(c) 2011-2026 Intel Corporation
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef SERVTD_ATTEST
#ifndef SGX_TRUSTED
#include "sgx_dcap_qv_internal.h"
#define memset_s(a,b,c,d) memset(a,c,d)
#define memcpy_s(a,b,c,d) (memcpy(a,c,b) && 0)
#define sgx_is_within_enclave(a,b) (1)
#else //SGX_TRUSTED
#include "qve_t.h"
#include <mbusafecrt.h>
#include <sgx_tcrypto.h>
#include <sgx_trts.h>
#include <sgx_utils.h>
#endif //SGX_TRUSTED
#else //SERVTD_ATTEST
#include "sgx_dcap_qv_internal.h"
#include <sgx_quote_4.h>
#include <sgx_quote_5.h>
#define memset_s(a,b,c,d) memset(a,c,d)
#define memcpy_s(a,b,c,d) (memcpy(a,c,b) && 0)
#endif //SERVTD_ATTEST

#ifdef SERVTD_ATTEST
#ifndef SGX_TRUSTED
#define SGX_TRUSTED
#endif //SGX_TRUSTED
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wredundant-decls"  //FIXME(pre-existing): abort()/sgx_register_exception_handler()/mbsnrtowcs()/wcsnrtombs() decls are redundant and already coming from std headers. If OURS are to prevail, they should be included FIRST (ideally avoid redundant decls in the first place).
#include "servtd_utils.h"
#include "servtd_qve_utils.h"
#include <string>  //Advance-include <string> within warning-silenced region, for the later include (few lines down) to be no-op.
#pragma GCC diagnostic pop
#include "tdx_verify.h"
#include "servtd_com.h"
#define EXPORT_API __attribute__ ((visibility("default")))
#define SGX_TD_VERIFY_ERROR(x)              (0x000000FF&(x))
#endif //SERVTD_ATTEST

// Unconditional, but #undef first so the repeat in the carved files cannot warn.
#undef __STDC_WANT_LIB_EXT1__
#define __STDC_WANT_LIB_EXT1__ 1
#include <string>
#include <cstring>
#include <array>
#include <algorithm>
#include <type_traits>
#include <vector>
#include "QuoteVerification/Quote.h"
#include "PckParser/CrlStore.h"
#include "CertVerification/CertificateChain.h"
#include "CertVerification/X509Constants.h"
#include "Utils/TimeUtils.h"
#include "SgxEcdsaAttestation/AttestationParsers.h"
#include <sgx_qve_header.h>
#include "sgx_qve_def.h"
#include "qve_logic.h"

#include <openssl/provider.h>



// L2/L3 are still #included rather than compiled separately; splitting them into
// their own translation units is a later step.
#include "qvl_core.cpp"
#include "qvl_token.cpp"

#if defined(SGX_TRUSTED) && !defined(SERVTD_ATTEST)
// ECALL entrypoints declared by qve.edl. Bodies live in QvlCore/QvlToken; these
// only map the ECALL names onto the canonical QVL ones.
quote3_error_t get_fmspc_ca_from_quote(const uint8_t* p_quote, uint32_t quote_size,
    unsigned char* p_fmsp_from_quote, uint32_t fmsp_from_quote_size,
    unsigned char* p_ca_from_quote, uint32_t ca_from_quote_size) {
    return qvl_get_fmspc_ca_from_quote(p_quote, quote_size,
        p_fmsp_from_quote, fmsp_from_quote_size,
        p_ca_from_quote, ca_from_quote_size);
}

quote3_error_t sgx_qve_get_quote_supplemental_data_size(
    uint32_t *p_data_size) {
    return sgx_qvl_get_quote_supplemental_data_size(p_data_size);
}

quote3_error_t sgx_qve_get_quote_supplemental_data_version(
    uint32_t *p_version) {
    return sgx_qvl_get_quote_supplemental_data_version(p_version);
}

quote3_error_t sgx_qve_verify_quote(
    const uint8_t *p_quote,
    uint32_t quote_size,
    const struct _sgx_ql_qve_collateral_t *p_quote_collateral,
    const time_t expiration_check_date,
    uint32_t *p_collateral_expiration_status,
    sgx_ql_qv_result_t *p_quote_verification_result,
    sgx_ql_qe_report_info_t *p_qve_report_info,
    uint32_t supplemental_data_size,
    uint8_t *p_supplemental_data) {
    return sgx_qvl_verify_quote(p_quote, quote_size, p_quote_collateral,
        expiration_check_date, p_collateral_expiration_status,
        p_quote_verification_result, p_qve_report_info,
        supplemental_data_size, p_supplemental_data);
}

// QVT is Linux-only: qvl_token.cpp is #ifndef _MSC_VER and qve.edl gates this
// ECALL behind #ifdef __GNUC__.
#ifndef _MSC_VER
quote3_error_t  tee_qve_verify_quote_qvt(
    const uint8_t *p_quote,
    uint32_t quote_size,
    time_t current_time,
    const sgx_ql_qve_collateral_t *p_quote_collateral,
    sgx_ql_qe_report_info_t *p_qve_report_info,
    const uint8_t *p_user_data,
    uint32_t user_data_size,
    uint32_t *p_verification_result_token_buffer_size,
    uint8_t **p_verification_result_token) {
    return tee_qvl_verify_quote_qvt(p_quote, quote_size, current_time,
        p_quote_collateral, p_qve_report_info, p_user_data, user_data_size,
        p_verification_result_token_buffer_size, p_verification_result_token);
}
#endif //!_MSC_VER
#endif //SGX_TRUSTED && !SERVTD_ATTEST

#ifdef SERVTD_ATTEST
// MigTD entrypoint. Belongs with the SERVTD wrapper code rather than in the QvE
// ECALL glue; moving it is left to the ae extraction.
extern "C" EXPORT_API
quote3_error_t do_verify_quote_integrity(
                const uint8_t *p_quote,
                uint32_t quote_size,
                const uint8_t * root_pub_key,
                uint32_t root_pub_key_size,
        const tdx_ql_qv_collateral_t *p_quote_collateral,
                uint8_t *p_td_report_body,
                uint32_t * p_td_report_body_size) {

        uint32_t collateral_expiration_status;
        sgx_ql_qv_result_t quote_verification_result;

  // 3 report types supported, minimum size is TD_REPORT10_BYTE_LEN. The input size should be larger than the minimum size
        if (p_td_report_body == NULL || root_pub_key == NULL || p_td_report_body_size == NULL || (*p_td_report_body_size) < TD_REPORT10_BYTE_LEN || root_pub_key_size <= 0)  {
                return SGX_QL_ERROR_INVALID_PARAMETER;
        }

    quote3_error_t ret = sgx_qvl_verify_quote(
            p_quote,
            quote_size,
            p_quote_collateral,
            1, //expiration_check_date, just set to 1 to pass sanity check
            &collateral_expiration_status,
            &quote_verification_result,
            NULL, // qve report
            0,    // supplemental data size
            NULL, // supplemental data
            root_pub_key,
            root_pub_key_size,
            p_td_report_body,
            p_td_report_body_size);
	return ret;
}
#endif

