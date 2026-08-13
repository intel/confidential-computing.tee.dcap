/*
 * Copyright(c) 2011-2026 Intel Corporation
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef SERVTD_ATTEST
#ifndef SGX_TRUSTED
// Also present in the carved qvl_core.cpp / qvl_token.cpp, which define these
// functions; moving to the canonical sgx_qvl_*/qvl_* names is left to a later step.
#define get_fmspc_ca_from_quote qvl_get_fmspc_ca_from_quote
#define sgx_qve_verify_quote sgx_qvl_verify_quote
#define sgx_qve_get_quote_supplemental_data_size sgx_qvl_get_quote_supplemental_data_size
#define sgx_qve_get_quote_supplemental_data_version sgx_qvl_get_quote_supplemental_data_version
#define tee_qve_verify_quote_qvt tee_qvl_verify_quote_qvt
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



// First step of the extraction: the carved L2/L3 sources are #included here, so
// this stays one translation unit and the generated code is unchanged.
// Compiling them separately is left to a later step.
#include "qvl_core.cpp"

#ifdef SERVTD_ATTEST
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

    quote3_error_t ret = sgx_qve_verify_quote(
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

#include "qvl_token.cpp"
