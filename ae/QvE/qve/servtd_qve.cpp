/*
 * Copyright(c) 2011-2026 Intel Corporation
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/*
 * Service TD attestation glue: the MigTD entrypoint, layered on QvlCore.
 *
 * The counterpart of qve.cpp, which maps the same QvlCore API onto the QvE
 * ECALL names. Only one of the two is compiled: qve.cpp for the SGX enclave and
 * untrusted builds, this file for SERVTD_ATTEST.
 */

// There is no enclave boundary under SERVTD_ATTEST, but the code below is built
// from enclave-targeted sources, so SGX_TRUSTED must be on.
#ifndef SGX_TRUSTED
#define SGX_TRUSTED
#endif

#include "sgx_dcap_qv_internal.h"
#define memset_s(a,b,c,d) memset(a,c,d)
#define memcpy_s(a,b,c,d) (memcpy(a,c,b) && 0)

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wredundant-decls"  //FIXME(pre-existing): abort()/sgx_register_exception_handler()/mbsnrtowcs()/wcsnrtombs() decls are redundant and already coming from std headers. If OURS are to prevail, they should be included FIRST (ideally avoid redundant decls in the first place).
#include "servtd_utils.h"
#include "servtd_qve_utils.h"
#include <string>  //Advance-include <string> within warning-silenced region, for the later include (few lines down) to be no-op.
#pragma GCC diagnostic pop
#include "tdx_verify.h"
#define EXPORT_API __attribute__ ((visibility("default")))

#include "QuoteVerification/Quote.h"
#include <sgx_qve_header.h>
#include "sgx_qve_def.h"

#include "qvl_core/qvl_core_servtd.h"

// TD_REPORT10_BYTE_LEN
using namespace intel::sgx::dcap::constants;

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
