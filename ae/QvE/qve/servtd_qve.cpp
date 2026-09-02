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
        // p_quote is mandatory here too, for symmetry with qve.cpp's glue --
        // qvl_get_fmspc_ca_from_quote/qvl_verify_quote below would catch a NULL
        // one anyway (their own contract check), but failing fast here matches
        // the non-servtd glue instead of relying on that.
        if (p_quote == NULL ||
            p_td_report_body == NULL || root_pub_key == NULL || p_td_report_body_size == NULL || (*p_td_report_body_size) < TD_REPORT10_BYTE_LEN || root_pub_key_size <= 0)  {
                return SGX_QL_ERROR_INVALID_PARAMETER;
        }

    // Extracted once here and handed to QvlCore, which needs the FMSPc for the
    // supplemental data and would otherwise parse the quote a second time.
    unsigned char fmspc_from_quote[FMSPC_SIZE] = { 0 };
    unsigned char ca_from_quote[CA_SIZE] = { 0 };
    quote3_error_t fmspc_ret = qvl_get_fmspc_ca_from_quote(p_quote, quote_size,
            fmspc_from_quote, FMSPC_SIZE, ca_from_quote, CA_SIZE);
    if (fmspc_ret != SGX_QL_SUCCESS) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }

    // fetched_collateral owns, collateral observes: only the former is freed,
    // and the caller's pointer is never reassigned.
    tdx_ql_qve_collateral_t *fetched_collateral = NULL;
    const tdx_ql_qv_collateral_t *collateral = p_quote_collateral;
    if (collateral == NULL) {
        tdx_verify_error_t coll_ret = tdx_att_get_collateral(fmspc_from_quote, FMSPC_SIZE,
                (const char *)ca_from_quote, &fetched_collateral);
        if (coll_ret != TDX_VERIFY_SUCCESS) {
            return SGX_QL_UNABLE_TO_GET_COLLATERAL;
        }
        collateral = fetched_collateral;
    }

    quote3_error_t ret = qvl_verify_quote(
            p_quote,
            quote_size,
            collateral,
            1, //expiration_check_date, just set to 1 to pass sanity check
            &collateral_expiration_status,
            &quote_verification_result,
            0,    // supplemental data size
            NULL, // supplemental data
            root_pub_key,
            root_pub_key_size,
            fmspc_from_quote,
            FMSPC_SIZE,
            p_td_report_body,
            p_td_report_body_size);

    if (fetched_collateral != NULL) {
        tdx_att_free_collateral(fetched_collateral);
        fetched_collateral = NULL;
        collateral = NULL;  // aliased the buffer just freed
    }
	return ret;
}
