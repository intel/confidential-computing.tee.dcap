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

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wredundant-decls"  //FIXME(pre-existing): abort()/sgx_register_exception_handler()/mbsnrtowcs()/wcsnrtombs() decls are redundant and already coming from std headers. If OURS are to prevail, they should be included FIRST (ideally avoid redundant decls in the first place).
#include "servtd_utils.h"
#include "servtd_qve_utils.h"
#include <string>  //Advance-include <string> within warning-silenced region, for the later include (few lines down) to be no-op.
#pragma GCC diagnostic pop
#include "tdx_verify.h"
#include "servtd_com.h"
#define EXPORT_API __attribute__ ((visibility("default")))

#include <sgx_qve_header.h>   // SGX SDK
#include <qvl_common_defs.h>  // QVL qvl_core

#include <qvl_core.h>         // QVL qvl_core
#include <qvl_core_servtd.h>  // QVL qvl_core/include

extern "C" EXPORT_API
quote3_error_t do_verify_quote_integrity(
                const uint8_t *p_quote,
                uint32_t quote_size,
                const uint8_t * root_pub_key,
                uint32_t root_pub_key_size,
                const tdx_ql_qv_collateral_t *p_quote_collateral,
                uint8_t *p_td_report_body,
                uint32_t * p_td_report_body_size) {

  // 3 report types supported, minimum size is the TD report 1.0 body (sgx_report2_body_t). The input size should be larger than the minimum size
        // p_quote is mandatory here too, for symmetry with qve.cpp's glue --
        // qvl_core_get_fmspc_ca_from_quote/qvl_core_servtd_verify_quote below would catch a NULL
        // one anyway (their own contract check), but failing fast here matches
        // the non-servtd glue instead of relying on that.
        if (p_quote == NULL ||
            p_td_report_body == NULL || root_pub_key == NULL || p_td_report_body_size == NULL || (*p_td_report_body_size) < sizeof(sgx_report2_body_t) || root_pub_key_size <= 0)  {
                return SGX_QL_ERROR_INVALID_PARAMETER;
        }

    // Extracted once here and handed to QvlCore, which needs the FMSPc for the
    // supplemental data and would otherwise parse the quote a second time.
    unsigned char fmspc_from_quote[FMSPC_SIZE] = { 0 };
    unsigned char ca_from_quote[CA_SIZE] = { 0 };
    quote3_error_t fmspc_ret = qvl_core_get_fmspc_ca_from_quote(p_quote, quote_size,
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

    // The MigTD blob is bigger than the report body the caller sized against.
    if ((*p_td_report_body_size) < sizeof(servtd_tdx_quote_suppl_data)) {
        if (fetched_collateral != NULL) {
            tdx_att_free_collateral(fetched_collateral);
        }
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }

    quote3_error_t ret = qvl_core_servtd_verify_quote(p_quote, quote_size, collateral,
            root_pub_key, root_pub_key_size, p_td_report_body, p_td_report_body_size);

    if (fetched_collateral != NULL) {
        tdx_att_free_collateral(fetched_collateral);
        fetched_collateral = NULL;
        collateral = NULL;  // aliased the buffer just freed
    }
	return ret;
}
