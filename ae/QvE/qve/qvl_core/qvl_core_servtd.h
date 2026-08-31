/*
 * Copyright(c) 2011-2026 Intel Corporation
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/**
 * @file qvl_core_servtd.h
 * @brief QvlCore API as exposed by the SERVTD_ATTEST build flavour.
 *
 * SERVTD_ATTEST builds QvlCore in-process for Service TD attestation instead of
 * inside the QvE enclave. The API differs from the standard one, so it is
 * declared here rather than behind preprocessor branches in qvl_core.h.
 *
 * The declarations below are deliberate duplicates of their counterparts in
 * qvl_core.h. They are kept apart because the two headers are bound for
 * different places: qvl_core.h describes the API that moves into the QVL
 * repository, whereas this flavour is specific to Service TD attestation and
 * stays with DCAP. Keeping them separate also keeps both headers free of
 * #ifdefs.
 *
 * Differences from qvl_core.h:
 *   - sgx_qvl_verify_quote takes four extra trailing parameters: the caller
 *     supplies the root public key, and the TD report body is returned.
 *   - the supplemental data getters are not built in this flavour, so they are
 *     not declared here.
 *   - qvl_get_fmspc_ca_from_quote is identical and simply repeated.
 *
 * Every declaration here has C linkage and the header uses no C++ constructs, so
 * it can be included from C and C++ translation units alike.
 */

#ifndef _QVL_CORE_SERVTD_H_
#define _QVL_CORE_SERVTD_H_

#include <stdint.h>

// Both come from the SGX SDK and, despite the names, carry no QvE API: they define
// the common attestation types used below - quote3_error_t, sgx_ql_qv_result_t,
// sgx_ql_qe_report_info_t and _sgx_ql_qve_collateral_t.
#include <sgx_qve_header.h>
#include <sgx_ql_quote.h>

#if defined(__cplusplus)
extern "C" {
#endif

/**
 * Perform quote verification, Service TD flavour.
 *
 * As qvl_core.h's sgx_qvl_verify_quote, except that the root public key is
 * supplied by the caller rather than built in, and the TD report body is
 * returned to the caller.
 *
 * @param p_quote[IN] - Pointer to an SGX or TDX Quote.
 * @param quote_size[IN] - Size of the buffer pointed to by p_quote (in bytes).
 * @param p_quote_collateral[IN] - Quote Certification Collateral provided by the caller.
 * @param expiration_check_date[IN] - Date used to determine whether any of the
 *        supplied collateral has expired.
 * @param p_collateral_expiration_status[OUT] - Outputted expiration status. Must not be NULL.
 * @param p_quote_verification_result[OUT] - Outputted quote verification result.
 * @param p_qve_report_info[IN/OUT] - Optional. If not NULL, a report is generated
 *        using the target_info provided in the sgx_ql_qe_report_info_t structure.
 * @param supplemental_data_size[IN] - Size of the buffer pointed to by
 *        p_supplemental_data (in bytes).
 * @param p_supplemental_data[IN/OUT] - Optional. If NULL, supplemental_data_size
 *        must be 0.
 * @param root_pub_key[IN] - Root public key to verify the quote against.
 * @param root_pub_key_size[IN] - Size of root_pub_key in bytes.
 * @param p_fmspc[IN] - FMSPc extracted from the quote by the caller, which
 *        already needs it to fetch collateral.
 * @param fmspc_size[IN] - Size of p_fmspc in bytes; must be FMSPC_SIZE.
 * @param p_td_report_body[OUT] - Receives the TD report body.
 * @param p_td_report_body_size[IN/OUT] - Size of the buffer on input, bytes
 *        written on output.
 *
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 *      - SGX_QL_QUOTE_FORMAT_UNSUPPORTED
 *      - SGX_QL_QUOTE_CERTIFICATION_DATA_UNSUPPORTED
 *      - SGX_QL_UNABLE_TO_GENERATE_REPORT
 *      - SGX_QL_CRL_UNSUPPORTED_FORMAT
 *      - SGX_QL_ERROR_UNEXPECTED
 */
quote3_error_t sgx_qvl_verify_quote(
    const uint8_t *p_quote,
    uint32_t quote_size,
    const struct _sgx_ql_qve_collateral_t *p_quote_collateral,
    const time_t expiration_check_date,
    uint32_t *p_collateral_expiration_status,
    sgx_ql_qv_result_t *p_quote_verification_result,
    sgx_ql_qe_report_info_t *p_qve_report_info,
    uint32_t supplemental_data_size,
    uint8_t *p_supplemental_data,
    const uint8_t *root_pub_key,
    uint32_t root_pub_key_size,
    const uint8_t *p_fmspc,
    uint32_t fmspc_size,
    uint8_t *p_td_report_body,
    uint32_t *p_td_report_body_size);

/**
 * Extract FMSPc and CA from a quote with certification data type 5.
 *
 * Identical to the declaration in qvl_core.h; repeated here so that this header
 * stands alone.
 *
 * @param p_quote[IN] - Pointer to a quote buffer.
 * @param quote_size[IN] - Size of the input quote buffer.
 * @param p_fmsp_from_quote[OUT] - Buffer receiving the FMSPc.
 * @param fmsp_from_quote_size[IN] - Size of the FMSPc buffer.
 * @param p_ca_from_quote[OUT] - Buffer receiving the CA.
 * @param ca_from_quote_size[IN] - Size of the CA buffer.
 *
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 *      - SGX_QL_ATT_KEY_CERT_DATA_INVALID
 *      - SGX_QL_QUOTE_CERTIFICATION_DATA_UNSUPPORTED
 *      - SGX_QL_ERROR_UNEXPECTED
 */
quote3_error_t qvl_get_fmspc_ca_from_quote(const uint8_t* p_quote, uint32_t quote_size,
    unsigned char* p_fmsp_from_quote, uint32_t fmsp_from_quote_size,
    unsigned char* p_ca_from_quote, uint32_t ca_from_quote_size);

#if defined(__cplusplus)
} //extern "C"
#endif

#endif //_QVL_CORE_SERVTD_H_
