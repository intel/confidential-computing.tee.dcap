/*
 * Copyright(c) 2011-2026 Intel Corporation
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/**
 * @file qvl_verify_details.h
 * @brief QvlCore's verification entrypoint that also hands back what it parsed.
 *
 * qvl_verify_quote() parses the quote, the PCK chain, the TCB info and the
 * QE identity, then throws them away. Consumers that need to render the result
 * in their own format would otherwise have to parse all of it a second time.
 *
 * C++ only, and deliberately not part of qvl_core.h: the details are QVL parser
 * objects, so this header cannot live inside an extern "C" block.
 */

#ifndef _QVL_VERIFY_DETAILS_H_
#define _QVL_VERIFY_DETAILS_H_

#include <stdint.h>
#include <memory>

#include "CertVerification/CertificateChain.h"
#include "QuoteVerification/Quote.h"
#include "SgxEcdsaAttestation/AttestationParsers.h"
#include <sgx_qve_header.h>
#include <sgx_ql_quote.h>
#include "sgx_qve_def.h"

/**
 * Everything qvl_verify_quote parsed on the way to its verdict.
 *
 * Only meaningful when the call returned SGX_QL_SUCCESS; on any other result the
 * contents are unspecified.
 */
struct qvl_verification_details_t {
    intel::sgx::dcap::Quote quote;
    // shared_ptr because PckCertificate is not copy-assignable, and this is what
    // CertificateChain::getPckCert() hands out anyway.
    std::shared_ptr<const intel::sgx::dcap::parser::x509::PckCertificate> pck_cert;
    intel::sgx::dcap::parser::json::TcbInfo tcb_info;
    intel::sgx::dcap::parser::json::EnclaveIdentity qe_identity;
    uint8_t fmspc[FMSPC_SIZE];
};

/**
 * Verify a quote, optionally against a caller-supplied root key, optionally
 * returning the parsed collateral.
 *
 * qvl_verify_quote() is this with both optional arguments defaulted.
 *
 * @param p_quote[IN] - Pointer to an SGX or TDX Quote.
 * @param quote_size[IN] - Size of the buffer pointed to by p_quote (in bytes).
 * @param p_quote_collateral[IN] - Quote Certification Collateral.
 * @param expiration_check_date[IN] - Date the collateral is checked against.
 * @param p_collateral_expiration_status[OUT] - Outputted expiration status.
 * @param p_quote_verification_result[OUT] - Outputted verification result.
 * @param p_qve_report_info[IN/OUT] - Unused; see qvl_core.h.
 * @param supplemental_data_size[IN] - Size of p_supplemental_data (in bytes).
 * @param p_supplemental_data[IN/OUT] - Optional supplemental data buffer.
 * @param root_pub_key[IN] - Optional. Root public key to require at the top of
 *        the PCK chain. NULL selects the Intel root, which is what
 *        qvl_verify_quote passes.
 * @param root_pub_key_size[IN] - Size of root_pub_key in bytes; 0 when NULL.
 * @param p_details[OUT] - Optional. If not NULL, receives the parsed collateral
 *        on success.
 *
 * @return Same status codes as qvl_verify_quote.
 */
quote3_error_t qvl_verify_quote_with_details(
    const uint8_t *p_quote,
    uint32_t quote_size,
    const struct _sgx_ql_qve_collateral_t *p_quote_collateral,
    const time_t expiration_check_date,
    uint32_t *p_collateral_expiration_status,
    sgx_ql_qv_result_t *p_quote_verification_result,
    uint32_t supplemental_data_size,
    uint8_t *p_supplemental_data,
    const uint8_t *root_pub_key,
    uint32_t root_pub_key_size,
    qvl_verification_details_t *p_details);

#endif //_QVL_VERIFY_DETAILS_H_
