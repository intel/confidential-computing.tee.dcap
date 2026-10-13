/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef QVL_CORE_INTERNAL_H
#define QVL_CORE_INTERNAL_H

#include <stdint.h>
#include <sgx_qve_header.h>
#include "CertVerification/CertificateChain.h"
#include "QuoteVerification/Quote.h"
#include "SgxEcdsaAttestation/AttestationParsers.h"
#include "qve_logic.h"

namespace intel::dcap::qvl_core::internal {
/**
 * Fill the supplemental data from the already verified quote and collateral.
 *
 * @param quote[IN] - Parsed quote.
 * @param chain[IN] - PCK Cert chain extracted from the quote.
 * @param tcb_info_obj[IN] - Parsed TCB Info.
 * @param qe_identity_obj[IN] - Parsed QE Identity.
 * @param verCollatInfo[IN] - Verification collateral info returned by the QVL.
 * @param crls[IN] - Root CA CRL and PCK CRL.
 * @param supplemental_dates[IN] - Collateral issue/expiration dates.
 * @param p_supplemental_data[IN/OUT] - sgx_ql_qv_supplemental_t with its version set
 *        by the caller. Zeroed, apart from the PCK flags, on failure.
 *
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 *      - SGX_QL_TCBINFO_UNSUPPORTED_FORMAT
 *      - SGX_QL_QEIDENTITY_UNSUPPORTED_FORMAT
 *      - SGX_QL_PCK_CERT_CHAIN_ERROR
 *      - SGX_QL_PCK_CERT_UNSUPPORTED_FORMAT
 *      - SGX_QL_ERROR_UNEXPECTED
 */
quote3_error_t qve_set_quote_supplemental_data(const intel::sgx::dcap::Quote &quote,
                                               const intel::sgx::dcap::CertificateChain *chain,
                                               const intel::sgx::dcap::parser::json::TcbInfo *tcb_info_obj,
                                               const intel::sgx::dcap::parser::json::EnclaveIdentity &qe_identity_obj,
                                               const verification_collateral_info_t &verCollatInfo,
                                               const char *crls[],
                                               const supplemental_dates_t &supplemental_dates,
                                               uint8_t *p_supplemental_data);
} // namespace intel::dcap::qvl_core::internal

#endif //QVL_CORE_INTERNAL_H
