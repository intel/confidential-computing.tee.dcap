/*
 * Copyright(c) 2011-2026 Intel Corporation
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/**
 * @file qvl_token.h
 * @brief QvlToken: the attestation result token (QVT) pathway.
 *
 * Layered on top of the QvlCore verification result and supplemental data, this
 * produces a signed JWT describing the outcome of a quote verification.
 *
 * Linux only: the implementation is #ifndef _MSC_VER and qve.edl gates the
 * matching ECALL on __GNUC__, so there is no Windows flavour of this component.
 *
 * The declaration has C linkage and the header uses no C++ constructs, so it can
 * be included from C and C++ translation units alike.
 */

#ifndef _QVL_TOKEN_H_
#define _QVL_TOKEN_H_

#include <stdint.h>

// SGX SDK headers, despite the names: they define the common attestation types
// used below, not any QvE API. See qvl_core.h for the longer note.
#include <sgx_qve_header.h>
#include <sgx_ql_quote.h>

#if defined(__cplusplus)
extern "C" {
#endif

/**
 * Verify a quote and return the result as a signed attestation result token.
 *
 * Performs the same verification as qvl_core_verify_quote and then encodes the
 * result, including the supplemental data, as a JWT.
 *
 * @param p_quote[IN] - Pointer to an SGX or TDX Quote.
 * @param quote_size[IN] - Size of the buffer pointed to by p_quote (in bytes).
 * @param current_time[IN] - Time used both as the collateral expiration check date
 *        and as the token issue time. Must be greater than 0.
 * @param p_quote_collateral[IN] - Quote Certification Collateral provided by the
 *        caller. Must be deep copied into the enclave.
 * @param p_user_data[IN] - Optional user data bound into the generated report.
 * @param user_data_size[IN] - Size of the buffer pointed to by p_user_data (in bytes).
 * @param p_verification_result_token_buffer_size[OUT] - Receives the size of the
 *        produced token, in bytes.
 * @param p_verification_result_token[OUT] - Receives the produced token. Allocated
 *        by the callee.
 * @param root_pub_key[IN] - Required. Root public key the quote's PCK chain must
 *        chain up to; passed straight through to QvlCore.
 * @param root_pub_key_size[IN] - Size of root_pub_key in bytes.
 *
 * @pre  If FIPS compliance is required, the OpenSSL FIPS provider must already be
 *       loaded and self-tested in the default library context - QvlToken does not
 *       initialise it.
 * @note In the SGX enclave build the qve.cpp ECALL wrappers satisfy this via
 *       SGXSSL_init(); a standalone QvlToken consumer must arrange it itself.
 *
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 *      - SGX_QL_ERROR_OUT_OF_MEMORY
 *      - SGX_QL_UNABLE_TO_GENERATE_REPORT
 *      - SGX_QL_ERROR_UNEXPECTED
 */
quote3_error_t qvl_token_verify_quote_qvt(
    const uint8_t *p_quote,
    uint32_t quote_size,
    time_t current_time,
    const sgx_ql_qve_collateral_t *p_quote_collateral,
    const uint8_t *p_user_data,
    uint32_t user_data_size,
    uint32_t *p_verification_result_token_buffer_size,
    uint8_t **p_verification_result_token,
    const uint8_t *root_pub_key,
    uint32_t root_pub_key_size);

#if defined(__cplusplus)
} //extern "C"
#endif

#endif //_QVL_TOKEN_H_
