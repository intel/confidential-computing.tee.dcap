/*
 * Copyright(c) 2011-2026 Intel Corporation
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/**
 * @file qvl_core.h
 * @brief QvlCore: the quote verification API, without the attestation token pathway.
 *
 * These entrypoints are shared by the QvE enclave, the untrusted DCAP quote
 * verification library and the Service TD attestation build. The attestation
 * token pathway layered on top of them is declared in qvl_token.h.
 *
 * Every declaration here has C linkage and the header uses no C++ constructs, so
 * it can be included from C and C++ translation units alike.
 */

#ifndef _QVL_CORE_H_
#define _QVL_CORE_H_

#include <stdint.h>

// Both come from the SGX SDK and, despite the names, carry no QvE API: they define
// the common attestation types used below - quote3_error_t, sgx_ql_qv_result_t,
// sgx_ql_qe_report_info_t, _sgx_ql_qve_collateral_t and the supplemental data
// structures. Sourcing these from the SDK is a dependency QVL should eventually
// shed; see the layering work for the intended end state.
#include <sgx_qve_header.h>
#include <sgx_ql_quote.h>
#include "SgxEcdsaAttestation/QuoteVerification.h"

#if defined(__cplusplus)
extern "C" {
#endif

/**
 * Perform quote verification.
 *
 * @param p_quote[IN] - Pointer to an SGX or TDX Quote.
 * @param quote_size[IN] - Size of the buffer pointed to by p_quote (in bytes).
 * @param p_quote_collateral[IN] - Quote Certification Collateral provided by the caller.
 * @param expiration_check_date[IN] - Date used to determine whether any of the
 *        supplied collateral has expired.
 * @param p_collateral_expiration_status[OUT] - Outputted expiration status. Must not be NULL.
 * @param p_quote_verification_result[OUT] - Outputted quote verification result.
 * @param supplemental_data_size[IN] - Size of the buffer pointed to by
 *        p_supplemental_data (in bytes).
 * @param p_supplemental_data[IN/OUT] - Optional. If NULL, supplemental_data_size
 *        must be 0.
 * @param root_pub_key[IN] - Required. The root public key that must sit at the
 *        top of the quote's PCK chain, as an uncompressed NIST P-256 point
 *        (0x04 || X || Y). QvlCore pins no root of its own.
 * @param root_pub_key_size[IN] - Size of root_pub_key in bytes.
 *
 * @pre  If FIPS compliance is required, the OpenSSL FIPS provider must already be
 *       loaded and self-tested in the default library context - QvlCore does not
 *       initialise it.
 * @note In the SGX enclave build the qve.cpp ECALL wrappers satisfy this via
 *       SGXSSL_init(); a standalone QvlCore consumer must arrange it itself.
 * @note root_pub_key is the sole trust anchor of the whole verification:
 *       everything else is checked against the chain carried in the quote. A
 *       caller that lets an untrusted party choose it has verified nothing.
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
quote3_error_t qvl_core_verify_quote(
    const uint8_t *p_quote,
    uint32_t quote_size,
    const struct _sgx_ql_qve_collateral_t *p_quote_collateral,
    const time_t expiration_check_date,
    uint32_t *p_collateral_expiration_status,
    sgx_ql_qv_result_t *p_quote_verification_result,
    uint32_t supplemental_data_size,
    uint8_t *p_supplemental_data,
    const uint8_t *root_pub_key,
    uint32_t root_pub_key_size);

/**
 * Get the size of the supplemental data buffer.
 *
 * @param p_data_size[OUT] - Receives the size, in bytes, of the buffer required to
 *        hold all of the supplemental data.
 *
 * @pre  If FIPS compliance is required, the OpenSSL FIPS provider must already be
 *       loaded and self-tested in the default library context - QvlCore does not
 *       initialise it.
 * @note In the SGX enclave build the qve.cpp ECALL wrappers satisfy this via
 *       SGXSSL_init(); a standalone QvlCore consumer must arrange it itself.
 *
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 */
quote3_error_t qvl_core_get_quote_supplemental_data_size(
    uint32_t *p_data_size);

/**
 * Get the supplemental data version.
 *
 * @param p_version[OUT] - Receives the version of the supplemental data.
 *
 * @pre  If FIPS compliance is required, the OpenSSL FIPS provider must already be
 *       loaded and self-tested in the default library context - QvlCore does not
 *       initialise it.
 * @note In the SGX enclave build the qve.cpp ECALL wrappers satisfy this via
 *       SGXSSL_init(); a standalone QvlCore consumer must arrange it itself.
 *
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 */
quote3_error_t qvl_core_get_quote_supplemental_data_version(
    uint32_t *p_version);

/**
 * Extract FMSPc and CA from a quote with certification data type 5.
 *
 * @param p_quote[IN] - Pointer to a quote buffer.
 * @param quote_size[IN] - Size of the input quote buffer.
 * @param p_fmsp_from_quote[OUT] - Buffer receiving the FMSPc.
 * @param fmsp_from_quote_size[IN] - Size of the FMSPc buffer.
 * @param p_ca_from_quote[OUT] - Buffer receiving the CA.
 * @param ca_from_quote_size[IN] - Size of the CA buffer.
 *
 * @pre  If FIPS compliance is required, the OpenSSL FIPS provider must already be
 *       loaded and self-tested in the default library context - QvlCore does not
 *       initialise it.
 * @note In the SGX enclave build the qve.cpp ECALL wrappers satisfy this via
 *       SGXSSL_init(); a standalone QvlCore consumer must arrange it itself.
 *
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 *      - SGX_QL_ATT_KEY_CERT_DATA_INVALID
 *      - SGX_QL_QUOTE_CERTIFICATION_DATA_UNSUPPORTED
 *      - SGX_QL_ERROR_UNEXPECTED
 */
quote3_error_t qvl_core_get_fmspc_ca_from_quote(const uint8_t* p_quote, uint32_t quote_size,
    unsigned char* p_fmsp_from_quote, uint32_t fmsp_from_quote_size,
    unsigned char* p_ca_from_quote, uint32_t ca_from_quote_size);

/**
 * Convert an initTeeFmspc from quote to a model string.
 *
 * @param initTeeFmspc[IN] - FMSPC to convert.
 * @param initTeeFmspcSize[IN] - Size of the FMSPC buffer.
 * @param model[OUT] - Buffer receiving the model string.
 * @param modelSize[IN] - Size of the model buffer.
 *
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 */
quote3_error_t qvl_core_init_tee_fmspc_to_model_string(const uint8_t initTeeFmspc[], uint8_t initTeeFmspcSize,
                                         uint8_t model[], uint8_t modelSize);

/**
    * Map a model string to an FMSPC and environment.
    *
    * @param model[IN] - Model string to map.
    * @param environment[IN] - Environment to map.
    * @param fmspc[OUT] - Buffer receiving the mapped FMSPC.
    *
    * @return Status code of the operation, one of:
    *      - TEE_SUCCESS
    *      - TEE_ERROR_INVALID_PARAMETER
    *      - TEE_ERROR_UNEXPECTED
    */
quote3_error_t qvl_core_map_model_to_fmspc(const char* model,
                                      ll_qvl_attestation_env_t environment,
                                      char* fmspc);

/**
 * Evaluate the TCB status of a TDX platform.
 *
 * @param tcbComponents[IN] - The TCB components of the platform.
 * @param pceSvn[IN] - The PCE SVN of the platform.
 * @param qeSvn[IN] - The QE SVN of the platform.
 * @param teeTcbSvns[IN] - The TEE TCB SVNs of the platform.
 * @param tcbInfo[IN] - The TCB info JSON string.
 * @param qeIdentity[IN] - Optional. The QE identity JSON string. NULL allowed.
 * @param tcbStatus[OUT] - Receives the evaluated TCB status.
 * @param tcbDate[OUT] - Receives the date of the evaluated TCB status.
 * @param advisoryIds[OUT] - Receives a comma-separated list of advisory IDs, if any.
 *
 * @return Status code of the operation, one of:
 *      - TEE_SUCCESS
 *      - TEE_ERROR_INVALID_PARAMETER
 *      - TEE_TCBINFO_UNSUPPORTED_FORMAT
 *      - TEE_PCK_CERT_CHAIN_ERROR
 *      - TEE_ATT_KEY_CERT_DATA_INVALID
 *      - TEE_QUOTE_CERTIFICATION_DATA_UNSUPPORTED
 *      - TEE_ERROR_UNEXPECTED
 */
quote3_error_t qvl_core_tdx_evaluate_tcb(const uint8_t tcbComponents[],
                                    uint32_t pceSvn,
                                    uint16_t qeSvn,
                                    const uint8_t teeTcbSvns[],
                                    const char* tcbInfo,
                                    const char* qeIdentity,   /* optional, NULL allowed */
                                    sgx_ql_qv_result_t* tcbStatus,
                                    time_t* tcbDate,
                                    char advisoryIds[]); // comma-separated list

/**
 * Verify the provided collaterals.
 *
 * @param p_collateral[IN] - Required. Pointer to the collaterals to verify.
 * @param expiration_check_date[IN] - Date used to determine whether any of the
 *        supplied collateral has expired.
 * @param root_pub_key[IN] - Required. The root public key that must sit at the
 *        top of the collateral's issuer chain, as an uncompressed NIST P-256
 *        point (0x04 || X || Y). QvlCore pins no root of its own.
 * @param root_pub_key_size[IN] - Size of root_pub_key in bytes. Must be 65.
 * @param fmspc[IN] - Required. The FMSPC from mapping to compare against value from TCB Info value.
 * @param p_collateral_expiration_status[OUT] - Outputted expiration status. Must not be NULL.
 *
 * @note root_pub_key is the sole trust anchor of this check: everything else is
 *       verified against the chain carried in the collateral. A caller that lets
 *       an untrusted party choose it has verified nothing.
 *
 * @return Status code of the operation, one of:
 *      - TEE_SUCCESS
 *      - TEE_ERROR_INVALID_PARAMETER
 *      - TEE_ERROR_UNEXPECTED
 */
quote3_error_t qvl_core_verify_collaterals(const struct _sgx_ql_qve_collateral_t *p_collateral,
                                      const time_t expiration_check_date,
                                      const uint8_t *root_pub_key,
                                      uint32_t root_pub_key_size,
                                      const char fmspc[FMSPC_SIZE],
                                      uint32_t *p_collateral_expiration_status);

#if defined(__cplusplus)
} //extern "C"
#endif

#endif //_QVL_CORE_H_
