/*
 * Copyright (C) 2011-2026 Intel Corporation. All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *   * Redistributions of source code must retain the above copyright
 *     notice, this list of conditions and the following disclaimer.
 *   * Redistributions in binary form must reproduce the above copyright
 *     notice, this list of conditions and the following disclaimer in
 *     the documentation and/or other materials provided with the
 *     distribution.
 *   * Neither the name of Intel Corporation nor the names of its
 *     contributors may be used to endorse or promote products derived
 *     from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 */
/**
 * File: sgx_dcap_quoteverify.h
 *
 * Description: Definitions and prototypes for Intel(R) SGX/TDX DCAP Quote Verification Library
 *
 */

#ifndef _SGX_DCAP_QV_H_
#define _SGX_DCAP_QV_H_

#include <sgx_qve_header.h>
#include <sgx_ql_quote.h>
#include <sgx_quote_4.h>

#if defined(__cplusplus)
extern "C" {
#endif

/**
 * Attestation backend environment. Selects which Intel root public key a quote's
 * PCK certificate chain is required to chain up to. Only the quote verification
 * library consumes this, so it is defined here rather than in the SGX SDK.
 *
 * This selects the trust anchor and nothing else, deliberately: the anchor is a
 * per-call security decision, whereas the PCCS endpoint is process-global deployment
 * configuration (QcnlConfig is a singleton read from sgx_default_qcnl.conf, reached
 * through a QPL that is dlopen'd by name and may be a third-party implementation).
 * Having the environment redirect collateral too would push a per-call parameter
 * through the QPL ABI onto every QPL implementer.
 *
 * Pairing a non-live environment with matching collateral is therefore the caller's
 * job - pass p_quote_collateral explicitly, or point the process at the matching
 * PCCS. Getting that wrong fails closed: collateral from the wrong backend will not
 * chain to the selected anchor, which is a functional error, not a security one.
 *
 * The low-level QVL has its own equivalent, ll_qvl_attestation_env_t. That one sits
 * below this header and is deliberately a separate type; to_ll_qvl_env() in
 * tee_qv_class.cpp maps this enum onto it.
 */
typedef enum _tee_attestation_env_t
{
	TEE_ATT_ENV_LIV = 0,  ///< LIV PCS service environment
	TEE_ATT_ENV_SBX = 1,  ///< SBX PCS environment
	TEE_ATT_ENV_VAL = 2   ///< VAL PCS environment
} tee_attestation_env_t;
/**
 * When the Quoting Verification Library is linked to a process, it needs to know the proper enclave loading policy.
 * The library may be linked with a long lived process, such as a service, where it can load the enclaves and leave
 * them loaded (persistent). This better ensures that the enclaves will be available upon quote requests and not subject
 * to EPC limitations if loaded on demand. However, if the QVL is linked with an application process, there may be many
 * applications with the QVL and a better utilization of EPC is to load and unloaded the quote verification enclaves on
 * demand (ephemeral).  The library will be shipped with a default policy of loading enclaves and leaving
 * them loaded until the library is unloaded (PERSISTENT). If the policy is set to EPHEMERAL, then the QvE will
 * be loaded and unloaded on-demand.
 * Supported policies:
 *  SGX_QL_EPHEMERAL - Default policy. QvE is initialized and terminated on every quote verification function call.
 *  SGX_QL_PERSISTENT - All the threads will share single QvE instance, and QvE is initialized on first use and reused until process ends.
 *  SGX_QL_EPHEMERAL_QVE_MULTI_THREAD - QvE is loaded per thread and be unloaded before function exit.
 *  SGX_QL_PERSISTENT_QVE_MULTI_THREAD - QvE is loaded per thread and only be unloaded before thread exit.
 *
 * NOTE: QvE load policy should be only set once in one process, otherwise, this function will return error SGX_QL_UNSUPPORTED_LOADING_POLICY.
 *
 * @param policy Sets the requested enclave loading policy to either SGX_QL_PERSISTENT, SGX_QL_EPHEMERAL or SGX_QL_DEFAULT.
 *
 * @return SGX_QL_SUCCESS Successfully set the enclave loading policy for the quoting library's enclaves.
 * @return SGX_QL_UNSUPPORTED_LOADING_POLICY The selected policy is not supported or it has been set once.
 *
 **/
quote3_error_t sgx_qv_set_enclave_load_policy(sgx_ql_request_policy_t policy);


/**
 * Get supplemental data required size.
 * @param p_data_size[OUT] - Pointer to hold the size of the buffer in bytes required to contain all of the supplemental data.
 *
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 *      - SGX_QL_ERROR_QVL_QVE_MISMATCH
 *      - SGX_QL_ENCLAVE_LOAD_ERROR
 **/
quote3_error_t sgx_qv_get_quote_supplemental_data_size(uint32_t *p_data_size);


/**
 * Perform ECDSA quote verification.
 *
 * @param p_quote[IN] - Pointer to SGX Quote.
 * @param quote_size[IN] - Size of the buffer pointed to by p_quote (in bytes).
 * @param p_quote_collateral[IN] - This is a pointer to the Quote Certification Collateral provided by the caller.
 * @param expiration_check_date[IN] - This is the date that the QvE will use to determine if any of the inputted collateral have expired.
 * @param p_collateral_expiration_status[OUT] - Address of the outputted expiration status.  This input must not be NULL.
 * @param p_quote_verification_result[OUT] - Address of the outputted quote verification result.
 * @param p_qve_report_info[IN/OUT] - This parameter can be used in 2 ways.
 *        If p_qve_report_info is NOT NULL, the API will use Intel QvE to perform quote verification, and QvE will generate a report using the target_info in sgx_ql_qe_report_info_t structure.
 *        if p_qve_report_info is NULL, the API will use QVL library to perform quote verification, note that the results can not be cryptographically authenticated in this mode.
 * @param supplemental_data_size[IN] - Size of the buffer pointed to by p_quote (in bytes).
 * @param p_supplemental_data[OUT] - The parameter is optional.  If it is NULL, supplemental_data_size must be 0.
 *
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 *      - SGX_QL_QUOTE_FORMAT_UNSUPPORTED
 *      - SGX_QL_QUOTE_CERTIFICATION_DATA_UNSUPPORTED
 *      - SGX_QL_UNABLE_TO_GENERATE_REPORT
 *      - SGX_QL_CRL_UNSUPPORTED_FORMAT
 *      - SGX_QL_ERROR_UNEXPECTED
 **/
quote3_error_t sgx_qv_verify_quote(
    const uint8_t *p_quote,
    uint32_t quote_size,
    const sgx_ql_qve_collateral_t *p_quote_collateral,
    const time_t expiration_check_date,
    uint32_t *p_collateral_expiration_status,
    sgx_ql_qv_result_t *p_quote_verification_result,
    sgx_ql_qe_report_info_t *p_qve_report_info,
    uint32_t supplemental_data_size,
    uint8_t *p_supplemental_data);


/**
 * Call quote provider library to get QvE identity.
 *
 * @param pp_qveid[OUT] - Pointer to the pointer of QvE identity
 * @param p_qveid_size[OUT] -  Pointer to the size of QvE identity
 * @param pp_qveid_issue_chain[OUT] - Pointer to the pointer QvE identity certificate chain
 * @param p_qveid_issue_chain_size[OUT] - Pointer to the QvE identity certificate chain size
 * @param pp_root_ca_crl[OUT] - Pointer to the pointer of Intel Root CA CRL
 * @param p_root_ca_crl_size[OUT] - Pointer to the Intel Root CA CRL size
 *
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 *      - SGX_QL_NO_QVE_IDENTITY_DATA
 *      - SGX_QL_ERROR_OUT_OF_MEMORY
 *      - SGX_QL_NETWORK_ERROR
 *      - SGX_QL_MESSAGE_ERROR
 *      - SGX_QL_ERROR_UNEXPECTED
 **/
quote3_error_t sgx_qv_get_qve_identity(
        uint8_t **pp_qveid,
        uint32_t *p_qveid_size,
        uint8_t **pp_qveid_issue_chain,
        uint32_t *p_qveid_issue_chain_size,
        uint8_t **pp_root_ca_crl,
        uint16_t *p_root_ca_crl_size);

/**
 * Call quote provider library to free the p_qve_id, p_qveid_issuer_chain buffer and p_root_ca_crl allocated by sgx_qv_get_qve_identity
 **/
quote3_error_t sgx_qv_free_qve_identity(uint8_t *p_qveid,
                                        uint8_t *p_qveid_issue_chain,
                                        uint8_t *p_root_ca_crl);


#ifndef _MSC_VER
typedef enum
{
    SGX_QV_QVE_PATH,
    SGX_QV_QPL_PATH
} sgx_qv_path_type_t;

quote3_error_t sgx_qv_set_path(sgx_qv_path_type_t path_type,
                                   const char *p_path);

/**
 * Perform ECDSA quote verification and get quote verification result token.
 *
 * @param p_quote[IN] - Pointer to SGX or TDX Quote.
 * @param quote_size[IN] - Size of the buffer pointed to by p_quote (in bytes).
 * @param p_quote_collateral[IN] - The parameter is optional. This is a pointer to the Quote Certification Collateral provided by the caller.
 * @param p_qve_report_info[IN/OUT] - This parameter can be used in 2 ways.
 *        If p_qve_report_info is NOT NULL, the API will use Intel QvE to perform quote verification, and QvE will generate a report using the target_info in sgx_ql_qe_report_info_t structure.
 *        if p_qve_report_info is NULL, the API will use QVL library to perform quote verification, note that the results can not be cryptographically authenticated in this mode.
 * @param p_user_data[IN] - If not NULL, this points to a buffer holding a null-terminated string for user data. The hash of this string will be verified to match the application enclave SGX reportData held in the input quote. Upon successful verification, the user data will be converted back into JSON format and included in the output VR JWT (instead of the reportData itself). 
 *         The user data must be less than or equal to 128 bytes in size. 
 *         This API only supports the SHA384 hashing algorithm, which means the SGX reportData in the quote must be SHA384 hashed. 
 * @param p_verification_result_token_buffer_size[OUT] - Size of the buffer pointed to by verification_result_token (in bytes).
 * @param p_verification_result_token[OUT] - Pointer to the verification_result_token.
 *
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 *      - SGX_QL_QUOTE_FORMAT_UNSUPPORTED
 *      - SGX_QL_QUOTE_CERTIFICATION_DATA_UNSUPPORTED
 *      - SGX_QL_UNABLE_TO_GENERATE_REPORT
 *      - SGX_QL_CRL_UNSUPPORTED_FORMAT
 *      - SGX_QL_ERROR_UNEXPECTED
 **/
quote3_error_t  tee_verify_quote_qvt(
    const uint8_t *p_quote,
    uint32_t quote_size,
    const sgx_ql_qve_collateral_t *p_quote_collateral,
    sgx_ql_qe_report_info_t *p_qve_report_info,
    const uint8_t *p_user_data,
    uint32_t *p_verification_result_token_buffer_size,
    uint8_t **p_verification_result_token);

/**
 * Same as `tee_verify_quote_qvt`, but the attestation backend environment is chosen
 * by the caller. `tee_verify_quote_qvt` is this with att_env == TEE_ATT_ENV_LIV.
 *
 * @param collateral_size[IN] - Size of the buffer pointed to by p_quote_collateral (in bytes).
 * @param att_env[IN] - Attestation backend environment, selecting the root public key
 *        the quote's PCK certificate chain must chain up to.
 *        Only TEE_ATT_ENV_LIV is available when p_qve_report_info is not NULL: the
 *        QvE has the live root compiled in, so any other value returns
 *        SGX_QL_ERROR_INVALID_PARAMETER.
 *
 * @note Selecting a non-live environment changes the trust anchor only. It does NOT
 *       redirect collateral retrieval: when p_quote_collateral is NULL the collateral
 *       still comes from the PCCS configured for the process, so a non-live
 *       environment is expected to be paired with caller-supplied collateral.
 *
 * @return Same status codes as `tee_verify_quote_qvt`.
 **/
quote3_error_t  tee_verify_quote_qvt_env(
    const uint8_t *p_quote,
    uint32_t quote_size,
    const uint8_t *p_quote_collateral,
    uint32_t collateral_size,
    sgx_ql_qe_report_info_t *p_qve_report_info,
    const uint8_t *p_user_data,
    uint32_t *p_verification_result_token_buffer_size,
    uint8_t **p_verification_result_token,
    tee_attestation_env_t att_env);

/**
 * Free quote verification result token buffer, which returned by `tee_verify_quote_qvt`
 *
 * @param p_verification_result_token[IN] - Pointer to verification result token
 * @param p_verification_result_token_buffer_size[IN] - Pointer to verification result token size
 *
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 **/
quote3_error_t tee_free_verify_quote_qvt(
    uint8_t *p_verification_result_token,
    uint32_t *p_verification_result_token_buffer_size);
#endif


/**
 * Get TDX supplemental data required size.
 * @param p_data_size[OUT] - Pointer to hold the size of the buffer in bytes required to contain all of the supplemental data.
 *
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 *      - SGX_QL_ERROR_QVL_QVE_MISMATCH
 *      - SGX_QL_ENCLAVE_LOAD_ERROR
 **/
quote3_error_t tdx_qv_get_quote_supplemental_data_size(uint32_t *p_data_size);


/**
 * Perform TDX ECDSA quote verification.
 *
 * @param p_quote[IN] - Pointer to TDX Quote.
 * @param quote_size[IN] - Size of the buffer pointed to by p_quote (in bytes).
 * @param p_quote_collateral[IN] - This is a pointer to the Quote Certification Collateral provided by the caller.
 * @param expiration_check_date[IN] - This is the date that the QvE will use to determine if any of the inputted collateral have expired.
 * @param p_collateral_expiration_status[OUT] - Address of the outputted expiration status.  This input must not be NULL.
 * @param p_quote_verification_result[OUT] - Address of the outputted quote verification result.
 * @param p_qve_report_info[IN/OUT] - This parameter can be used in 2 ways.
 *        If p_qve_report_info is NOT NULL, the API will use Intel QvE to perform quote verification, and QvE will generate a report using the target_info in sgx_ql_qe_report_info_t structure.
 *        if p_qve_report_info is NULL, the API will use QVL library to perform quote verification, note that the results can not be cryptographically authenticated in this mode.
 * @param supplemental_data_size[IN] - Size of the buffer pointed to by p_quote (in bytes).
 * @param p_supplemental_data[OUT] - The parameter is optional.  If it is NULL, supplemental_data_size must be 0.
 *
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 *      - SGX_QL_QUOTE_FORMAT_UNSUPPORTED
 *      - SGX_QL_QUOTE_CERTIFICATION_DATA_UNSUPPORTED
 *      - SGX_QL_UNABLE_TO_GENERATE_REPORT
 *      - SGX_QL_CRL_UNSUPPORTED_FORMAT
 *      - SGX_QL_ERROR_UNEXPECTED
 **/
quote3_error_t tdx_qv_verify_quote(
    const uint8_t *p_quote,
    uint32_t quote_size,
    const tdx_ql_qv_collateral_t *p_quote_collateral,
    const time_t expiration_check_date,
    uint32_t *p_collateral_expiration_status,
    sgx_ql_qv_result_t *p_quote_verification_result,
    sgx_ql_qe_report_info_t *p_qve_report_info,
    uint32_t supplemental_data_size,
    uint8_t *p_supplemental_data);


/**
 * Get quote verification collateral.
 *
 * @param p_quote[IN] - Pointer to TDX/SGX Quote.
 * @param quote_size[IN] - Size of the buffer pointed to by p_quote (in bytes).
 * @param p_quote_collateral[OUT] - This is a pointer to the Quote Certification Collateral retrieved based on Quote
 * @param p_collateral_size[OUT] - This is the sizeof collateral including the size of nested fileds
 *
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 *      - SGX_QL_PLATFORM_LIB_UNAVAILABLE
 *      - SGX_QL_PCK_CERT_CHAIN_ERROR
 *      - SGX_QL_PCK_CERT_UNSUPPORTED_FORMAT
 *      - SGX_QL_QUOTE_FORMAT_UNSUPPORTED
 *      - SGX_QL_OUT_OF_MEMORY
 *      - SGX_QL_NO_QUOTE_COLLATERAL_DATA
 *      - SGX_QL_ERROR_UNEXPECTED
 **/
quote3_error_t tee_qv_get_collateral(
    const uint8_t *p_quote,
    uint32_t quote_size,
    uint8_t **pp_quote_collateral,
    uint32_t *p_collateral_size);


/**
 * Free quote verification collateral buffer, which returned by `tee_qv_get_collateral`
 *
 * @param p_quote_collateral[IN] - Pointer to collateral
 *
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 *      - SGX_QL_QUOTE_FORMAT_UNSUPPORTED
 **/
quote3_error_t tee_qv_free_collateral(uint8_t *p_quote_collateral);


/**
 * Get supplemental data latest version and required size, support both SGX and TDX
 *
 * @param p_quote[IN] - Pointer to SGX or TDX Quote.
 * @param quote_size[IN] - Size of the buffer pointed to by p_quote (in bytes).
 * @param p_version[OUT] - Optional. Pointer to hold latest version of the supplemental data.
 * @param p_data_size[OUT] - Optional. Pointer to hold the size of the buffer in bytes required to contain all of the supplemental data.
 **/
quote3_error_t tee_get_supplemental_data_version_and_size(
    const uint8_t *p_quote,
    uint32_t quote_size,
    uint32_t *p_version,
    uint32_t *p_data_size);


/**
 * Perform quote verification for SGX and TDX
 * This API works the same as the old one, but takes a new parameter to describe the supplemental data (p_supp_data_descriptor)
 *
 * @param p_quote[IN] - Pointer to SGX or TDX Quote.
 * @param quote_size[IN] - Size of the buffer pointed to by p_quote (in bytes).
 * @param p_quote_collateral[IN] - This is a pointer to the Quote Certification Collateral provided by the caller.
 * @param expiration_check_date[IN] - This is the date that the QvE will use to determine if any of the inputted collateral have expired.
 * @param p_collateral_expiration_status[OUT] - Address of the outputted expiration status.  This input must not be NULL.
 * @param p_quote_verification_result[OUT] - Address of the outputted quote verification result.
 * @param p_qve_report_info[IN/OUT] - This parameter can be used in 2 ways.
 *        If p_qve_report_info is NOT NULL, the API will use Intel QvE to perform quote verification, and QvE will generate a report using the target_info in sgx_ql_qe_report_info_t structure.
 *        if p_qve_report_info is NULL, the API will use QVL library to perform quote verification, not that the results can not be cryptographically authenticated in this mode.
 * @param p_supp_datal_descriptor[IN/OUT] - Pointer to tee_supp_data_descriptor_t structure
 *        You can specify the major version of supplemental data by setting p_supp_datal_descriptor->major_version
 *        If p_supp_datal_descriptor == NULL, no supplemental data is returned
 *        If p_supp_datal_descriptor->major_version == 0, then return the latest version of the sgx_ql_qv_supplemental_t structure
 *        If p_supp_datal_descriptor <= latest supported version, return the latest minor version associated with that major version
 *        If p_supp_datal_descriptor > latest supported version, return an error SGX_QL_SUPPLEMENTAL_DATA_VERSION_NOT_SUPPORTED
 *
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 *      - SGX_QL_QUOTE_FORMAT_UNSUPPORTED
 *      - SGX_QL_QUOTE_CERTIFICATION_DATA_UNSUPPORTED
 *      - SGX_QL_UNABLE_TO_GENERATE_REPORT
 *      - SGX_QL_CRL_UNSUPPORTED_FORMAT
 *      - SGX_QL_SUPPLEMENTAL_DATA_VERSION_NOT_SUPPORTED
 *      - SGX_QL_ERROR_UNEXPECTED
 **/
quote3_error_t tee_verify_quote(
    const uint8_t *p_quote,
    uint32_t quote_size,
    const uint8_t *p_quote_collateral,
    const time_t expiration_check_date,
    uint32_t *p_collateral_expiration_status,
    sgx_ql_qv_result_t *p_quote_verification_result,
    sgx_ql_qe_report_info_t *p_qve_report_info,
    tee_supp_data_descriptor_t *p_supp_data_descriptor);

/**
 * Same as `tee_verify_quote`, but the attestation backend environment is chosen by
 * the caller. `tee_verify_quote` is this with att_env == TEE_ATT_ENV_LIV.
 *
 * @param collateral_size[IN] - Size of the buffer pointed to by p_quote_collateral (in bytes).
 * @param att_env[IN] - Attestation backend environment, selecting the root public key
 *        the quote's PCK certificate chain must chain up to.
 *        Only TEE_ATT_ENV_LIV is available when p_qve_report_info is not NULL: the
 *        QvE has the live root compiled in, so any other value returns
 *        SGX_QL_ERROR_INVALID_PARAMETER.
 *
 * @note Selecting a non-live environment changes the trust anchor only. It does NOT
 *       redirect collateral retrieval: when p_quote_collateral is NULL the collateral
 *       still comes from the PCCS configured for the process, so a non-live
 *       environment is expected to be paired with caller-supplied collateral.
 *
 * @return Same status codes as `tee_verify_quote`.
 **/
quote3_error_t tee_verify_quote_env(
    const uint8_t *p_quote,
    uint32_t quote_size,
    const uint8_t *p_quote_collateral,
    uint32_t collateral_size,
    const time_t expiration_check_date,
    uint32_t *p_collateral_expiration_status,
    sgx_ql_qv_result_t *p_quote_verification_result,
    sgx_ql_qe_report_info_t *p_qve_report_info,
    tee_supp_data_descriptor_t *p_supp_data_descriptor,
    tee_attestation_env_t att_env);

/**
 * Extrace FMSPC from a given quote 
 * @param p_quote[IN] - Pointer to a quote buffer.
 * @param quote_size[IN] - Size of input quote buffer.
 * @param p_fmspc_from_quote[IN/OUT] - Pointer to a buffer to write fmspc to.
 * @param fmspc_from_quote_size[IN] - Size of fmspc buffer.
 * 
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 *      - SGX_QL_ERROR_UNEXPECTED
 *      - SGX_QL_PCK_CERT_CHAIN_ERROR
 *      - SGX_QL_QUOTE_CERTIFICATION_DATA_UNSUPPORTED
 */
quote3_error_t tee_get_fmspc_from_quote(const uint8_t* p_quote, uint32_t quote_size,
    uint8_t* p_fmspc_from_quote, uint32_t fmspc_from_quote_size);

/**
 * tee_tcb_level_type_t is an enumeration to specify the TCB level type
 */
typedef enum _tee_tcb_level_type_t {
    TD_TCB_LEVEL = 0,
    TD_SGX_ATTESTATION_TCB_LEVEL,
    TD_DICE_ATTESTATION_TCB_LEVEL
} tee_tcb_level_type_t;

#ifndef MODEL_SIZE
#define MODEL_SIZE 25 // model size string is 24 + 1 byte for null
#endif
typedef uint8_t tee_fmspc_t[MODEL_SIZE];

/**
 * tee_platform_tcb_info_t is a structure to specify the platform TCB information
 */
typedef struct _tee_platform_tcb_info_t
{
    tee_tcb_level_type_t type;
    tee_fmspc_t model;
    tee_cpu_svn_t platform_cpusvn;
    tee_tcb_svn_t platform_tdx_tcb_svn;
    sgx_isv_svn_t sgx_pce_svn; // 0’ed in case type != TD_SGX_ATTESTATION_TCB_LEVEL
    sgx_isv_svn_t sgx_tdqe_svn; // 0’ed in case type != TD_SGX_ATTESTATION_TCB_LEVEL
} tee_platform_tcb_info_t;

/**
 * tee_evaluate_tcb is a new API to evaluate TCB status for both SGX and TDX
 *
 * @param p_platform_tcb_info [IN] - Pointer to tee_platform_tcb_info_t structure
 * @param p_tcb_level_collateral [IN] - Pointer to sgx_ql_qve_collateral_t structure
 * @param p_environment [IN, OPTIONAL] - PCS service environment; NULL means TEE_ATT_ENV_LIV
 * @param expiration_check_date [IN] - Date to check for expiration
 * @param p_collateral_expiration_status [OUT] - Pointer to collateral expiration status
 * @param p_tcb_date [OUT] - Pointer to TCB date
 * @param p_tcb_status [OUT] - Pointer to TCB status
 * @param advisory_id_list [OUT] - Pointer to advisory ID list
 * @return Status code of the operation, one of:
 *      - TEE_SUCCESS
 *      - TEE_ERROR_INVALID_PARAMETER
 *      - TEE_ERROR_UNEXPECTED
 *      - TEE_ERROR_PCK_CERT_CHAIN_ERROR
 *      - TEE_ERROR_QUOTE_CERTIFICATION_DATA_UNSUPPORTED
 */
quote3_error_t tee_evaluate_tcb (
    const tee_platform_tcb_info_t *p_platform_tcb_info,
    const uint8_t *p_tcb_level_collateral,
    const tee_attestation_env_t *p_environment,
    const time_t expiration_check_date,
    uint32_t *p_collateral_expiration_status,
    sgx_ql_qv_result_t *p_tcb_status,
    time_t *p_tcb_date,
    char advisory_id_list[MAX_SA_LIST_SIZE]);

#if defined(__cplusplus)
}
#endif

#endif /* !_SGX_DCAP_QV_H_*/
