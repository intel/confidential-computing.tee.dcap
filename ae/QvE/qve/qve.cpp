/*
 * Copyright(c) 2011-2026 Intel Corporation
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/*
 * QvE ECALL glue: maps the ECALL names declared by qve.edl onto the canonical
 * QvlCore and QvlToken entrypoints, and owns everything that touches the
 * enclave boundary.
 *
 * Service TD attestation has its own glue in servtd_qve.cpp; the two are never
 * compiled together.
 */

// The QVT pathway exists on Linux only: qvl_token.cpp is guarded the same way and
// qve.edl gates the ECALL behind #ifdef __GNUC__.
#ifndef _MSC_VER
#define QVE_HAS_QVT_SUPPORT 1
#endif

#ifndef SGX_TRUSTED
#error "qve.cpp is the QvE ECALL glue and builds only into the enclave."
#endif

#include "qve_t.h"
#include <mbusafecrt.h>
#include <sgx_tcrypto.h>
#include <sgx_trts.h>
#include <sgx_utils.h>

#include <cstdint>
#include <cstring>
#include <sgx_qve_header.h>
#include "sgx_qve_def.h"

#include "qvl_core/qvl_core.h"
#ifdef QVE_HAS_QVT_SUPPORT
#include "qvl_token/qvl_token.h"
#endif

// ECALL entrypoints declared by qve.edl. Bodies live in QvlCore/QvlToken; these
// only map the ECALL names onto the canonical QVL ones.
quote3_error_t get_fmspc_ca_from_quote(const uint8_t* p_quote, uint32_t quote_size,
    unsigned char* p_fmsp_from_quote, uint32_t fmsp_from_quote_size,
    unsigned char* p_ca_from_quote, uint32_t ca_from_quote_size) {
    return qvl_get_fmspc_ca_from_quote(p_quote, quote_size,
        p_fmsp_from_quote, fmsp_from_quote_size,
        p_ca_from_quote, ca_from_quote_size);
}

quote3_error_t sgx_qve_get_quote_supplemental_data_size(
    uint32_t *p_data_size) {
    return sgx_qvl_get_quote_supplemental_data_size(p_data_size);
}

quote3_error_t sgx_qve_get_quote_supplemental_data_version(
    uint32_t *p_version) {
    return sgx_qvl_get_quote_supplemental_data_version(p_version);
}

quote3_error_t sgx_qve_verify_quote(
    const uint8_t *p_quote,
    uint32_t quote_size,
    const struct _sgx_ql_qve_collateral_t *p_quote_collateral,
    const time_t expiration_check_date,
    uint32_t *p_collateral_expiration_status,
    sgx_ql_qv_result_t *p_quote_verification_result,
    sgx_ql_qe_report_info_t *p_qve_report_info,
    uint32_t supplemental_data_size,
    uint8_t *p_supplemental_data) {
    return sgx_qvl_verify_quote(p_quote, quote_size, p_quote_collateral,
        expiration_check_date, p_collateral_expiration_status,
        p_quote_verification_result, p_qve_report_info,
        supplemental_data_size, p_supplemental_data);
}

#ifdef QVE_HAS_QVT_SUPPORT
/**
 * Generate enclave report with:
 * SHA384([jwt] || 32 - 0x00s)
 *
 * @param p_token[IN] - Pointer to a tee JWT token.
 * @param token_size[IN] - Size of the buffer pointed to by p_token (in bytes).
 * @param p_qve_report_info[IN/OUT] - QvE will generate a report using the target_info provided in the sgx_ql_qe_report_info_t structure, and store it in qe_report.
 *
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 *      - SGX_QL_UNABLE_TO_GENERATE_REPORT
 **/
static quote3_error_t sgx_qve_token_generate_report(
    const uint8_t *p_token,
    uint32_t token_size,
    sgx_ql_qe_report_info_t *p_qve_report_info)
{

    //validate parameters
    //
    if (p_token == NULL ||
        token_size == 0) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }

    sgx_status_t sgx_status = SGX_ERROR_UNEXPECTED;
    quote3_error_t ret = SGX_QL_UNABLE_TO_GENERATE_REPORT;
    sgx_sha_state_handle_t sha_handle = NULL;
    sgx_report_data_t report_data = { 0 };


    do {
        //Create QvE report
        //
        //report_data =  SHA384([jwt] || 32 - 0x00s)
        //
        sgx_status = sgx_sha384_init(&sha_handle);
        SGX_ERR_BREAK(sgx_status);

        //jwt token
        //
        sgx_status = sgx_sha384_update((p_token), token_size, sha_handle);
        SGX_ERR_BREAK(sgx_status);

        //get the hashed report_data
        //
        sgx_status = sgx_sha384_get_hash(sha_handle, reinterpret_cast<sgx_sha384_hash_t *>(&report_data));
        SGX_ERR_BREAK(sgx_status);

        //create QVE report with report_data embedded
        //
        sgx_status = sgx_create_report(&(p_qve_report_info->app_enclave_target_info), &report_data, &(p_qve_report_info->qe_report));
        SGX_ERR_BREAK(sgx_status);

        ret = SGX_QL_SUCCESS;
    } while (0);

    //clear data in report_data (it's a local variable, no need for free).
    //
    memset_s(&report_data, sizeof(sgx_report_data_t), 0, sizeof(sgx_report_data_t));
    if (sha_handle != NULL) {
        sgx_sha384_close(sha_handle);
    }
    return ret;
}

quote3_error_t  tee_qve_verify_quote_qvt(
    const uint8_t *p_quote,
    uint32_t quote_size,
    time_t current_time,
    const sgx_ql_qve_collateral_t *p_quote_collateral,
    sgx_ql_qe_report_info_t *p_qve_report_info,
    const uint8_t *p_user_data,
    uint32_t user_data_size,
    uint32_t *p_verification_result_token_buffer_size,
    uint8_t **p_verification_result_token) {

    // QvlToken returns the token in enclave memory; this wrapper owns copying it
    // out to the host and freeing the enclave copy.
    uint8_t *tmp_result_token = NULL;

    // Checked here, not left to QvlToken: this wrapper dereferences both
    // out-params below whatever QvlToken returns.
    if (p_verification_result_token_buffer_size == NULL ||
        p_verification_result_token == NULL) {
        return TEE_ERROR_INVALID_PARAMETER;
    }

    quote3_error_t dcap_ret = tee_qvl_verify_quote_qvt(p_quote, quote_size, current_time,
        p_quote_collateral, p_qve_report_info, p_user_data, user_data_size,
        p_verification_result_token_buffer_size, &tmp_result_token);

    // Snapshot to a local EPC variable to prevent TOCTOU on the host-provided pointer.
    uint32_t token_buf_size = *p_verification_result_token_buffer_size;

    if (p_qve_report_info != NULL && dcap_ret == TEE_SUCCESS) {

        quote3_error_t generate_report_ret = TEE_ERROR_INVALID_PARAMETER;
        //clear original data
        memset_s(&(p_qve_report_info->qe_report), sizeof(p_qve_report_info->qe_report), 0, sizeof(p_qve_report_info->qe_report));
        //generate a report with the verification result and input collaterals
        //
        generate_report_ret = sgx_qve_token_generate_report(
            (const uint8_t *)tmp_result_token,
            token_buf_size,
            p_qve_report_info);
        if (generate_report_ret != TEE_SUCCESS) {
            dcap_ret = generate_report_ret;
            memset_s(&(p_qve_report_info->qe_report), sizeof(p_qve_report_info->qe_report), 0, sizeof(p_qve_report_info->qe_report));
        }
    }

    if(dcap_ret == TEE_SUCCESS){
        // Give the output a known value up front: every error return below leaves
        // it as it is, and a failed OCALL may never write it.
        *p_verification_result_token = NULL;

        // The buffer is one byte longer than the token, so UINT32_MAX is the one
        // size that cannot be expressed. Rejecting it keeps the arithmetic below
        // in uint32_t, which fits size_t on every target.
        if (token_buf_size == UINT32_MAX) {
            *p_verification_result_token_buffer_size = 0;
            free(tmp_result_token);
            return TEE_ERROR_UNEXPECTED;
        }
        const uint32_t token_alloc_size = token_buf_size + 1;

        sgx_status_t sgx_ret = ocall_qvt_token_malloc(token_alloc_size,
                                                      p_verification_result_token);
        if (sgx_ret != SGX_SUCCESS) {
            *p_verification_result_token = NULL;
            *p_verification_result_token_buffer_size = 0;
            free(tmp_result_token);
            return (sgx_ret == SGX_ERROR_OUT_OF_MEMORY) ? TEE_ERROR_OUT_OF_MEMORY
                                                        : TEE_ERROR_UNEXPECTED;
        }
        if (*p_verification_result_token != NULL) {
            // Verify the host did not return an in-enclave pointer.
            if (!sgx_is_outside_enclave(*p_verification_result_token,
                                        token_alloc_size)) {
                *p_verification_result_token = NULL;
                *p_verification_result_token_buffer_size = 0;
                free(tmp_result_token);
                return TEE_ERROR_UNEXPECTED;
            }
            memcpy(*p_verification_result_token, tmp_result_token, token_buf_size);
            // The extra byte is the terminator the allocation reserved. QAE runs
            // strlen() over this token, so do not leave it to the host to zero.
            (*p_verification_result_token)[token_buf_size] = '\0';
        }
        else{
            *p_verification_result_token_buffer_size = 0;
            free(tmp_result_token);
            return TEE_ERROR_OUT_OF_MEMORY;
        }
    }
    free(tmp_result_token);

    return dcap_ret;
}
#endif //QVE_HAS_QVT_SUPPORT
