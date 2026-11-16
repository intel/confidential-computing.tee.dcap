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
#include <openssl/crypto.h>
#include <openssl/provider.h>
#include <sgx_qve_header.h>
#include <qvl_common_defs.h>        // From QVL
#include <qvl_intel_root_pub_key.h> // From QVL

#include <qvl_core.h>               // From QVL
#ifdef QVE_HAS_QVT_SUPPORT
#include <qvl_token.h>              // From QVL
#endif

// Defense-in-depth. True only for a buffer that is present and enclave-resident.
// Use this rather than a bare sgx_is_within_enclave() whenever the size is
// caller-controlled: it rejects size==0 up front, avoiding the
// implementation-defined size==0 range check (see ae/qae/qae.cpp).
// NUL-termination is deliberately NOT checked here: QvlCore's
// is_collateral_well_formed() does it as a contract check for every caller, and
// repeating it would scan each buffer a second time. Residency still precedes
// that scan, since the glue runs before QvlCore is entered.
#define IS_IN_ENCLAVE_POINTER(p, size) ((p) && (size) > 0 && sgx_is_within_enclave(p, size))

// TU-local helpers. Anonymous namespace rather than `static` so the
// whole set is visible in one place.
namespace {

// Loads the OpenSSL FIPS provider. Outside a FIPS build this is a no-op, which
// is why it lives here and not in QvlCore: the work it does is enclave-only
// (sgx_get_ossl_fips_sym) and only the enclave build ever defines SGXSSL_FIPS.
// Idempotent, and not thread-safe - the QvE is single threaded.
int SGXSSL_init(void)
{
    static int error_code = 1;
    if (error_code <= 0)
        return error_code;

#ifdef SGXSSL_FIPS
    static const char fips_provider_name[] = "fips";

    auto entry = sgx_get_ossl_fips_sym("OSSL_provider_init");
    if (!entry)
        return error_code = -1;

    if (!OSSL_PROVIDER_add_builtin(NULL, fips_provider_name, (OSSL_provider_init_fn*)entry))
        return error_code = -2;

    if (!OSSL_PROVIDER_available(NULL, fips_provider_name))
        return error_code = -3;

    auto prov = OSSL_PROVIDER_load(NULL, fips_provider_name);
    if (!prov)
        return error_code = -4;

    if (!OSSL_PROVIDER_self_test(prov))
        return error_code = -5;

    if (!OPENSSL_init_crypto(OPENSSL_INIT_NO_ATEXIT, NULL))
        return error_code = -6;
#endif

    return error_code = 0;
}

// Rejects a collateral struct whose members still point outside the enclave,
// i.e. an untrusted caller that did not deep copy them in.
// A CRL may be DER encoded, so strnlen() is not used to check its length.
bool is_collateral_deep_copied(const struct _sgx_ql_qve_collateral_t *p_quote_collateral) {
    if (IS_IN_ENCLAVE_POINTER(p_quote_collateral->pck_crl_issuer_chain, p_quote_collateral->pck_crl_issuer_chain_size) &&
        IS_IN_ENCLAVE_POINTER(p_quote_collateral->tcb_info_issuer_chain, p_quote_collateral->tcb_info_issuer_chain_size) &&
        IS_IN_ENCLAVE_POINTER(p_quote_collateral->tcb_info, p_quote_collateral->tcb_info_size) &&
        IS_IN_ENCLAVE_POINTER(p_quote_collateral->qe_identity_issuer_chain, p_quote_collateral->qe_identity_issuer_chain_size) &&
        IS_IN_ENCLAVE_POINTER(p_quote_collateral->qe_identity, p_quote_collateral->qe_identity_size) &&
        sgx_is_within_enclave(p_quote_collateral->root_ca_crl, p_quote_collateral->root_ca_crl_size) &&
        sgx_is_within_enclave(p_quote_collateral->pck_crl, p_quote_collateral->pck_crl_size)) {
        return true;
    }
    else {
        return false;
    }
}

/**
 * Generate enclave report with:
 * SHA256([nonce || quote || expiration_check_date || expiration_status || verification_result || supplemental_data] || 32 - 0x00s)
 *
 * @param p_quote[IN] - Pointer to an SGX Quote.
 * @param quote_size[IN] - Size of the buffer pointed to by p_quote (in bytes).
 * @param expiration_check_date[IN] - This is the date that the QvE will use to determine if any of the inputted collateral have expired.
 * @param p_collateral_expiration_status[IN] - Address of the outputted expiration status.
 * @param p_quote_verification_result[IN] - Address of the outputted quote verification result.
 * @param p_qve_report_info[IN/OUT] - QvE will generate a report using the target_info provided in the sgx_ql_qe_report_info_t structure, and store it in qe_report.
 * @param supplemental_data_size[IN] - Size of the buffer pointed to by p_supplemental_data (in bytes).
 * @param p_supplemental_data[IN] - Buffer containing supplemental data.
 *
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 *      - SGX_QL_UNABLE_TO_GENERATE_REPORT
 **/
quote3_error_t sgx_qve_generate_report(
    const uint8_t *p_quote,
    uint32_t quote_size,
    const time_t expiration_check_date,
    uint32_t *p_collateral_expiration_status,
    sgx_ql_qv_result_t *p_quote_verification_result,
    sgx_ql_qe_report_info_t *p_qve_report_info,
    uint32_t supplemental_data_size,
    uint8_t *p_supplemental_data)
{

    //validate parameters
    //
    if (p_quote == NULL ||
        quote_size < QUOTE_MIN_SIZE ||
        p_collateral_expiration_status == NULL ||
        p_qve_report_info == NULL ||
        expiration_check_date == 0 ||
        p_quote_verification_result == NULL ||
        CHECK_OPT_PARAMS(p_supplemental_data, supplemental_data_size)) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }

    sgx_status_t sgx_status = SGX_ERROR_UNEXPECTED;
    quote3_error_t ret = SGX_QL_UNABLE_TO_GENERATE_REPORT;
    sgx_sha_state_handle_t sha_handle = NULL;
    sgx_report_data_t report_data = { 0 };


    do {
        //Create QvE report
        //
        //report_data = SHA256([nonce || quote || expiration_check_date || expiration_status || verification_result || supplemental_data]) || 32 - 0x00s
        //
        sgx_status = sgx_sha256_init(&sha_handle);
        SGX_ERR_BREAK(sgx_status);

        //nonce
        //
        sgx_status = sgx_sha256_update((p_qve_report_info->nonce.rand), sizeof(p_qve_report_info->nonce.rand), sha_handle);
        SGX_ERR_BREAK(sgx_status);

        //quote
        //
        sgx_status = sgx_sha256_update(p_quote, quote_size, sha_handle);
        SGX_ERR_BREAK(sgx_status);

        //expiration_check_date
        //
        sgx_status = sgx_sha256_update((const uint8_t*)&expiration_check_date, sizeof(expiration_check_date), sha_handle);
        SGX_ERR_BREAK(sgx_status);

        //p_collateral_expiration_status
        //
        sgx_status = sgx_sha256_update((const uint8_t*)p_collateral_expiration_status, sizeof(*p_collateral_expiration_status), sha_handle);
        SGX_ERR_BREAK(sgx_status);


        //p_quote_verification_result
        //
        sgx_status = sgx_sha256_update((uint8_t *)const_cast<sgx_ql_qv_result_t *>(p_quote_verification_result), sizeof(*p_quote_verification_result), sha_handle);
        SGX_ERR_BREAK(sgx_status);


        //p_supplemental_data
        //
        if (p_supplemental_data) {
            sgx_status = sgx_sha256_update(p_supplemental_data, supplemental_data_size, sha_handle);
            SGX_ERR_BREAK(sgx_status);
        }

        //get the hashed report_data
        //
        sgx_status = sgx_sha256_get_hash(sha_handle, reinterpret_cast<sgx_sha256_hash_t *>(&report_data));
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
        sgx_sha256_close(sha_handle);
    }
    return ret;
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
quote3_error_t sgx_qve_token_generate_report(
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
#endif //QVE_HAS_QVT_SUPPORT

}  // namespace

// ECALL entrypoints declared by qve.edl. Bodies live in QvlCore/QvlToken; these
// only map the ECALL names onto the canonical QVL ones.

quote3_error_t get_fmspc_ca_from_quote(const uint8_t* p_quote, uint32_t quote_size,
    unsigned char* p_fmsp_from_quote, uint32_t fmsp_from_quote_size,
    unsigned char* p_ca_from_quote, uint32_t ca_from_quote_size) {
    if (SGXSSL_init())
        return SGX_QL_SERVICE_UNAVAILABLE;

    if (p_quote == NULL || p_fmsp_from_quote == NULL || p_ca_from_quote == NULL) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    if (!IS_IN_ENCLAVE_POINTER(p_quote, quote_size) ||
        !IS_IN_ENCLAVE_POINTER(p_fmsp_from_quote, fmsp_from_quote_size) ||
        !IS_IN_ENCLAVE_POINTER(p_ca_from_quote, ca_from_quote_size)) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    return qvl_core_get_fmspc_ca_from_quote(p_quote, quote_size,
        p_fmsp_from_quote, fmsp_from_quote_size,
        p_ca_from_quote, ca_from_quote_size);
}

quote3_error_t sgx_qve_get_quote_supplemental_data_size(
    uint32_t *p_data_size) {
    if (SGXSSL_init())
        return SGX_QL_SERVICE_UNAVAILABLE;

    if (p_data_size == NULL || !sgx_is_within_enclave(p_data_size, sizeof(*p_data_size))) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    return qvl_core_get_quote_supplemental_data_size(p_data_size);
}

quote3_error_t sgx_qve_get_quote_supplemental_data_version(
    uint32_t *p_version) {
    if (SGXSSL_init())
        return SGX_QL_SERVICE_UNAVAILABLE;

    if (p_version == NULL || !sgx_is_within_enclave(p_version, sizeof(*p_version))) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    return qvl_core_get_quote_supplemental_data_version(p_version);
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
    if (SGXSSL_init())
        return SGX_QL_SERVICE_UNAVAILABLE;

    // [out] result params: work out if each is usable, then default it right
    // away regardless of what the rest of this function decides. qvl_core_verify_quote()
    // below does this exact same unconditional defaulting at its own top, so
    // this is a no-op on the success path, and the only thing standing between
    // a rejected call and fail-open on every other path.
    const bool expiration_status_resident = p_collateral_expiration_status != NULL &&
        sgx_is_within_enclave(p_collateral_expiration_status, sizeof(*p_collateral_expiration_status));
    if (expiration_status_resident) {
        *p_collateral_expiration_status = 1;
    }

    const bool verification_result_resident = p_quote_verification_result != NULL &&
        sgx_is_within_enclave(p_quote_verification_result, sizeof(*p_quote_verification_result));
    if (verification_result_resident) {
        *p_quote_verification_result = SGX_QL_QV_RESULT_UNSPECIFIED;
    }

    // Mandatory: fail fast on a plain NULL check before touching residency at
    // all, instead of leaving it to surface only inside QvlCore's contract check.
    if (p_quote == NULL ||
        p_quote_collateral == NULL ||
        p_collateral_expiration_status == NULL ||
        p_quote_verification_result == NULL) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }

    // Same four, now guaranteed non-NULL: enclave-boundary check.
    if (!IS_IN_ENCLAVE_POINTER(p_quote, quote_size) ||
        !sgx_is_within_enclave(p_quote_collateral, sizeof(*p_quote_collateral)) ||
        !is_collateral_deep_copied(p_quote_collateral) ||
        !expiration_status_resident ||
        !verification_result_resident) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }

    // p_supplemental_data and p_qve_report_info are the only genuinely optional
    // pointers here, each with its own if/return.
    //
    // NULL is valid here iff supplemental_data_size == 0 -- QvlCore's contract
    // to enforce, not this boundary check's; a residency check only makes
    // sense for a non-NULL pointer.
    if (p_supplemental_data != NULL &&
        !IS_IN_ENCLAVE_POINTER(p_supplemental_data, supplemental_data_size)) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }

    if (p_qve_report_info != NULL &&
        !sgx_is_within_enclave(p_qve_report_info, sizeof(*p_qve_report_info))) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }

    quote3_error_t ret = qvl_core_verify_quote(p_quote, quote_size,
        p_quote_collateral,
        expiration_check_date, p_collateral_expiration_status,
        p_quote_verification_result,
        supplemental_data_size, p_supplemental_data,
        INTEL_ROOT_PUB_KEY, sizeof(INTEL_ROOT_PUB_KEY));

    if (p_qve_report_info != NULL && ret == SGX_QL_SUCCESS) {
        quote3_error_t generate_report_ret = sgx_qve_generate_report(
            p_quote,
            quote_size,
            expiration_check_date,
            p_collateral_expiration_status,
            p_quote_verification_result,
            p_qve_report_info,
            supplemental_data_size,
            p_supplemental_data);
        if (generate_report_ret != SGX_QL_SUCCESS) {
            ret = generate_report_ret;
            memset_s(&(p_qve_report_info->qe_report), sizeof(p_qve_report_info->qe_report), 0, sizeof(p_qve_report_info->qe_report));
            // QvlCore does this on its own failures; the report is generated after
            // it returns, so the glue has to repeat it for a report failure.
            *p_quote_verification_result = SGX_QL_QV_RESULT_UNSPECIFIED;
        }
    }

    return ret;
}

#ifdef QVE_HAS_QVT_SUPPORT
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
    if (SGXSSL_init())
        return SGX_QL_SERVICE_UNAVAILABLE;

    // Enclave-boundary validation, lifted out of QvlToken. edger8r has already
    // deep copied every one of these into the enclave; re-checking here is
    // defence in depth against a bridge that did not.
    // p_verification_result_token is deliberately absent: QvlToken is handed the
    // address of tmp_result_token below, not the caller's pointer, so the check
    // it used to make was against enclave stack. The caller's pointer is checked
    // with sgx_is_outside_enclave once the host has allocated for it.
    //
    // Mandatory: fail fast on a plain NULL check before touching residency at
    // all. The two out-pointers are checked here (not left to QvlToken's own
    // contract check) because this function dereferences them below regardless
    // of what QvlToken returns.
    if (p_quote == NULL ||
        p_quote_collateral == NULL ||
        p_verification_result_token_buffer_size == NULL ||
        p_verification_result_token == NULL) {
        return TEE_ERROR_INVALID_PARAMETER;
    }

    // Same three, now guaranteed non-NULL: enclave-boundary check.
    if (!IS_IN_ENCLAVE_POINTER(p_quote, quote_size) ||
        !sgx_is_within_enclave(p_quote_collateral, sizeof(*p_quote_collateral)) ||
        !is_collateral_deep_copied(p_quote_collateral) ||
        !sgx_is_within_enclave(p_verification_result_token_buffer_size,
                               sizeof(*p_verification_result_token_buffer_size))) {
        return TEE_ERROR_INVALID_PARAMETER;
    }

    // p_qve_report_info and p_user_data are the only genuinely optional
    // pointers here, each with its own if/return.
    if (p_qve_report_info != NULL &&
        !sgx_is_within_enclave(p_qve_report_info, sizeof(*p_qve_report_info))) {
        return TEE_ERROR_INVALID_PARAMETER;
    }

    if (p_user_data != NULL && user_data_size != 0 &&
        !IS_IN_ENCLAVE_POINTER(p_user_data, user_data_size)) {
        return TEE_ERROR_INVALID_PARAMETER;
    }

    // QvlToken returns the token in enclave memory; this wrapper owns copying it
    // out to the host and freeing the enclave copy.
    uint8_t *tmp_result_token = NULL;

    quote3_error_t dcap_ret = qvl_token_verify_quote_qvt(p_quote, quote_size, current_time,
        p_quote_collateral,
        p_user_data, user_data_size,
        (p_qve_report_info != NULL ? &p_qve_report_info->nonce : NULL),
        p_verification_result_token_buffer_size, &tmp_result_token,
        INTEL_ROOT_PUB_KEY, sizeof(INTEL_ROOT_PUB_KEY));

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
