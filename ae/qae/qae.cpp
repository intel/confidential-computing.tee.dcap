/*
 * Copyright(c) 2011-2026 Intel Corporation 
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "pthread.h"
#include "qae_t.h"
#include <qal_engine.h> // From QAL
#include "sgx_trts.h"
#include "sgx_report.h"
#include "sgx_utils.h"
#include <sgx_dcap_constant_val.h>  // Provided by SGX SDK (version >= 2.29)
#include "encode_helper.h"
#include "sgx_tcrypto.h"
#include <stdint.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <assert.h>
#include <algorithm>
#include <iterator>
#include <vector>

#define CHECK_SGX_ERROR_BREAK(sgx_ret) if(sgx_ret != SGX_SUCCESS){ break;}
// QAL pins each qal_error_t value to the quote3_error_t code of the same meaning (qal_error.h).
static inline quote3_error_t qal_to_quote3_error(qal_error_t ret) { return static_cast<quote3_error_t>(ret); }

/* Maximum byte length (excluding NUL) accepted for a single policy or token
 * string. ECALL entry validation and copy loops enforce this via
 * strnlen(..., MAX_POLICY_LEN + 1). Memory-range checks confirm the string
 * extent after a 1-byte pre-check: sgx_is_within_enclave for strings
 * deep-copied into EPC by edger8r ([in, string]); sgx_is_outside_enclave
 * for strings in host memory reached via shallow-copied pointer arrays
 * ([in, count=N]). */
#define MAX_POLICY_LEN (64u * 1024u)

// Retrieves the default platform TCB policy for the given fmspc from the host
// and returns an enclave-owned copy; the caller frees it.
static quote3_error_t qae_fetch_default_platform_policy(const uint8_t *fmspc,
                                                        uint8_t **pp_policy, uint32_t *p_policy_size)
{
    quote3_error_t ret = SGX_QL_ERROR_UNEXPECTED;
    uint8_t *p_tmp = NULL;
    uint32_t tmp_size = 0;
    sgx_status_t sgx_ret = ocall_get_default_platform_policy(&ret, fmspc, QAL_FMSPC_SIZE, &p_tmp, &tmp_size);
    if (sgx_ret != SGX_SUCCESS || ret != SGX_QL_SUCCESS)
        return SGX_QL_ERROR_UNEXPECTED;
    if (tmp_size == 0 || p_tmp == NULL || !sgx_is_outside_enclave(p_tmp, tmp_size))
    {
        if (p_tmp)
            ocall_free_default_platform_policy(&ret, p_tmp, tmp_size);
        return SGX_QL_ERROR_UNEXPECTED;
    }
    *pp_policy = (uint8_t *)malloc(tmp_size);
    if (*pp_policy == NULL)
    {
        ocall_free_default_platform_policy(&ret, p_tmp, tmp_size);
        return SGX_QL_ERROR_OUT_OF_MEMORY;
    }
    memcpy(*pp_policy, p_tmp, tmp_size);
    sgx_ret = ocall_free_default_platform_policy(&ret, p_tmp, tmp_size);
    if (sgx_ret != SGX_SUCCESS || ret != SGX_QL_SUCCESS)
        return SGX_QL_ERROR_UNEXPECTED;
    *p_policy_size = tmp_size;
    return SGX_QL_SUCCESS;
}

static quote3_error_t verify_qve_report_and_identity(const char *p_verification_result_token, sgx_ql_qe_report_info_t *p_qae_report_info)
{
    if (p_qae_report_info == NULL)
    {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }

    quote3_error_t ret = SGX_QL_ERROR_UNEXPECTED;

    sgx_sha_state_handle_t sha_handle = NULL;
    sgx_report_data_t report_data = {0};
    sgx_report_t *p_qve_report = &(p_qae_report_info->qe_report);

    // Verify QvE report and report_data
    sgx_status_t sgx_ret = sgx_verify_report(p_qve_report);
    if (sgx_ret != SGX_SUCCESS)
    {
        return SGX_QL_ERROR_REPORT;
    }
    sgx_ret = sgx_sha384_init(&sha_handle);
    if (sgx_ret != SGX_SUCCESS)
    {
        return ret;
    }
    sgx_ret = sgx_sha384_update(reinterpret_cast<const uint8_t *>(p_verification_result_token), (uint32_t)strlen(p_verification_result_token), sha_handle);
    if (SGX_SUCCESS != sgx_ret)
    {
        sgx_sha384_close(sha_handle);
        return ret;
    }

    sgx_ret = sgx_sha384_get_hash(sha_handle, reinterpret_cast<sgx_sha384_hash_t *>(&report_data));
    if (sgx_ret != SGX_SUCCESS)
    {
        sgx_sha384_close(sha_handle);
        return ret;
    }
    sgx_sha384_close(sha_handle);
    if (memcmp(&(p_qve_report->body.report_data), &report_data, sizeof(report_data)) != 0)
    {
        return SGX_QL_ERROR_REPORT;
    }

    // Check QvE Identity
    try
    {
        const auto miscselectMask = BytesToUint32(hexStringToBytes(QAE_QVE_MISC_SELECT_MASK));
        const auto miscselect = BytesToUint32(hexStringToBytes(QAE_QVE_MISC_SELECT));

        if ((p_qve_report->body.misc_select & miscselectMask) != miscselect)
        {
            return SGX_QL_QVEIDENTITY_MISMATCH;
        }

        const auto attribute_mask = hexStringToBytes(QAE_QVE_ATTRIBUTE_MASK);
        const auto attribute = hexStringToBytes(QAE_QVE_ATTRIBUTE);

        Bytes attributeReport;

        std::copy((uint8_t *)const_cast<sgx_attributes_t *>(&p_qve_report->body.attributes),
                  (uint8_t *)const_cast<sgx_attributes_t *>(&p_qve_report->body.attributes) + sizeof(sgx_attributes_t),
                  std::back_inserter(attributeReport));

        if (applyMask(attributeReport, attribute_mask) != attribute)
        {
            return SGX_QL_QVEIDENTITY_MISMATCH;
        }

        const auto mrsigner = hexStringToBytes(QAE_QVE_MRSIGNER);

        Bytes mrsignerReport;
        std::copy(std::begin(p_qve_report->body.mr_signer.m),
                  std::end(p_qve_report->body.mr_signer.m),
                  std::back_inserter(mrsignerReport));

        if (mrsigner.empty() || mrsignerReport.empty())
        {
            return ret;
        }

        if (mrsigner != mrsignerReport)
        {
            return SGX_QL_QVEIDENTITY_MISMATCH;
        }

        if (p_qve_report->body.isv_prod_id != QVE_PRODID)
        {
            return SGX_QL_QVEIDENTITY_MISMATCH;
        }

        if (p_qve_report->body.isv_svn < LEAST_QVE_ISVSVN)
        {
            return SGX_QL_QVE_OUT_OF_DATE;
        }

        ret = SGX_QL_SUCCESS;
    }
    catch (...)
    {
    }

    return ret;
}

// Reject unsigned (alg=none) JWTs inside QAE.
static quote3_error_t verify_jwt_is_signed(const char *p_jwt_str)
{
    if (p_jwt_str == NULL)
    {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    return qal_to_quote3_error(qal_check_jwt_signed(p_jwt_str));
}

static quote3_error_t generate_qae_report_for_appraisal(const char *p_verification_result_token,
                                                        uint8_t **p_qaps,
                                                        uint8_t qaps_count,
                                                        time_t appraisal_check_date,
                                                        const char *p_appraisal_result_token,
                                                        sgx_ql_qe_report_info_t *p_qae_report_info)
{
    quote3_error_t ret = SGX_QL_ERROR_UNEXPECTED;
    sgx_sha_state_handle_t sha_handle = NULL;
    sgx_report_data_t report_data = {0};
    sgx_report_t qae_report;
    memset(&qae_report, 0, sizeof(qae_report));
    sgx_status_t sgx_ret = SGX_ERROR_UNEXPECTED;

    // Report data = SHA384(nonce || qvl_result || policy array || appraisal result || appraisal check date) || 0-padding
    do
    {
        sgx_ret = sgx_sha384_init(&sha_handle);
        CHECK_SGX_ERROR_BREAK(sgx_ret);

        sgx_ret = sgx_sha384_update(reinterpret_cast<const uint8_t *>(&p_qae_report_info->nonce), sizeof(p_qae_report_info->nonce), sha_handle);
        CHECK_SGX_ERROR_BREAK(sgx_ret);
        sgx_ret = sgx_sha384_update(reinterpret_cast<const uint8_t *>(p_verification_result_token), (uint32_t)strlen(p_verification_result_token), sha_handle);
        CHECK_SGX_ERROR_BREAK(sgx_ret);
        for (uint8_t i = 0; i < qaps_count; i++)
        {
            sgx_ret = sgx_sha384_update(p_qaps[i], (uint32_t)strlen(reinterpret_cast<const char *>(p_qaps[i])), sha_handle);
            CHECK_SGX_ERROR_BREAK(sgx_ret);
        }
        CHECK_SGX_ERROR_BREAK(sgx_ret);
        sgx_ret = sgx_sha384_update(reinterpret_cast<const uint8_t *>(p_appraisal_result_token), (uint32_t)strlen(p_appraisal_result_token), sha_handle);
        CHECK_SGX_ERROR_BREAK(sgx_ret);
        sgx_ret = sgx_sha384_update(reinterpret_cast<const uint8_t *>(&appraisal_check_date), sizeof(appraisal_check_date), sha_handle);
        CHECK_SGX_ERROR_BREAK(sgx_ret);

        sgx_ret = sgx_sha384_get_hash(sha_handle, reinterpret_cast<sgx_sha384_hash_t *>(&report_data));
        CHECK_SGX_ERROR_BREAK(sgx_ret);
    } while (0);

    if (sha_handle)
    {
        sgx_sha384_close(sha_handle);
    }
    if (sgx_ret != SGX_SUCCESS)
    {
        ret = (sgx_ret == SGX_ERROR_OUT_OF_MEMORY) ? SGX_QL_ERROR_OUT_OF_MEMORY : SGX_QL_ERROR_UNEXPECTED;
        return ret;
    }
    sgx_ret = sgx_create_report(&p_qae_report_info->app_enclave_target_info, &report_data, &qae_report);
    if (sgx_ret != SGX_SUCCESS)
    {
        return ret;
    }
    memcpy(&p_qae_report_info->qe_report, &qae_report, sizeof(qae_report));
    return SGX_QL_SUCCESS;
}

// Function to copy the untrusted buffer to enclave
static uint8_t *safe_copy_to_enclave(const uint8_t *p_untrusted, size_t max_size, quote3_error_t *p_ret)
{
    assert(p_ret != NULL);
    // Confirm the p_untrusted is outside enclave before process
    if (p_untrusted == NULL || !sgx_is_outside_enclave(p_untrusted, 1))
    {
        *p_ret = SGX_QL_ERROR_INVALID_PARAMETER;
        return NULL;
    }

    size_t len = strnlen((const char *)p_untrusted, max_size);
    if (len >= max_size || !sgx_is_outside_enclave(p_untrusted, len+1))
    {
        *p_ret = SGX_QL_ERROR_INVALID_PARAMETER;
        return NULL;
    }
    uint8_t *p_trusted = (uint8_t *)malloc(len + 1);
    if (p_trusted == NULL)
    {
        *p_ret = SGX_QL_ERROR_OUT_OF_MEMORY;
        return NULL;
    }
    memcpy(p_trusted, p_untrusted, len);
    p_trusted[len] = '\0';
    *p_ret = SGX_QL_SUCCESS;
    return p_trusted;
}

// QAL status codes leave the QAE through qal_to_quote3_error(), wrapped inline
// around each QAL call. That shape, and the one-line helper above, only keep
// the enclave code, and so its MRENCLAVE, unchanged from before QAL returned
// qal_error_t. A change that accepts a new QAE measurement may restructure it,
// e.g. keep qal_error_t through the ECALL paths and convert once on return.
// The cast relies on QAL pinning each value; check that in the QAE's own build,
// placed after the assert() in safe_copy_to_enclave() so no compiled-in line moves.
static_assert((int)QAL_SUCCESS == (int)SGX_QL_SUCCESS &&
                  (int)QAL_ERROR_UNEXPECTED == (int)SGX_QL_ERROR_UNEXPECTED &&
                  (int)QAL_ERROR_INVALID_PARAMETER == (int)SGX_QL_ERROR_INVALID_PARAMETER &&
                  (int)QAL_ERROR_OUT_OF_MEMORY == (int)SGX_QL_ERROR_OUT_OF_MEMORY &&
                  (int)QAL_ERROR_QUOTE_HASH_MISMATCH == (int)SGX_QL_QUOTE_HASH_MISMATCH,
              "qal_error_t values must equal the quote3_error_t codes of the same meaning");
static_assert(sizeof(qal_error_t) == sizeof(quote3_error_t), "qal_error_t and quote3_error_t differ in size");

quote3_error_t qae_appraise_quote_result(const char *p_verification_result_token,
                                         uint8_t **p_qaps,
                                         uint8_t qaps_count,
                                         time_t appraisal_check_date,
                                         sgx_ql_qe_report_info_t *p_qae_report_info,
                                         uint32_t *p_appraisal_result_token_buffer_size,
                                         uint8_t **p_appraisal_result_token)
{
    size_t vrt_len;
    if (p_verification_result_token == NULL ||                                           // NULL guard (no read)
        !sgx_is_within_enclave(p_verification_result_token, 1) ||                        // safe to read ≥1 byte
        (vrt_len = strnlen(p_verification_result_token, MAX_POLICY_LEN + 1)) > MAX_POLICY_LEN || // bounded scan; reject if no NUL within limit
        !sgx_is_within_enclave(p_verification_result_token, vrt_len + 1))                // full extent including NUL in EPC
    {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    // p_qaps is declared `[in, count=qaps_count] uint8_t **` in qae.edl: edger8r
    // deep-copies only the outer pointer array into EPC, so the array itself is
    // validated with sgx_is_within_enclave above. The individual p_qaps[i] entries
    // are still the original host pointers (no inner [string] attribute), so they
    // must be validated against host memory with sgx_is_outside_enclave.
    // Order matters: reject qaps_count == 0 before the multiplication so the
    // size argument to sgx_is_within_enclave is always ≥ 1 (a zero-length range
    // check has implementation-defined behavior and may accept a bogus pointer).
    if (p_qaps == NULL || qaps_count == 0 || !sgx_is_within_enclave(p_qaps, qaps_count * sizeof(uint8_t *)))
    {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    for (uint8_t i = 0; i < qaps_count; i++)
    {
        if (p_qaps[i] == NULL || !sgx_is_outside_enclave(p_qaps[i], 1))
        {
            return SGX_QL_ERROR_INVALID_PARAMETER;
        }
    }
    if (p_qae_report_info == NULL || !sgx_is_within_enclave(p_qae_report_info, sizeof(sgx_ql_qe_report_info_t)))
    {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    if (p_appraisal_result_token_buffer_size == NULL ||
       !sgx_is_within_enclave(p_appraisal_result_token_buffer_size, sizeof(*p_appraisal_result_token_buffer_size)) ||
       p_appraisal_result_token == NULL || !sgx_is_within_enclave(p_appraisal_result_token, sizeof(*p_appraisal_result_token)))
    {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }

    quote3_error_t ret = SGX_QL_ERROR_UNEXPECTED;
    uint32_t tmp_appraisal_result_buf_size = 0;
    uint8_t *tmp_appraisal_result_token = NULL;
    uint8_t **tmp_qaps = NULL;
    int res = 0;
    uint8_t *buf = NULL;
    uint8_t i = 0;

    // Verify QvE report and identity
    ret = verify_qve_report_and_identity(p_verification_result_token, p_qae_report_info);
    if (ret != SGX_QL_SUCCESS)
    {
        return ret;
    }
    // Defense-in-depth: reject unsigned verification result tokens in QAE
    ret = verify_jwt_is_signed(p_verification_result_token);
    if (ret != SGX_QL_SUCCESS)
    {
        return ret;
    }
    do
    {
        // Copy the policies to QAE before appraise
        tmp_qaps = (uint8_t **)malloc(qaps_count * sizeof(uint8_t *));
        if (tmp_qaps == NULL)
        {
            ret = SGX_QL_ERROR_OUT_OF_MEMORY;
            break;
        }
        memset(tmp_qaps, 0, qaps_count * sizeof(uint8_t *));

        for (; i < qaps_count; i++)
        {
            tmp_qaps[i] = safe_copy_to_enclave(p_qaps[i], MAX_POLICY_LEN + 1, &ret);
            if (ret != SGX_QL_SUCCESS)
            {
                break;
            }
        }
        if (i < qaps_count)
        {
            break;
        }
        try
        {
            uint8_t fmspc[QAL_FMSPC_SIZE] = {0};
            bool need_policy = false;
            qal_appraisal_ctx_t *ctx = NULL;
            ret = qal_to_quote3_error(qal_appraisal_parse(reinterpret_cast<const uint8_t *>(p_verification_result_token), tmp_qaps, qaps_count, &ctx, fmspc, &need_policy));
            if (ret != SGX_QL_SUCCESS)
            {
                break;
            }
            uint8_t *p_platform_policy = NULL;
            uint32_t platform_policy_size = 0;
            if (need_policy)
            {
                // OOM is fatal; any other fetch failure -> NULL -> strict fallback.
                if (qae_fetch_default_platform_policy(fmspc, &p_platform_policy, &platform_policy_size) == SGX_QL_ERROR_OUT_OF_MEMORY)
                {
                    free(p_platform_policy);
                    qal_appraisal_ctx_free(ctx);
                    ret = SGX_QL_ERROR_OUT_OF_MEMORY;
                    break;
                }
            }
            ret = qal_to_quote3_error(qal_appraisal_evaluate(ctx, p_platform_policy, platform_policy_size, appraisal_check_date,
                                         &tmp_appraisal_result_buf_size, &tmp_appraisal_result_token));
            qal_appraisal_ctx_free(ctx);
            free(p_platform_policy);
            if (ret != SGX_QL_SUCCESS)
            {
                break;
            }

            // Generate QAE report based on the target info of application enclave
            ret = generate_qae_report_for_appraisal(p_verification_result_token, tmp_qaps, qaps_count, appraisal_check_date,
                                      reinterpret_cast<const char *>(tmp_appraisal_result_token), p_qae_report_info);
            if (ret != SGX_QL_SUCCESS)
            {
                break;
            }

            // Allocate buf outside and copy the appraisal result outside
            sgx_status_t sgx_ret = ocall_malloc(&res, &buf, tmp_appraisal_result_buf_size);
            if (sgx_ret != SGX_SUCCESS)
            {
                ret = (sgx_ret == SGX_ERROR_OUT_OF_MEMORY) ? SGX_QL_ERROR_OUT_OF_MEMORY : SGX_QL_ERROR_UNEXPECTED;
                break;
            }
            if (res != 1)
            {
                ret = SGX_QL_ERROR_OUT_OF_MEMORY;
                break;
            }
            if (buf == NULL || tmp_appraisal_result_buf_size == 0 ||
                !sgx_is_outside_enclave(buf, tmp_appraisal_result_buf_size))
            {
                ret = SGX_QL_ERROR_UNEXPECTED;
                break;
            }
            memcpy(buf, tmp_appraisal_result_token, tmp_appraisal_result_buf_size);
            *p_appraisal_result_token_buffer_size = tmp_appraisal_result_buf_size;
            *p_appraisal_result_token = buf;
            ret = SGX_QL_SUCCESS;
        }
        catch (...)
        {
            ret = SGX_QL_ERROR_UNEXPECTED;
            break;
        }

    } while (0);

    if (tmp_qaps)
    {
        for (i = 0; i < qaps_count; i++)
        {
            if (tmp_qaps[i])
            {
                free(tmp_qaps[i]);
            }
        }
        free(tmp_qaps);
    }
    if (tmp_appraisal_result_token)
    {
        qal_free_appraisal_result_token(tmp_appraisal_result_token);
    }
    return ret;
}

static quote3_error_t generate_qae_report_for_authentication(const uint8_t *p_quote,
                                                             uint32_t quote_size,
                                                             const char *p_appraisal_result_token,
                                                             const tee_policy_bundle_t *p_policies,
                                                             tee_policy_auth_result_t result,
                                                             sgx_ql_qe_report_info_t *p_qae_report_info)
{
    quote3_error_t ret = SGX_QL_ERROR_UNEXPECTED;
    sgx_sha_state_handle_t sha_handle = NULL;
    sgx_report_data_t report_data = {0};
    sgx_report_t qae_report;
    memset(&qae_report, 0, sizeof(qae_report));
    sgx_status_t sgx_ret = SGX_ERROR_UNEXPECTED;

    // Report data = SHA384(nonce || p_appraisal_result_token || p_policies || result || (optional quote)) || 0-padding
    do
    {
        sgx_ret = sgx_sha384_init(&sha_handle);
        CHECK_SGX_ERROR_BREAK(sgx_ret);

        sgx_ret = sgx_sha384_update(reinterpret_cast<const uint8_t *>(&p_qae_report_info->nonce), sizeof(p_qae_report_info->nonce), sha_handle);
        CHECK_SGX_ERROR_BREAK(sgx_ret);
        sgx_ret = sgx_sha384_update(reinterpret_cast<const uint8_t *>(p_appraisal_result_token), (uint32_t)strlen(p_appraisal_result_token), sha_handle);
        CHECK_SGX_ERROR_BREAK(sgx_ret);

        if (p_policies->p_tenant_identity_policy)
        {
            sgx_ret = sgx_sha384_update(p_policies->p_tenant_identity_policy, (uint32_t)strlen((const char *)p_policies->p_tenant_identity_policy), sha_handle);
            CHECK_SGX_ERROR_BREAK(sgx_ret);
        }

        if (p_policies->platform_policy.p_policy)
        {
            sgx_ret = sgx_sha384_update(p_policies->platform_policy.p_policy, (uint32_t)strlen((const char *)(p_policies->platform_policy.p_policy)), sha_handle);
            CHECK_SGX_ERROR_BREAK(sgx_ret);
        }
        sgx_ret = sgx_sha384_update(reinterpret_cast<const uint8_t *>(&p_policies->platform_policy.pt), sizeof(p_policies->platform_policy.pt), sha_handle);
        CHECK_SGX_ERROR_BREAK(sgx_ret);

        if (p_policies->tdqe_policy.p_policy)
        {
            sgx_ret = sgx_sha384_update(p_policies->tdqe_policy.p_policy, (uint32_t)strlen((const char *)(p_policies->tdqe_policy.p_policy)), sha_handle);
            CHECK_SGX_ERROR_BREAK(sgx_ret);
        }
        sgx_ret = sgx_sha384_update(reinterpret_cast<const uint8_t *>(&p_policies->tdqe_policy.pt), sizeof(p_policies->tdqe_policy.pt), sha_handle);
        CHECK_SGX_ERROR_BREAK(sgx_ret);

        sgx_ret = sgx_sha384_update(reinterpret_cast<const uint8_t *>(&result), sizeof(result), sha_handle);
        CHECK_SGX_ERROR_BREAK(sgx_ret);

        if(p_quote && quote_size != 0)
        {
            sgx_ret = sgx_sha384_update(p_quote, quote_size, sha_handle);
            CHECK_SGX_ERROR_BREAK(sgx_ret);
        }

        sgx_ret = sgx_sha384_get_hash(sha_handle, reinterpret_cast<sgx_sha384_hash_t *>(&report_data));
        CHECK_SGX_ERROR_BREAK(sgx_ret);
    } while (0);

    if (sha_handle)
    {
        sgx_sha384_close(sha_handle);
    }
    if (sgx_ret != SGX_SUCCESS)
    {
        ret = (sgx_ret == SGX_ERROR_OUT_OF_MEMORY) ? SGX_QL_ERROR_OUT_OF_MEMORY : SGX_QL_ERROR_UNEXPECTED;
        return ret;
    }
    sgx_ret = sgx_create_report(&p_qae_report_info->app_enclave_target_info, &report_data, &qae_report);
    if (sgx_ret != SGX_SUCCESS)
    {
        return ret;
    }
    memcpy(&p_qae_report_info->qe_report, &qae_report, sizeof(qae_report));
    return SGX_QL_SUCCESS;
}

quote3_error_t qae_authenticate_appraisal_result(const uint8_t *p_quote,
                                                 uint32_t quote_size,
                                                 const char *p_appraisal_result_token,
                                                 const tee_policy_bundle_t *p_policies,
                                                 tee_policy_auth_result_t *result,
                                                 sgx_ql_qe_report_info_t *p_qae_report_info)
{
    if ((p_quote != NULL && quote_size == 0) || (p_quote == NULL && quote_size != 0) ||
        (p_quote != NULL && quote_size != 0 && !sgx_is_within_enclave(p_quote, quote_size)))
    {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    size_t art_len;
    if (p_appraisal_result_token == NULL ||                                              // NULL guard (no read)
        !sgx_is_within_enclave(p_appraisal_result_token, 1) ||                          // safe to read ≥1 byte
        (art_len = strnlen(p_appraisal_result_token, MAX_POLICY_LEN + 1)) > MAX_POLICY_LEN || // bounded scan; reject if no NUL within limit
        !sgx_is_within_enclave(p_appraisal_result_token, art_len + 1))                  // full extent including NUL in EPC
    {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    if (p_policies == NULL || !sgx_is_within_enclave(p_policies, sizeof(*p_policies)))
    {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    if ((p_policies->platform_policy.pt == CUSTOMIZED && p_policies->platform_policy.p_policy == NULL) ||
        (p_policies->platform_policy.pt == DEFAULT_STRICT && p_policies->platform_policy.p_policy != NULL) ||
        (p_policies->tdqe_policy.pt == CUSTOMIZED && p_policies->tdqe_policy.p_policy == NULL) ||
        (p_policies->tdqe_policy.pt == DEFAULT_STRICT && p_policies->tdqe_policy.p_policy != NULL))
    {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    for (size_t i = 0; i < sizeof(p_policies->reserved) / sizeof(p_policies->reserved[0]); i++)
    {
        if (p_policies->reserved[i].pt != 0 || p_policies->reserved[i].p_policy != NULL)
        {
            return SGX_QL_ERROR_INVALID_PARAMETER;
        }
    }
    if (result == NULL || p_qae_report_info == NULL)
    {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    // p_policies is declared `[in] const tee_policy_bundle_t *` in qae.edl:
    // edger8r shallow-copies the struct itself into EPC (validated with
    // sgx_is_within_enclave above), but its embedded string pointers
    // (p_tenant_identity_policy, platform_policy.p_policy, tdqe_policy.p_policy)
    // are not deep-copied and still address host memory. Pre-check here that
    // any non-NULL field falls outside the EPC (1-byte boundary probe only).
    // The full strnlen()+extent check is deferred to the deep-copy block below
    // where the same strnlen() result feeds the boundary check and the memcpy(),
    // avoiding a validate-then-copy TOCTOU window. Note: sgx_is_outside_enclave
    // only verifies the address range vs. the EPC — it does not pin pages or
    // guarantee they remain mapped/unchanged.
    if ((p_policies->p_tenant_identity_policy && !sgx_is_outside_enclave(p_policies->p_tenant_identity_policy, 1)) ||
        (p_policies->platform_policy.p_policy && !sgx_is_outside_enclave(p_policies->platform_policy.p_policy, 1)) ||
        (p_policies->tdqe_policy.p_policy && !sgx_is_outside_enclave(p_policies->tdqe_policy.p_policy, 1)))
    {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }

    tee_policy_bundle_t tmp_policies = *p_policies;
    tmp_policies.p_tenant_identity_policy = NULL;
    tmp_policies.platform_policy.p_policy = NULL;
    tmp_policies.tdqe_policy.p_policy = NULL;
    // Reject unsigned appraisal result tokens in QAE
    quote3_error_t ret = verify_jwt_is_signed(p_appraisal_result_token);
    if (ret != SGX_QL_SUCCESS)
    {
        return ret;
    }
    ret = SGX_QL_ERROR_UNEXPECTED;

    do
    {
        if (p_policies->p_tenant_identity_policy)
        {
            tmp_policies.p_tenant_identity_policy = safe_copy_to_enclave(p_policies->p_tenant_identity_policy, MAX_POLICY_LEN + 1, &ret);
            if (ret != SGX_QL_SUCCESS)
            {
                break;
            }
        }
        if (p_policies->platform_policy.p_policy)
        {
            tmp_policies.platform_policy.p_policy = safe_copy_to_enclave(p_policies->platform_policy.p_policy, MAX_POLICY_LEN + 1, &ret);
            if (ret != SGX_QL_SUCCESS)
            {
                break;
            }
        }
        if (p_policies->tdqe_policy.p_policy)
        {
            tmp_policies.tdqe_policy.p_policy = safe_copy_to_enclave(p_policies->tdqe_policy.p_policy, MAX_POLICY_LEN + 1, &ret);
            if (ret != SGX_QL_SUCCESS)
            {
                break;
            }
        }

        try
        {
            ret = qal_to_quote3_error(qal_authenticate_appraisal_result(p_quote, quote_size, p_appraisal_result_token, &tmp_policies, result));
            if (ret != SGX_QL_SUCCESS)
                break;
        }
        catch (...)
        {
            // Fall through to the unified cleanup block below the do{}while(0).
            ret = SGX_QL_ERROR_UNEXPECTED;
            break;
        }
        // Generate QAE report
        ret = generate_qae_report_for_authentication(p_quote, quote_size, p_appraisal_result_token, &tmp_policies, *result, p_qae_report_info);

    } while (0);

    if (tmp_policies.p_tenant_identity_policy)
    {
        free((void *)tmp_policies.p_tenant_identity_policy);
    }
    if (tmp_policies.platform_policy.p_policy)
    {
        free((void *)tmp_policies.platform_policy.p_policy);
    }
    if (tmp_policies.tdqe_policy.p_policy)
    {
        free((void *)tmp_policies.tdqe_policy.p_policy);
    }

    return ret;
}

static quote3_error_t generate_qae_report_for_auth_policy_owner(const uint8_t *p_quote,
                                                                uint32_t quote_size,
                                                                const char *p_appraisal_result_token,
                                                                const uint8_t **policy_key_list,
                                                                uint32_t list_size,
                                                                tee_policy_auth_result_t result,
                                                                sgx_ql_qe_report_info_t *p_qae_report_info)
{
    quote3_error_t ret = SGX_QL_ERROR_UNEXPECTED;
    sgx_sha_state_handle_t sha_handle = NULL;
    sgx_report_data_t report_data = {0};
    sgx_report_t qae_report;
    memset(&qae_report, 0, sizeof(qae_report));
    sgx_status_t sgx_ret = SGX_ERROR_UNEXPECTED;

    // Report data = SHA384(nonce || p_appraisal_result_token || policy_key_list || result || (optional quote)) || 0-padding
    do
    {
        sgx_ret = sgx_sha384_init(&sha_handle);
        CHECK_SGX_ERROR_BREAK(sgx_ret);

        sgx_ret = sgx_sha384_update(reinterpret_cast<const uint8_t *>(&p_qae_report_info->nonce), sizeof(p_qae_report_info->nonce), sha_handle);
        CHECK_SGX_ERROR_BREAK(sgx_ret);
        sgx_ret = sgx_sha384_update(reinterpret_cast<const uint8_t *>(p_appraisal_result_token), (uint32_t)strlen(p_appraisal_result_token), sha_handle);
        CHECK_SGX_ERROR_BREAK(sgx_ret);
        for (uint32_t i = 0; i < list_size; i++)
        {
            sgx_ret = sgx_sha384_update(policy_key_list[i], (uint32_t)strlen(reinterpret_cast<const char *>(policy_key_list[i])), sha_handle);
            CHECK_SGX_ERROR_BREAK(sgx_ret);
        }
        CHECK_SGX_ERROR_BREAK(sgx_ret);
        sgx_ret = sgx_sha384_update(reinterpret_cast<const uint8_t *>(&result), sizeof(result), sha_handle);
        CHECK_SGX_ERROR_BREAK(sgx_ret);

        if (p_quote && quote_size != 0)
        {
            sgx_ret = sgx_sha384_update(p_quote, quote_size, sha_handle);
            CHECK_SGX_ERROR_BREAK(sgx_ret);
        }

        sgx_ret = sgx_sha384_get_hash(sha_handle, reinterpret_cast<sgx_sha384_hash_t *>(&report_data));
        CHECK_SGX_ERROR_BREAK(sgx_ret);
    } while (0);

    if (sha_handle)
    {
        sgx_sha384_close(sha_handle);
    }
    if (sgx_ret != SGX_SUCCESS)
    {
        ret = (sgx_ret == SGX_ERROR_OUT_OF_MEMORY) ? SGX_QL_ERROR_OUT_OF_MEMORY : SGX_QL_ERROR_UNEXPECTED;
        return ret;
    }
    sgx_ret = sgx_create_report(&p_qae_report_info->app_enclave_target_info, &report_data, &qae_report);
    if (sgx_ret != SGX_SUCCESS)
    {
        return ret;
    }
    memcpy(&p_qae_report_info->qe_report, &qae_report, sizeof(qae_report));
    return SGX_QL_SUCCESS;
}

quote3_error_t qae_authenticate_policy_owner(const uint8_t *p_quote,
                                             uint32_t quote_size,
                                             const char *p_appraisal_result_token,
                                             const uint8_t **policy_key_list,
                                             uint32_t list_size,
                                             tee_policy_auth_result_t *result,
                                             sgx_ql_qe_report_info_t *p_qae_report_info)
{
    if ((p_quote != NULL && quote_size == 0) || (p_quote == NULL && quote_size != 0) ||
        (p_quote != NULL && quote_size != 0 && !sgx_is_within_enclave(p_quote, quote_size)))
    {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    size_t art_len;
    if (p_appraisal_result_token == NULL ||                                              // NULL guard (no read)
        !sgx_is_within_enclave(p_appraisal_result_token, 1) ||                          // safe to read ≥1 byte
        (art_len = strnlen(p_appraisal_result_token, MAX_POLICY_LEN + 1)) > MAX_POLICY_LEN || // bounded scan; reject if no NUL within limit
        !sgx_is_within_enclave(p_appraisal_result_token, art_len + 1))                  // full extent including NUL in EPC
    {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    // policy_key_list is declared `[in, count=list_size] const uint8_t **` in
    // qae.edl: edger8r deep-copies only the outer pointer array into EPC, so the
    // array itself is validated with sgx_is_within_enclave above (and list_size
    // is bounded by QAL_MAX_POLICY_KEY_LIST_SIZE to keep the multiplication
    // overflow-safe and the loop bounded; the same bound is enforced at the
    // public API in appraisal.cpp so callers see consistent behavior across
    // QAE/QVL paths). The individual policy_key_list[i] entries are still the
    // original host pointers (no inner [string] attribute), so they must be
    // validated against host memory with sgx_is_outside_enclave.
    if (policy_key_list == NULL || list_size == 0 || list_size > QAL_MAX_POLICY_KEY_LIST_SIZE ||
        !sgx_is_within_enclave(policy_key_list, list_size * sizeof(uint8_t *)))
    {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    for (uint32_t i = 0; i < list_size; i++)
    {
        if (policy_key_list[i] == NULL || !sgx_is_outside_enclave(policy_key_list[i], 1))
        {
            return SGX_QL_ERROR_INVALID_PARAMETER;
        }
    }
    // Reject unsigned appraisal result tokens in QAE
    quote3_error_t ret = verify_jwt_is_signed(p_appraisal_result_token);
    if (ret != SGX_QL_SUCCESS)
    {
        return ret;
    }

    ret = SGX_QL_ERROR_UNEXPECTED;
    uint8_t **tmp_key_policy_list = NULL;
    uint32_t i = 0;
 
    do
    {
        // Copy the policies to QAE before appraise
        tmp_key_policy_list = (uint8_t **)malloc(list_size * sizeof(uint8_t *));
        if (tmp_key_policy_list == NULL)
        {
            ret = SGX_QL_ERROR_OUT_OF_MEMORY;
            break;
        }
        memset(tmp_key_policy_list, 0, list_size * sizeof(uint8_t *));
        for (; i < list_size; i++)
        {
            tmp_key_policy_list[i] = safe_copy_to_enclave(policy_key_list[i], QAL_MAX_KEY_SIZE, &ret);
            if (ret != SGX_QL_SUCCESS)
            {
                break;
            }
        }
        if (i < list_size)
        {
            break;
        }
        try
        {
            ret = qal_to_quote3_error(qal_authenticate_policy_owner(p_quote, quote_size, p_appraisal_result_token,
                                                     (const char **)tmp_key_policy_list,
                                                     list_size, result));
            if (ret != SGX_QL_SUCCESS)
                break;
        }
        catch (...)
        {
            // Fall through to the unified cleanup block below the do{}while(0).
            ret = SGX_QL_ERROR_UNEXPECTED;
            break;
        }
        // Generate QAE report
        ret = generate_qae_report_for_auth_policy_owner(p_quote, quote_size, p_appraisal_result_token,
                                                       (const uint8_t **)tmp_key_policy_list,
                                                       list_size, *result, p_qae_report_info);
    } while (0);

    if (tmp_key_policy_list)
    {
        for (i = 0; i < list_size; i++)
        {
            if (tmp_key_policy_list[i])
            {
                free(tmp_key_policy_list[i]);
            }
        }
        free(tmp_key_policy_list);
    }

    return ret;
}