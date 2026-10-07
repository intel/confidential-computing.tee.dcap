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

#include <stdio.h>
#include <iostream>
#include <map>
#include <vector>
#include <string>
#include <assert.h>
#include <fstream>
#include <ctime>
#include <openssl/sha.h>
#ifndef QVL_ONLY
#include <sgx_uae_launch.h>
#include "sgx_urts.h"
#include "Enclave_u.h"
#else
#include <cstring>
#ifdef _MSC_VER
#include <windows.h>
#endif
#endif
#include <sgx_ql_quote.h>
#include "sgx_dcap_quoteverify.h"
#include <cstring>


#if SGX_QPL_LOGGING
#include "sgx_default_quote_provider.h"
#ifdef _MSC_VER
typedef quote3_error_t(*sgx_ql_set_logging_callback_t)(sgx_ql_logging_callback_t, sgx_ql_log_level_t);
#endif
#endif

#ifndef _MSC_VER

#define SAMPLE_ISV_ENCLAVE "enclave.signed.so"
#define DEFAULT_QUOTE "../QuoteGenerationSample/quote.dat"

#else

#define SAMPLE_ISV_ENCLAVE "enclave.signed.dll"
#define DEFAULT_QUOTE "..\\..\\..\\QuoteGenerationSample\\x64\\Debug\\quote.dat"
#define QPL_LIB_NAME "dcap_quoteprov.dll"
#define strncpy strncpy_s
#endif
#ifndef SGX_CDECL
#define SGX_CDECL
#endif

using namespace std;
#define log(msg, ...)                             \
    do                                            \
    {                                             \
        printf("[APP] " msg "\n", ##__VA_ARGS__); \
        fflush(stdout);                           \
    } while (0)

typedef union _supp_ver_t
{
    uint32_t version;
    struct
    {
        uint16_t major_version;
        uint16_t minor_version;
    };
} supp_ver_t;

constexpr inline uint8_t INTEL_ROOT_PUB_KEY[] =
#if defined(VERIFY_WITH_SBX) && defined(QVL_ONLY)
//Intel SandBox Root Public Key
//
{
    0x04, 0x4f, 0xfa, 0x0f, 0xfd, 0x56, 0x1c, 0xda, 0xd6, 0xc0, 0xf9, 0x8d, 0x30, 0x8c, 0x81,
    0x28, 0xc5, 0xb9, 0x27, 0xa2, 0x73, 0x32, 0xc8, 0xe8, 0xeb, 0x13, 0xf6, 0xbe, 0x42, 0xb5,
    0x71, 0xd6, 0x46, 0x6f, 0x53, 0xc6, 0x44, 0xff, 0xc2, 0xff, 0xc1, 0x02, 0x82, 0x20, 0xe4,
    0x9a, 0x49, 0x66, 0xcf, 0x02, 0xf3, 0x2e, 0x2f, 0xb4, 0xd3, 0x49, 0xbb, 0x2c, 0xba, 0xed,
    0x28, 0x90, 0x37, 0xa0, 0x2d
};
#elif defined(VERIFY_WITH_VAL) && defined(QVL_ONLY)
//Intel Validation Root Public Key
//
{
   0x04, 0x22, 0x9E, 0xB2, 0x65, 0x5A, 0xFA, 0x2D, 0xEE, 0xFB, 0x9D, 0xB0, 0xFB, 0x56, 0xEF,
   0x3E, 0x95, 0x88, 0x59, 0x99, 0x58, 0x0E, 0x1F, 0x2F, 0xE3, 0x43, 0x37, 0xF7, 0xC1, 0x64,
   0x5F, 0x0C, 0xD2, 0xBA, 0x08, 0xA6, 0x3A, 0xEB, 0x48, 0x18, 0xA7, 0x6C, 0x76, 0x51, 0x11,
   0x3A, 0x18, 0xB5, 0x93, 0xE7, 0x91, 0x61, 0xDA, 0xD5, 0xAC, 0x9F, 0xA5, 0x92, 0x64, 0x43,
   0x5B, 0x3C, 0xBB, 0x68, 0x04
};
#else
//Intel Root Public Key
//
{
    0x04, 0x0b, 0xa9, 0xc4, 0xc0, 0xc0, 0xc8, 0x61, 0x93, 0xa3, 0xfe, 0x23, 0xd6, 0xb0, 0x2c,
    0xda, 0x10, 0xa8, 0xbb, 0xd4, 0xe8, 0x8e, 0x48, 0xb4, 0x45, 0x85, 0x61, 0xa3, 0x6e, 0x70,
    0x55, 0x25, 0xf5, 0x67, 0x91, 0x8e, 0x2e, 0xdc, 0x88, 0xe4, 0x0d, 0x86, 0x0b, 0xd0, 0xcc,
    0x4e, 0xe2, 0x6a, 0xac, 0xc9, 0x88, 0xe5, 0x05, 0xa9, 0x53, 0x55, 0x8c, 0x45, 0x3f, 0x6b,
    0x09, 0x04, 0xae, 0x73, 0x94
};
#endif

constexpr inline tee_attestation_env_t att_env =
#if defined(VERIFY_WITH_SBX) && defined(QVL_ONLY)
    tee_attestation_env_t::TEE_ATT_ENV_SBX;
#elif defined(VERIFY_WITH_VAL) && defined(QVL_ONLY)
    tee_attestation_env_t::TEE_ATT_ENV_VAL;
#else
    tee_attestation_env_t::TEE_ATT_ENV_LIV;
#endif

const std::map<tee_attestation_env_t, std::string> att_env_map = {
    {tee_attestation_env_t::TEE_ATT_ENV_SBX, "SBX (Sandbox)"},
    {tee_attestation_env_t::TEE_ATT_ENV_VAL, "VAL (Validation)"},
    {tee_attestation_env_t::TEE_ATT_ENV_LIV, "LIV (Live)"}
};

// Thread-safe replacement for asctime(gmtime(...)); returned string has no trailing newline
string format_time_utc(time_t t)
{
    struct tm tm_buf;
#ifdef _MSC_VER
    gmtime_s(&tm_buf, &t);
#else
    gmtime_r(&t, &tm_buf);
#endif
    char buf[32];
    strftime(buf, sizeof(buf), "%a %b %d %H:%M:%S %Y", &tm_buf);
    return string(buf);
}

vector<uint8_t> readBinaryContent(const string &filePath)
{
    ifstream file(filePath, ios::binary);
    if (!file.is_open())
    {
        log("Error: Unable to open quote file %s", filePath.c_str());
        return {};
    }

    file.seekg(0, ios_base::end);
    streampos fileSize = file.tellg();

    file.seekg(0, ios_base::beg);
    vector<uint8_t> retVal(fileSize);
    file.read(reinterpret_cast<char *>(retVal.data()), fileSize);
    file.close();
    return retVal;
}
#define PATHSIZE 0x418U

/**
 * @param quote - ECDSA quote buffer
 * @param use_qve - Set quote verification mode
 *                   If true, quote verification will be performed by Intel QvE
 *                   If false, quote verification will be performed by untrusted QVL
 */

int ecdsa_quote_verification(vector<uint8_t> quote, bool use_qve)
{
#ifndef QVL_ONLY
    sgx_status_t sgx_ret = SGX_SUCCESS;
    sgx_ql_qe_report_info_t qve_report_info;
    int updated = 0;
    sgx_launch_token_t token = {0};
    unsigned char rand_nonce[16] = "59jslk201fgjmm;";
    quote3_error_t verify_qveid_ret = TEE_ERROR_UNEXPECTED;
    sgx_enclave_id_t eid = 0;
#else
    (void)use_qve;
#endif

    int ret = 0;
    time_t current_time = 0;
    quote3_error_t dcap_ret = TEE_ERROR_UNEXPECTED;
    uint32_t collateral_expiration_status = 1;
    sgx_ql_qv_result_t quote_verification_result = TEE_QV_RESULT_UNSPECIFIED;
    

    tee_supp_data_descriptor_t supp_data;

    // You can also set specify a major version in this structure, then we will always return supplemental data of the major version
    // set major verison to 0 means always return latest supplemental data
    memset(&supp_data, 0, sizeof(tee_supp_data_descriptor_t));

    supp_ver_t latest_ver;

 #ifndef QVL_ONLY
    // Trusted quote verification
    if (use_qve)
    {
        // set nonce
        //
        memcpy(qve_report_info.nonce.rand, rand_nonce, sizeof(rand_nonce));

        // get target info of SampleISVEnclave. QvE will target the generated report to this enclave.
        //
        sgx_ret = sgx_create_enclave(SAMPLE_ISV_ENCLAVE, SGX_DEBUG_FLAG, &token, &updated, &eid, NULL);
        if (sgx_ret != SGX_SUCCESS)
        {
            log("Error: Can't load SampleISVEnclave. 0x%04x", sgx_ret);
            return -1;
        }
        sgx_status_t get_target_info_ret;
        sgx_ret = ecall_get_target_info(eid, &get_target_info_ret, &qve_report_info.app_enclave_target_info);
        if (sgx_ret != SGX_SUCCESS || get_target_info_ret != SGX_SUCCESS)
        {
            log("Error in sgx_get_target_info. 0x%04x", get_target_info_ret);
            ret = -1;
            goto cleanup;
        }
        else
        {
            log("Info: get target info successfully returned.");
        }

        // call DCAP quote verify library to set QvE loading policy
        //
        dcap_ret = sgx_qv_set_enclave_load_policy(SGX_QL_DEFAULT);
        if (dcap_ret == TEE_SUCCESS)
        {
            log("Info: sgx_qv_set_enclave_load_policy successfully returned.");
        }
        else
        {
            log("Error: sgx_qv_set_enclave_load_policy failed: 0x%04x", dcap_ret);
            ret = -1;
            goto cleanup;
        }

        // call DCAP quote verify library to get supplemental latest version and data size
        // version is a combination of major_version and minor version
        // you can set the major version in 'supp_data.major_version' to get old version supplemental data
        // only support major_version 3 right now
        dcap_ret = tee_get_supplemental_data_version_and_size(quote.data(),
                                                              (uint32_t)quote.size(),
                                                              &latest_ver.version,
                                                              &supp_data.data_size);

        if (dcap_ret == TEE_SUCCESS && supp_data.data_size == sizeof(sgx_ql_qv_supplemental_t))
        {
            log("Info: tee_get_quote_supplemental_data_version_and_size successfully returned.");
            log("Info: latest supplemental data major version: %d, minor version: %d, size: %d", latest_ver.major_version, latest_ver.minor_version, supp_data.data_size);
            supp_data.p_data = (uint8_t *)malloc(supp_data.data_size);
            if (supp_data.p_data != NULL)
            {
                memset(supp_data.p_data, 0, supp_data.data_size);
            }

            // Just print error in sample
            //
            else
            {
                log("Error: Cannot allocate memory for supplemental data.");
                supp_data.data_size = 0;
            }
        }
        else
        {
            if (dcap_ret != TEE_SUCCESS)
                log("Error: tee_get_quote_supplemental_data_size failed: 0x%04x", dcap_ret);

            if (supp_data.data_size != sizeof(sgx_ql_qv_supplemental_t))
                log("Warning: Quote supplemental data size is different between DCAP QVL and QvE, please make sure you installed DCAP QVL and QvE from same release.");

            supp_data.data_size = 0;
        }

        // set current time. This is only for sample use, please use trusted time in product.
        //
        current_time = time(NULL);

        // call DCAP quote verify library for quote verification
        // here you can choose 'trusted' or 'untrusted' quote verification by specifying parameter '&qve_report_info'
        // if '&qve_report_info' is NOT NULL, this API will call Intel QvE to verify quote
        // if '&qve_report_info' is NULL, this API will call 'untrusted quote verify lib' to verify quote, this mode doesn't rely on SGX capable system, but the results can not be cryptographically authenticated
        dcap_ret = tee_verify_quote(
            quote.data(), (uint32_t)quote.size(),
            NULL,
            current_time,
            &collateral_expiration_status,
            &quote_verification_result,
            &qve_report_info,
            &supp_data);
        if (dcap_ret == TEE_SUCCESS)
        {
            log("Info: App: tee_verify_quote successfully returned.");
        }
        else
        {
            log("Error: App: tee_verify_quote failed: 0x%04x", dcap_ret);
            ret = -1;
            goto cleanup;
        }

        // Threshold of QvE ISV SVN. The ISV SVN of QvE used to verify quote must be greater or equal to this threshold
        // e.g. You can check latest QvE ISVSVN from QvE configuration file on Github
        // https://github.com/intel/SGXDataCenterAttestationPrimitives/blob/master/QuoteVerification/QvE/Enclave/linux/config.xml#L4
        // or you can get latest QvE ISVSVN in QvE Identity JSON file from
        // https://api.trustedservices.intel.com/sgx/certification/v4/qve/identity
        // Make sure you are using trusted & latest QvE ISV SVN as threshold
        // Warning: The function may return erroneous result if QvE ISV SVN has been modified maliciously.
        //
        sgx_isv_svn_t qve_isvsvn_threshold = 7;

        // call sgx_dcap_tvl API in SampleISVEnclave to verify QvE's report and identity
        //
        sgx_ret = sgx_tvl_verify_qve_report_and_identity(eid,
                                                         &verify_qveid_ret,
                                                         quote.data(),
                                                         (uint32_t)quote.size(),
                                                         &qve_report_info,
                                                         current_time,
                                                         collateral_expiration_status,
                                                         quote_verification_result,
                                                         supp_data.p_data,
                                                         supp_data.data_size,
                                                         qve_isvsvn_threshold);

        if (sgx_ret != SGX_SUCCESS || verify_qveid_ret != TEE_SUCCESS)
        {
            log("Error: Ecall: Verify QvE report and identity failed. 0x%04x", verify_qveid_ret);
            ret = -1;
            goto cleanup;
        }
        else
        {
            log("Info: Ecall: Verify QvE report and identity successfully returned.");
        }

        // check verification result
        //
        switch (quote_verification_result)
        {
        case TEE_QV_RESULT_OK:
            // check verification collateral expiration status
            // this value should be considered in your own attestation/verification policy
            //
            if (collateral_expiration_status == 0)
            {
                log("Info: App: Verification completed successfully.");
                ret = 0;
            }
            else
            {
                log("Warning: App: Verification completed, but collateral is out of date based on 'expiration_check_date' you provided.");
                ret = 1;
            }

            break;
        case TEE_QV_RESULT_CONFIG_NEEDED:
        case TEE_QV_RESULT_OUT_OF_DATE:
        case TEE_QV_RESULT_OUT_OF_DATE_CONFIG_NEEDED:
        case TEE_QV_RESULT_SW_HARDENING_NEEDED:
        case TEE_QV_RESULT_CONFIG_AND_SW_HARDENING_NEEDED:
        case TEE_QV_RESULT_TD_RELAUNCH_ADVISED:
        case TEE_QV_RESULT_TD_RELAUNCH_ADVISED_CONFIG_NEEDED:
            log("Warning: App: Verification completed with Non-terminal result: %x", quote_verification_result);
            ret = 1;
            break;
        case TEE_QV_RESULT_INVALID_SIGNATURE:
        case TEE_QV_RESULT_REVOKED:
        case TEE_QV_RESULT_UNSPECIFIED:
        default:
            log("Error: App: Verification completed with Terminal result: %x", quote_verification_result);
            ret = -1;
            break;
        }

        // check supplemental data if necessary
        //
        if (dcap_ret == TEE_SUCCESS && supp_data.p_data != NULL && supp_data.data_size > 0)
        {
            sgx_ql_qv_supplemental_t *p = (sgx_ql_qv_supplemental_t *)supp_data.p_data;

            // you can check supplemental data based on your own attestation/verification policy
            // here we only print supplemental data version for demo usage
            //
            log("Info: Supplemental data Major Version: %d", p->major_version);
            log("Info: Supplemental data Minor Version: %d", p->minor_version);

            // print SA list if exist, SA list is supported from version 3.1
            //
            if (p->version > 3 && strlen(p->sa_list) > 0)
            {
                log("Info: Advisory ID: %s", p->sa_list);
            }

            if (p->major_version == 3 && p->minor_version >= 5)
            {
                log("Info: Supplemental data tcb_status_current: %x", p->tcb_status_current);
                log("Info: Supplemental data tcb_date_current: %lld, %s", (long long)p->tcb_date_current, format_time_utc(p->tcb_date_current).c_str());
                log("Info: Strlen sa_list_current: %d", (uint32_t)strlen(p->sa_list_current));
                if (strlen(p->sa_list_current) > 0)
                {
                    log("Info: Supplemental data sa_list_current: %s", p->sa_list_current);
                }
            }
        }
    }
    // Untrusted quote verification
    else
#endif
    {
        // call DCAP quote verify library to get supplemental latest version and data size
        // version is a combination of major_version and minor version
        // you can set the major version in 'supp_data.major_version' to get old version supplemental data
        // only support major_version 3 right now
        dcap_ret = tee_get_supplemental_data_version_and_size(quote.data(),
                                                              (uint32_t)quote.size(),
                                                              &latest_ver.version,
                                                              &supp_data.data_size);

        if (dcap_ret == TEE_SUCCESS && supp_data.data_size == sizeof(sgx_ql_qv_supplemental_t))
        {
            log("Info: tee_get_quote_supplemental_data_version_and_size successfully returned.");
            log("Info: latest supplemental data major version: %d, minor version: %d, size: %d", latest_ver.major_version, latest_ver.minor_version, supp_data.data_size);
            supp_data.p_data = (uint8_t *)malloc(supp_data.data_size);
            if (supp_data.p_data != NULL)
            {
                memset(supp_data.p_data, 0, supp_data.data_size);
            }

            // Just print error in sample
            //
            else
            {
                log("Error: Cannot allocate memory for supplemental data.");
                supp_data.data_size = 0;
            }
        }
        else
        {
            if (dcap_ret != TEE_SUCCESS)
                log("Error: tee_get_quote_supplemental_data_size failed: 0x%04x", dcap_ret);

            if (supp_data.data_size != sizeof(sgx_ql_qv_supplemental_t))
                log("Warning: Quote supplemental data size is different between DCAP QVL and QvE, please make sure you installed DCAP QVL and QvE from same release.");

            supp_data.data_size = 0;
        }

        // set current time. This is only for sample purposes, in production mode a trusted time should be used.
        //
        current_time = time(NULL);

        static_assert(att_env == tee_attestation_env_t::TEE_ATT_ENV_LIV ||
                      att_env == tee_attestation_env_t::TEE_ATT_ENV_SBX ||
                      att_env == tee_attestation_env_t::TEE_ATT_ENV_VAL, "Invalid attestation environment");

        std::cout << "**********************************************************" << std::endl;
        std::cout << "[INFO] Using " << att_env_map.at(att_env) << " as attestation environment." << std::endl;
        std::cout << "**********************************************************" << std::endl;

        // call DCAP quote verify library for quote verification
        // here you can choose 'trusted' or 'untrusted' quote verification by specifying parameter '&qve_report_info'
        // if '&qve_report_info' is NOT NULL, this API will call Intel QvE to verify quote
        // if '&qve_report_info' is NULL, this API will call 'untrusted quote verify lib' to verify quote, this mode doesn't rely on SGX capable system, but the results can not be cryptographically authenticated
        if (att_env == tee_attestation_env_t::TEE_ATT_ENV_LIV) {
            dcap_ret = tee_verify_quote(quote.data(),
                                    static_cast<uint32_t>(quote.size()),
                                    nullptr,
                                    current_time,
                                    &collateral_expiration_status,
                                    &quote_verification_result,
                                    NULL,
                                    &supp_data);
        } else {
            dcap_ret = tee_verify_quote_env(quote.data(),
                                        static_cast<uint32_t>(quote.size()),
                                        nullptr,
                                        0,
                                        current_time,
                                        &collateral_expiration_status,
                                        &quote_verification_result,
                                        nullptr,
                                        &supp_data,
                                        att_env);
        }

        if (dcap_ret == TEE_SUCCESS)
        {
            log("Info: App: tee_verify_quote successfully returned.");
        }
        else
        {
            log("Error: App: tee_verify_quote failed: 0x%04x", dcap_ret);
            ret = -1;
            goto cleanup;
        }

        // check verification result
        //
        switch (quote_verification_result)
        {
        case TEE_QV_RESULT_OK:
            // check verification collateral expiration status
            // this value should be considered in your own attestation/verification policy
            //
            if (collateral_expiration_status == 0)
            {
                log("Info: App: Verification completed successfully.");
                ret = 0;
            }
            else
            {
                log("Warning: App: Verification completed, but collateral is out of date based on 'expiration_check_date' you provided.");
                ret = 1;
            }
            break;
        case TEE_QV_RESULT_CONFIG_NEEDED:
        case TEE_QV_RESULT_OUT_OF_DATE:
        case TEE_QV_RESULT_OUT_OF_DATE_CONFIG_NEEDED:
        case TEE_QV_RESULT_SW_HARDENING_NEEDED:
        case TEE_QV_RESULT_CONFIG_AND_SW_HARDENING_NEEDED:
        case TEE_QV_RESULT_TD_RELAUNCH_ADVISED:
        case TEE_QV_RESULT_TD_RELAUNCH_ADVISED_CONFIG_NEEDED:
            log("Warning: App: Verification completed with Non-terminal result: %x", quote_verification_result);
            ret = 1;
            break;
        case TEE_QV_RESULT_INVALID_SIGNATURE:
        case TEE_QV_RESULT_REVOKED:
        case TEE_QV_RESULT_UNSPECIFIED:
        default:
            log("Error: App: Verification completed with Terminal result: %x", quote_verification_result);
            ret = -1;
            break;
        }

        // check supplemental data if necessary
        //
        if (dcap_ret == TEE_SUCCESS && supp_data.p_data != NULL && supp_data.data_size > 0)
        {
            sgx_ql_qv_supplemental_t *p = (sgx_ql_qv_supplemental_t *)supp_data.p_data;

            // you can check supplemental data based on your own attestation/verification policy
            // here we only print supplemental data version for demo usage
            //
            log("Info: Supplemental data Major Version: %d", p->major_version);
            log("Info: Supplemental data Minor Version: %d", p->minor_version);

            // print SA list if exist, SA list is supported from version 3.1
            //
            if (p->version > 3 && strlen(p->sa_list) > 0)
            {
                log("Info: Advisory ID: %s", p->sa_list);
            }

            if (p->major_version == 3 && p->minor_version >= 5)
            {
                log("Info: Supplemental data tcb_status_current: %x", p->tcb_status_current);
                log("Info: Supplemental data tcb_date_current: %lld, %s", (long long)p->tcb_date_current, format_time_utc(p->tcb_date_current).c_str());
                log("Info: Strlen sa_list_current: %d", (uint32_t)strlen(p->sa_list_current));
                if (strlen(p->sa_list_current) > 0)
                {
                    log("Info: Supplemental data sa_list_current: %s", p->sa_list_current);
                }
            }

            // Verify if the digest of the public key present in the supplemental data matches the expected digest
            std::vector<uint8_t> supp_data_pub_key_dgst(SHA384_DIGEST_LENGTH);

            std::memcpy(&supp_data_pub_key_dgst[0], p->root_key_id, ROOT_KEY_ID_SIZE);

            std::vector<uint8_t> root_pub_key_dgst(SHA384_DIGEST_LENGTH);

            SHA384(INTEL_ROOT_PUB_KEY, sizeof(INTEL_ROOT_PUB_KEY), root_pub_key_dgst.data());

            if (supp_data_pub_key_dgst != root_pub_key_dgst)
            {
                std::cout << "[ERROR] Root public key's digest from supplemental data does not match the expected digest." << std::endl;
                ret = -1;
            } else {
                std::cout << "[INFO] Root public key's digest from supplemental data matches the expected digest." << std::endl;
            }
        }
    }

cleanup:
    if (supp_data.p_data != NULL)
    {
        free(supp_data.p_data);
    }

#ifndef QVL_ONLY
    if (eid)
    {
        sgx_destroy_enclave(eid);
    }
#endif

    return ret;
}

void usage()
{
    log("Usage:");
    log("\tPlease specify quote path, e.g. \"./app -quote <path/to/quote>\"");
    log("\t\tDefault quote path is %s when no command line args", DEFAULT_QUOTE);
}

#if SGX_QPL_LOGGING
void qpl_logger(sgx_ql_log_level_t level, const char *message)
{
    const string pre_qcnl = "[QCNL]";
    const string pre_qpl = "[QPL]";
    string msg(message);
    if (level == SGX_QL_LOG_INFO)
    {
        if (msg.find(pre_qcnl) == 0)
            msg.insert(pre_qcnl.length(), " Info: ");
        else if (msg.find(pre_qpl) == 0)
            msg.insert(pre_qcnl.length(), "Info: ");
        printf("%s", msg.c_str());
    }
    else if (level == SGX_QL_LOG_ERROR)
    {
        if (msg.find(pre_qcnl) == 0)
            msg.insert(pre_qcnl.length(), " Error: ");
        else if (msg.find(pre_qpl) == 0)
            msg.insert(pre_qcnl.length(), "Error: ");
        printf("%s", msg.c_str());
    }
}
#endif

/* Application entry */
int SGX_CDECL main(int argc, char *argv[])
{
    int ret = 0;
    vector<uint8_t> quote;
#if defined(_MSC_VER)
    HINSTANCE qpl_library_handle = NULL;
#endif

    char quote_path[PATHSIZE] = {'\0'};

    // Just for sample use, better to change solid command line args solution in production env
    if (argc != 1 && argc != 3)
    {
        usage();
        return 0;
    }

    if (argv[1] && argv[2])
    {
        if (!strcmp(argv[1], "-quote"))
        {
            strncpy(quote_path, argv[2], PATHSIZE - 1);
        }
    }

    if (*quote_path == '\0')
    {
        strncpy(quote_path, DEFAULT_QUOTE, PATHSIZE - 1);
    }

    // read quote from file
    //
    quote = readBinaryContent(quote_path);
    if (quote.empty())
    {
        usage();
        return -1;
    }

#if SGX_QPL_LOGGING
#if defined(_MSC_VER)
    qpl_library_handle = LoadLibrary(TEXT(QPL_LIB_NAME));
    if (qpl_library_handle != NULL) {
        sgx_ql_set_logging_callback_t p_sgx_ql_set_logging_callback = (sgx_ql_set_logging_callback_t)GetProcAddress(qpl_library_handle, "sgx_ql_set_logging_callback");
        if (NULL != p_sgx_ql_set_logging_callback) {
            p_sgx_ql_set_logging_callback(qpl_logger, static_cast<sgx_ql_log_level_t>(SGX_QPL_LOGGING - 1));
        }
        else {
            log("Warning: Failed to get address of sgx_ql_set_logging_callback: %lu\n", GetLastError());
        }
    }
    else {
        log("Warning: Your system does not have dcap_quoteprov.dll or sgx_default_qcnl_wrapper.dll: %lu\n", GetLastError());
    }
#else
    sgx_ql_set_logging_callback(qpl_logger, static_cast<sgx_ql_log_level_t>(SGX_QPL_LOGGING - 1));
#endif   
#endif

    log("Info: ECDSA quote path: %s", quote_path);

    // When building with QVL_ONLY = 0 (default), two different types of quote verification are demonstrated
    //    a. Trusted quote verification - quote is verified with Intel QvE
    //    b. Untrusted quote verification - quote is verified with Intel QVL (Quote Verification Library)
    //       This mode does not rely on an SGX/TDX capable system, but the results cannot be cryptographically authenticated
    // If built with QVL_ONLY = 1, only one type of quote verification will be demonstrated
    //    a. Untrusted quote verification - quote is verified with Intel QVL (Quote Verification Library)
    //       This mode does not rely on an SGX/TDX capable system, but the results cannot be cryptographically authenticated

#ifndef QVL_ONLY
    // Trusted quote verification, ignore error checking
    log("Trusted quote verification:");
    if (ecdsa_quote_verification(quote, true) != 0)
      ret = -1;

    printf("\n===========================================\n\n");
    // Unrusted quote verification, ignore error checking
    log("Untrusted quote verification:");

#else
    // Quote verification with QVL
    log("Quote verification with QVL, support both SGX and TDX quote:");
#endif

    if (ecdsa_quote_verification(quote, false) != 0)
      ret = -1;

#if defined(_MSC_VER)
    if (qpl_library_handle != NULL) {
        FreeLibrary(qpl_library_handle);
    }
#endif

    return ret;
}