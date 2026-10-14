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
#include <algorithm>
#include <stdexcept>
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

#define TDX_QUOTE_TYPE 0x81
typedef enum _tee_qv_report_type_t{
    UNKNOWN_REPORT_TYPE = 0,
    SGX_REPORT,
    TDX10_REPORT,
    TDX15_REPORT,
    TDX15EX_REPORT,
    TDX20_REPORT
} tee_qv_report_type_t;

// attestation environments
#define ENV_LIV "LIV"
#define ENV_SBX "SBX"
#define ENV_VAL "VAL"
#define DEFAULT_ENV ENV_LIV

// TD_TCB_LEVEL - the caller only wants to know the TCB Level of the TDX Module itself and not the attestation TCB
#define TCB_LEVEL_TYPE_MODULE_ONLY "TCB_ONLY"
// TD_SGX_ATTESTATION_TCB_LEVEL means the caller wants to include the SGX Enclaves (PCE and QE) in the tcb calculation
#define TCB_LEVEL_TYPE_SGX "SGX"
// TD_DICE_ATTESTATION_TCB_LEVEL means the caller wants to include the S3M Enclaves in the tcb calculation
#define TCB_LEVEL_TYPE_DICE "DICE"
#define DEFAULT_TCB_LEVEL_TYPE TCB_LEVEL_TYPE_MODULE_ONLY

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

//Intel Root Public Key in LIV
uint8_t INTEL_ROOT_PUB_KEY_LIV[] =
{
    0x04, 0x0b, 0xa9, 0xc4, 0xc0, 0xc0, 0xc8, 0x61, 0x93, 0xa3, 0xfe, 0x23, 0xd6, 0xb0, 0x2c,
    0xda, 0x10, 0xa8, 0xbb, 0xd4, 0xe8, 0x8e, 0x48, 0xb4, 0x45, 0x85, 0x61, 0xa3, 0x6e, 0x70,
    0x55, 0x25, 0xf5, 0x67, 0x91, 0x8e, 0x2e, 0xdc, 0x88, 0xe4, 0x0d, 0x86, 0x0b, 0xd0, 0xcc,
    0x4e, 0xe2, 0x6a, 0xac, 0xc9, 0x88, 0xe5, 0x05, 0xa9, 0x53, 0x55, 0x8c, 0x45, 0x3f, 0x6b,
    0x09, 0x04, 0xae, 0x73, 0x94
};
//Intel Root Public Key in SBX
uint8_t INTEL_ROOT_PUB_KEY_SBX[] =
{
    0x04, 0x4f, 0xfa, 0x0f, 0xfd, 0x56, 0x1c, 0xda, 0xd6, 0xc0, 0xf9, 0x8d, 0x30, 0x8c, 0x81,
    0x28, 0xc5, 0xb9, 0x27, 0xa2, 0x73, 0x32, 0xc8, 0xe8, 0xeb, 0x13, 0xf6, 0xbe, 0x42, 0xb5,
    0x71, 0xd6, 0x46, 0x6f, 0x53, 0xc6, 0x44, 0xff, 0xc2, 0xff, 0xc1, 0x02, 0x82, 0x20, 0xe4,
    0x9a, 0x49, 0x66, 0xcf, 0x02, 0xf3, 0x2e, 0x2f, 0xb4, 0xd3, 0x49, 0xbb, 0x2c, 0xba, 0xed,
    0x28, 0x90, 0x37, 0xa0, 0x2d
};

//Intel Root Public Key in VAL
uint8_t INTEL_ROOT_PUB_KEY_VAL[] =
{
   0x04, 0x22, 0x9E, 0xB2, 0x65, 0x5A, 0xFA, 0x2D, 0xEE, 0xFB, 0x9D, 0xB0, 0xFB, 0x56, 0xEF,
   0x3E, 0x95, 0x88, 0x59, 0x99, 0x58, 0x0E, 0x1F, 0x2F, 0xE3, 0x43, 0x37, 0xF7, 0xC1, 0x64,
   0x5F, 0x0C, 0xD2, 0xBA, 0x08, 0xA6, 0x3A, 0xEB, 0x48, 0x18, 0xA7, 0x6C, 0x76, 0x51, 0x11,
   0x3A, 0x18, 0xB5, 0x93, 0xE7, 0x91, 0x61, 0xDA, 0xD5, 0xAC, 0x9F, 0xA5, 0x92, 0x64, 0x43,
   0x5B, 0x3C, 0xBB, 0x68, 0x04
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

uint8_t hexCharToNibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    throw std::invalid_argument(std::string("Invalid hex char: ") + c);
}

size_t hexStringToArray(const std::string& hex, unsigned char* out, size_t outSize) {
    if (hex.size() % 2 != 0)
        throw std::invalid_argument("Hex string must have even length");

    size_t byteCount = hex.size() / 2;

    if (byteCount > outSize)
        throw std::out_of_range("Output buffer too small");

    for (size_t i = 0; i < hex.size(); i += 2) {
        out[i / 2] = (hexCharToNibble(hex[i]) << 4) | hexCharToNibble(hex[i + 1]);
    }

    return byteCount; // returns number of bytes written
}

std::string toHexStringFast(const unsigned char* data, size_t length) {
    const char hexChars[] = "0123456789abcdef";
    std::string result;
    result.reserve(length * 2);

    for (size_t i = 0; i < length; i++) {
        result += hexChars[(data[i] >> 4) & 0x0F];  // High nibble
        result += hexChars[data[i] & 0x0F];          // Low nibble
    }
    return result;
}

/**
 * @param quote - ECDSA quote buffer
 * @param environment - The attestation environment
 * @param tcbLevelType - The TCB level type
 * @param use_qve - Set quote verification mode
 *                   If true, quote verification will be performed by Intel QvE
 *                   If false, quote verification will be performed by untrusted QVL
 */

int ecdsa_quote_verification(vector<uint8_t> quote, tee_attestation_env_t environment, tee_tcb_level_type_t tcbLevelType, bool use_qve)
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
        if (environment != tee_attestation_env_t::TEE_ATT_ENV_LIV)
        {
            log("Warning: It is impossible to verify quote in trusted mode using environment different than LIV.");
            ret = 1;
            goto cleanup;
        }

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
        else
        {
            log("Info: No supplemental data returned.");
            ret = -1;
            goto cleanup;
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

        // call DCAP quote verify library for quote verification
        // here you can choose 'trusted' or 'untrusted' quote verification by specifying parameter '&qve_report_info'
        // if '&qve_report_info' is NOT NULL, this API will call Intel QvE to verify quote
        // if '&qve_report_info' is NULL, this API will call 'untrusted quote verify lib' to verify quote, this mode doesn't rely on SGX capable system, but the results can not be cryptographically authenticated
        if (environment == tee_attestation_env_t::TEE_ATT_ENV_LIV) {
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
                                        environment);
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
            goto cleanup;
        }

        // check supplemental data if necessary
        //
        sgx_ql_qv_supplemental_t *p = NULL;
        if (dcap_ret == TEE_SUCCESS && supp_data.p_data != NULL && supp_data.data_size > 0)
        {
            p = (sgx_ql_qv_supplemental_t *)supp_data.p_data;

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

            switch (environment)
            {
                case tee_attestation_env_t::TEE_ATT_ENV_LIV:
                    SHA384(INTEL_ROOT_PUB_KEY_LIV, sizeof(INTEL_ROOT_PUB_KEY_LIV), root_pub_key_dgst.data());
                    break;
                case tee_attestation_env_t::TEE_ATT_ENV_SBX:
                    SHA384(INTEL_ROOT_PUB_KEY_SBX, sizeof(INTEL_ROOT_PUB_KEY_SBX), root_pub_key_dgst.data());
                    break;
                case tee_attestation_env_t::TEE_ATT_ENV_VAL:
                    SHA384(INTEL_ROOT_PUB_KEY_VAL, sizeof(INTEL_ROOT_PUB_KEY_VAL), root_pub_key_dgst.data());
                    break;
                default:
                    log("Error: Unknown attestation environment.");
                    ret = -1;
                    goto cleanup;
            }

            if (supp_data_pub_key_dgst != root_pub_key_dgst)
            {
                log("Error: Root public key's digest from supplemental data does not match the expected digest.");
                ret = -1;
                goto cleanup;
            } else {
                log("Info: Root public key's digest from supplemental data matches the expected digest.");
            }
        }
        else
        {
            log("Info: No supplemental data returned.");
            ret = -1;
            goto cleanup;
        }

        //input parameters for tee_evaluate_tcb based on supplemental data
        tee_platform_tcb_info_t p_platform_tcb_info;
        uint8_t * p_tcb_level_collateral = NULL;
        p_platform_tcb_info.type = tcbLevelType;
        if (tcbLevelType != TD_SGX_ATTESTATION_TCB_LEVEL)
        {
            p_platform_tcb_info.sgx_pce_svn = 0;
            p_platform_tcb_info.sgx_tdqe_svn = 0;
        }

        // Only support TDX with Mig TD quotes for tee_evaluate_tcb
        if (p->major_version == 3 && p->minor_version >= 6 && p->tee_type == TDX_QUOTE_TYPE && p->tee_report_type == TDX15EX_REPORT)
        {
            // model is stored in tdx_init_tee_fmspc as hex string
            std::string tdx_init_tee_fmspc_le_s(reinterpret_cast<const char *>(p->tdx_init_tee_fmspc), sizeof(p->tdx_init_tee_fmspc));
            log("\tmodel/tdx_init_tee_fmspc: %s", tdx_init_tee_fmspc_le_s.c_str());
            strcpy((char*)p_platform_tcb_info.model, tdx_init_tee_fmspc_le_s.c_str());

            // tee_evaluate_tcb expects data in Little Endian
            string tdx_init_cpu_svn_le_s = toHexStringFast(p->tdx_init_cpu_svn, sizeof(p->tdx_init_cpu_svn));
            log("\tplatform_cpusvn/tdx_init_cpu_svn: %s", tdx_init_cpu_svn_le_s.c_str());
            unsigned char cpu_svn[sizeof(tee_cpu_svn_t)];
            hexStringToArray(tdx_init_cpu_svn_le_s, cpu_svn, sizeof(tee_cpu_svn_t));
            memcpy(p_platform_tcb_info.platform_cpusvn.svn, cpu_svn, sizeof(tee_cpu_svn_t));

            string tdx_init_tee_tcb_svn_le_s = toHexStringFast(p->tdx_init_tee_tcb_svn, sizeof(p->tdx_init_tee_tcb_svn));
            log("\tplatform_tdx_tcb_svn/tdx_init_tee_tcb_svn: %s", tdx_init_tee_tcb_svn_le_s.c_str());
            unsigned char tcb_svn[sizeof(tee_tcb_svn_t)];
            hexStringToArray(tdx_init_tee_tcb_svn_le_s, tcb_svn, sizeof(tee_tcb_svn_t));
            memcpy(p_platform_tcb_info.platform_tdx_tcb_svn.tcb_svn, tcb_svn, sizeof(tee_tcb_svn_t));

            if (tcbLevelType == TD_SGX_ATTESTATION_TCB_LEVEL)
            {
                p_platform_tcb_info.sgx_pce_svn = p->tcb_pce_isvsvn;
                p_platform_tcb_info.sgx_tdqe_svn = p->sgx_tdqe_svn;
            }

            //output parameters for tee_evaluate_tcb
            time_t tcb_date;
            sgx_ql_qv_result_t tcb_status;
            char advisory_id_list[MAX_SA_LIST_SIZE] = {};

            dcap_ret = tee_evaluate_tcb(
                &p_platform_tcb_info,
                p_tcb_level_collateral,
                &environment,
                current_time,
                &collateral_expiration_status,
                &tcb_status,
                &tcb_date,
                advisory_id_list);

            if(dcap_ret ==  TEE_SUCCESS)
            {
                log("Info: tee_evaluate_tcb successfully returned.");
                if (collateral_expiration_status == 0 && tcb_status == TEE_QV_RESULT_OK)
                {
                    log("Info: TCB evaluation completed successfully.");
                    ret = 0;
                }
                else
                {
                    log("Warning: TCB evaluation completed, but collateral is out of date based on 'collateral_expiration_status'");
                    log("or tcb_status is not TEE_QV_RESULT_OK.");
                    ret = 1;
                }
                log("      tcb_status: %x", tcb_status);
                log("      tcb_date: %lld, %s", (long long)tcb_date, format_time_utc(tcb_date).c_str());
                log("      length of advisory_id_list: %d", (uint32_t)strlen(advisory_id_list));
                if (strlen(advisory_id_list) > 0)
                {
                    log("      advisory_id_list: %s", advisory_id_list);
                }
            }
            else
            {
                log("Error: tee_evaluate_tcb failed: 0x%04x", dcap_ret);
                ret = -1;
                goto cleanup;
            }
        }
        else
        {
            log("Info: Supplemental data doesn't contain data to evaluate TCB.");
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
#ifdef TEE_ATT_ENV
    log("\tPlease specify quote path, e.g. \"./app -quote <path/to/quote> -env <%s|%s|%s> -tcb_level_type <%s|%s|%s>\"", ENV_LIV, ENV_SBX, ENV_VAL, TCB_LEVEL_TYPE_MODULE_ONLY, TCB_LEVEL_TYPE_SGX, TCB_LEVEL_TYPE_DICE);
#else
    log("\tPlease specify quote path, e.g. \"./app -quote <path/to/quote> -tcb_level_type <%s|%s|%s>\"", TCB_LEVEL_TYPE_MODULE_ONLY, TCB_LEVEL_TYPE_SGX, TCB_LEVEL_TYPE_DICE);
#endif
    log("\t\tDefault quote path is %s", DEFAULT_QUOTE);
#ifdef TEE_ATT_ENV
    log("\t\tDefault environment is %s", DEFAULT_ENV);
#endif
    log("\t\tDefault TCB level type is %s", DEFAULT_TCB_LEVEL_TYPE);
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

    std::string quote_path = DEFAULT_QUOTE;
    std::string env = DEFAULT_ENV;
    const std::map<std::string, tee_attestation_env_t> envMap = {
        {ENV_LIV, tee_attestation_env_t::TEE_ATT_ENV_LIV},
        {ENV_SBX, tee_attestation_env_t::TEE_ATT_ENV_SBX},
        {ENV_VAL, tee_attestation_env_t::TEE_ATT_ENV_VAL}
    };
    tee_attestation_env_t environment = envMap.at(env);
    std::string tcbLevelType_s = DEFAULT_TCB_LEVEL_TYPE;
    const std::map<std::string, tee_tcb_level_type_t> tcbLevelTypeMap = {
        {TCB_LEVEL_TYPE_MODULE_ONLY, tee_tcb_level_type_t::TD_TCB_LEVEL},
        {TCB_LEVEL_TYPE_SGX, tee_tcb_level_type_t::TD_SGX_ATTESTATION_TCB_LEVEL},
        {TCB_LEVEL_TYPE_DICE, tee_tcb_level_type_t::TD_DICE_ATTESTATION_TCB_LEVEL}
    };
    tee_tcb_level_type_t tcbLevelType = tcbLevelTypeMap.at(tcbLevelType_s);

    // Just for sample use, better to change solid command line args solution in production env
    if (argc != 1 && argc != 3 && argc != 5 && argc != 7)
    {
        usage();
        return 0;
    }

    // Parse command-line arguments
    for (int i = 1; i < argc; ++i)
    {
        if (strcmp(argv[i], "-quote") == 0)
        {
            if (i + 1 < argc)
            {
                quote_path = argv[++i];
            }
            else
            {
                log("Error: -quote requires a value.");
                usage();
                return -1;
            }
        }
#ifdef TEE_ATT_ENV
        else if (strcmp(argv[i], "-env") == 0)
        {
            if (i + 1 < argc)
            {
                env = argv[++i];
                if (envMap.find(env) == envMap.end())
                {
                    std::string separator = "";
                    std::string envs = "";
                    for (const auto& pair : envMap)
                    {
                        envs += separator + pair.first;
                        separator = "|";
                    }
                    log("Error: Invalid -env value: \"%s\". Allowed values are: %s.", env.c_str(), envs.c_str());
                    usage();
                    return -1;
                }
                else
                {
                    auto it = envMap.find(env);
                    if (it != envMap.end()) {
                        environment = it->second;
                    }
                }
            }
            else
            {
                log("Error: -env requires a value.");
                usage();
                return -1;
            }
        }
#endif
        else if (strcmp(argv[i], "-tcb_level_type") == 0)
        {
            if (i + 1 < argc)
            {
                tcbLevelType_s = argv[++i];
                auto it = tcbLevelTypeMap.find(tcbLevelType_s);
                if (it != tcbLevelTypeMap.end())
                {
                    tcbLevelType = it->second;
                }
                else
                {
                    log("Error: Invalid -tcb_level_type value: \"%s\". Allowed values are: TCB_ONLY|SGX|DICE.", tcbLevelType_s.c_str());
                    usage();
                    return -1;
                }
            }
            else
            {
                log("Error: -tcb_level_type requires a value.");
                usage();
                return -1;
            }
        }
        else
        {
            log("Error: Unknown parameter: %s", argv[i]);
            usage();
            return -1;
        }
    }

    // read quote from file
    //
    quote = readBinaryContent(quote_path.c_str());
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
            log("Warning: Failed to get address of sgx_ql_set_logging_callback: %lu", GetLastError());
        }
    }
    else {
        log("Warning: Your system does not have dcap_quoteprov.dll or sgx_default_qcnl_wrapper.dll: %lu", GetLastError());
    }
#else
    sgx_ql_set_logging_callback(qpl_logger, static_cast<sgx_ql_log_level_t>(SGX_QPL_LOGGING - 1));
#endif
#endif

    log("Info: ECDSA quote path: %s", quote_path.c_str());
    log("Info: Environment : %s", env.c_str());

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
    if (ecdsa_quote_verification(quote, environment, tcbLevelType, true) != 0)
      ret = -1;

    printf("\n===========================================\n\n");
    // Untrusted quote verification, ignore error checking
    log("Untrusted quote verification:");

#else
    // Quote verification with QVL
    log("Info: Quote verification with QVL, support both SGX and TDX quote:");
#endif

    if (ecdsa_quote_verification(quote, environment, tcbLevelType, false) != 0)
      ret = -1;

#if defined(_MSC_VER)
    if (qpl_library_handle != NULL) {
        FreeLibrary(qpl_library_handle);
    }
#endif

    return ret;
}