/*
 * Copyright(c) 2011-2026 Intel Corporation
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/*
 * L2 "QvlCore": the JWT-free quote verification API and its helpers.
 *
 * Owns sgx_qve_verify_quote, sgx_qve_get_quote_supplemental_data_size/_version
 * and get_fmspc_ca_from_quote (seen under the sgx_qvl_ and qvl_ prefixes in the
 * untrusted build).
 *
 * For now this file is #included by qve.cpp rather than compiled on its own, to
 * keep the generated code identical to the pre-split qve.cpp. It is therefore
 * not standalone yet: a build that globs *.cpp would pick it up twice and hit
 * duplicate symbols. Separate compilation is left to a later step.
 */

#ifndef SERVTD_ATTEST
#ifndef SGX_TRUSTED
#define get_fmspc_ca_from_quote qvl_get_fmspc_ca_from_quote
#define sgx_qve_verify_quote sgx_qvl_verify_quote
#define sgx_qve_get_quote_supplemental_data_size sgx_qvl_get_quote_supplemental_data_size
#define sgx_qve_get_quote_supplemental_data_version sgx_qvl_get_quote_supplemental_data_version
#define tee_qve_verify_quote_qvt tee_qvl_verify_quote_qvt
#include "sgx_dcap_qv_internal.h"
#define memset_s(a,b,c,d) memset(a,c,d)
#define memcpy_s(a,b,c,d) (memcpy(a,c,b) && 0)
#define sgx_is_within_enclave(a,b) (1)
#else //SGX_TRUSTED
#include "qve_t.h"
#include <mbusafecrt.h>
#include <sgx_tcrypto.h>
#include <sgx_trts.h>
#include <sgx_utils.h>
#endif //SGX_TRUSTED
#else //SERVTD_ATTEST
#include "sgx_dcap_qv_internal.h"
#include <sgx_quote_4.h>
#include <sgx_quote_5.h>
#define memset_s(a,b,c,d) memset(a,c,d)
#define memcpy_s(a,b,c,d) (memcpy(a,c,b) && 0)
#endif //SERVTD_ATTEST

#ifdef SERVTD_ATTEST
#ifndef SGX_TRUSTED
#define SGX_TRUSTED
#endif //SGX_TRUSTED
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wredundant-decls"  //FIXME(pre-existing): abort()/sgx_register_exception_handler()/mbsnrtowcs()/wcsnrtombs() decls are redundant and already coming from std headers. If OURS are to prevail, they should be included FIRST (ideally avoid redundant decls in the first place).
#include "servtd_utils.h"
#include "servtd_qve_utils.h"
#include <string>  //Advance-include <string> within warning-silenced region, for the later include (few lines down) to be no-op.
#pragma GCC diagnostic pop
#include "tdx_verify.h"
#include "servtd_com.h"
#define EXPORT_API __attribute__ ((visibility("default")))
#define SGX_TD_VERIFY_ERROR(x)              (0x000000FF&(x))
#endif //SERVTD_ATTEST

// Unconditional, but #undef first so the repeat in the carved files cannot warn.
#undef __STDC_WANT_LIB_EXT1__
#define __STDC_WANT_LIB_EXT1__ 1
#include <string>
#include <cstring>
#include <array>
#include <algorithm>
#include <type_traits>
#include <vector>
#include "QuoteVerification/Quote.h"
#include "PckParser/CrlStore.h"
#include "CertVerification/CertificateChain.h"
#include "CertVerification/X509Constants.h"
#include "Utils/TimeUtils.h"
#include "SgxEcdsaAttestation/AttestationParsers.h"
#include <sgx_qve_header.h>
#include "sgx_qve_def.h"
#include "qve_logic.h"

#include <openssl/provider.h>



static int SGXSSL_init(void)
{
    // Given QvE is single-threaded, this function isn't protected by any
    // synchronzation mechanism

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

using namespace intel::sgx::dcap;
using namespace intel::sgx::dcap::parser;
using namespace intel::sgx::dcap::constants;

//Intel Root Public Key
//
const uint8_t INTEL_ROOT_PUB_KEY[] = {
    0x04, 0x0b, 0xa9, 0xc4, 0xc0, 0xc0, 0xc8, 0x61, 0x93, 0xa3, 0xfe, 0x23, 0xd6, 0xb0, 0x2c,
    0xda, 0x10, 0xa8, 0xbb, 0xd4, 0xe8, 0x8e, 0x48, 0xb4, 0x45, 0x85, 0x61, 0xa3, 0x6e, 0x70,
    0x55, 0x25, 0xf5, 0x67, 0x91, 0x8e, 0x2e, 0xdc, 0x88, 0xe4, 0x0d, 0x86, 0x0b, 0xd0, 0xcc,
    0x4e, 0xe2, 0x6a, 0xac, 0xc9, 0x88, 0xe5, 0x05, 0xa9, 0x53, 0x55, 0x8c, 0x45, 0x3f, 0x6b,
    0x09, 0x04, 0xae, 0x73, 0x94
};


/**
 * Map Status error code to quote3_error_t error code.
 *
 * @param status_err[IN] - Status error code.
 *
 * @return quote3_error_t that matches status_err.
*
 **/
static quote3_error_t status_error_to_quote3_error(Status status_err) {

    switch (status_err)
    {
    case STATUS_OK:
    case STATUS_TCB_TD_RELAUNCH_ADVISED:
    case STATUS_TCB_TD_RELAUNCH_ADVISED_CONFIGURATION_NEEDED:
        return SGX_QL_SUCCESS;
    case STATUS_MISSING_PARAMETERS:
    case STATUS_INVALID_PARAMETER:
        return SGX_QL_ERROR_INVALID_PARAMETER;
    case STATUS_UNSUPPORTED_QUOTE_FORMAT:
        return SGX_QL_QUOTE_FORMAT_UNSUPPORTED;
    case STATUS_INVALID_QE_REPORT_SIGNATURE:
        return SGX_QL_QE_REPORT_INVALID_SIGNATURE;
    case STATUS_SGX_ENCLAVE_REPORT_UNSUPPORTED_FORMAT:
        return SGX_QL_QE_REPORT_UNSUPPORTED_FORMAT;
    case STATUS_UNSUPPORTED_PCK_CERT_FORMAT:
    case STATUS_UNSUPPORTED_CERT_FORMAT:
        return SGX_QL_PCK_CERT_UNSUPPORTED_FORMAT;
    case STATUS_INVALID_PCK_CERT:
    case STATUS_SGX_PCK_CERT_CHAIN_UNTRUSTED:
    case STATUS_SGX_ROOT_CA_UNTRUSTED:
        return SGX_QL_PCK_CERT_CHAIN_ERROR;
    case STATUS_UNSUPPORTED_TCB_INFO_FORMAT:
    case STATUS_SGX_TCB_INFO_UNSUPPORTED_FORMAT:
    case STATUS_SGX_TCB_INFO_INVALID:
        return SGX_QL_TCBINFO_UNSUPPORTED_FORMAT;
    case STATUS_TCB_NOT_SUPPORTED:
        return SGX_QL_TCB_NOT_SUPPORTED;
    case STATUS_TCB_INFO_MISMATCH:
        return SGX_QL_TCBINFO_MISMATCH;
    case STATUS_SGX_QE_IDENTITY_UNSUPPORTED_FORMAT:
        return SGX_QL_QEIDENTITY_UNSUPPORTED_FORMAT;
    case STATUS_SGX_QE_IDENTITY_INVALID:
    case STATUS_QE_IDENTITY_MISMATCH:
    case STATUS_SGX_ENCLAVE_REPORT_MISCSELECT_MISMATCH:
    case STATUS_SGX_ENCLAVE_REPORT_ATTRIBUTES_MISMATCH:
    case STATUS_SGX_ENCLAVE_REPORT_MRENCLAVE_MISMATCH:
    case STATUS_SGX_ENCLAVE_REPORT_MRSIGNER_MISMATCH:
    case STATUS_SGX_ENCLAVE_REPORT_ISVPRODID_MISMATCH:
        return SGX_QL_QEIDENTITY_MISMATCH;
    case STATUS_TCB_OUT_OF_DATE:
        return SGX_QL_TCB_OUT_OF_DATE;
    case STATUS_TCB_CONFIGURATION_NEEDED:
        return SGX_QL_TCB_CONFIGURATION_NEEDED;
    case STATUS_TCB_OUT_OF_DATE_CONFIGURATION_NEEDED:
        return SGX_QL_TCB_OUT_OF_DATE_CONFIGURATION_NEEDED;
    case STATUS_SGX_ENCLAVE_IDENTITY_OUT_OF_DATE:
        return SGX_QL_SGX_ENCLAVE_IDENTITY_OUT_OF_DATE;
    case STATUS_SGX_ENCLAVE_REPORT_ISVSVN_OUT_OF_DATE:
        return SGX_QL_SGX_ENCLAVE_REPORT_ISVSVN_OUT_OF_DATE;
    case STATUS_QE_IDENTITY_OUT_OF_DATE:
        return SGX_QL_QE_IDENTITY_OUT_OF_DATE;
    case STATUS_SGX_TCB_INFO_EXPIRED:
        return SGX_QL_SGX_TCB_INFO_EXPIRED;
    case STATUS_SGX_PCK_CERT_CHAIN_EXPIRED:
        return SGX_QL_SGX_PCK_CERT_CHAIN_EXPIRED;
    case STATUS_SGX_CRL_EXPIRED:
        return SGX_QL_SGX_CRL_EXPIRED;
    case STATUS_SGX_SIGNING_CERT_CHAIN_EXPIRED:
        return SGX_QL_SGX_SIGNING_CERT_CHAIN_EXPIRED;
    case STATUS_SGX_ENCLAVE_IDENTITY_EXPIRED:
        return SGX_QL_SGX_ENCLAVE_IDENTITY_EXPIRED;
    case STATUS_PCK_REVOKED:
    case STATUS_SGX_PCK_REVOKED:
    case STATUS_SGX_INTERMEDIATE_CA_REVOKED:
    case STATUS_SGX_TCB_SIGNING_CERT_REVOKED:
        return SGX_QL_PCK_REVOKED;
    case STATUS_TCB_REVOKED:
    case STATUS_SGX_ENCLAVE_REPORT_ISVSVN_REVOKED:
        return SGX_QL_TCB_REVOKED;
    case STATUS_UNSUPPORTED_QE_CERTIFICATION:
    case STATUS_UNSUPPORTED_QE_CERTIFICATION_DATA_TYPE:
        return SGX_QL_QUOTE_CERTIFICATION_DATA_UNSUPPORTED;
    case STATUS_SGX_ENCLAVE_IDENTITY_UNSUPPORTED_FORMAT:
    case STATUS_SGX_ENCLAVE_IDENTITY_INVALID:
    case STATUS_SGX_ENCLAVE_IDENTITY_UNSUPPORTED_VERSION:
    case STATUS_UNSUPPORTED_QE_IDENTITY_FORMAT:
    case STATUS_SGX_ENCLAVE_IDENTITY_INVALID_SIGNATURE:
        return SGX_QL_QEIDENTITY_CHAIN_ERROR;
    case STATUS_TCB_INFO_INVALID_SIGNATURE:
    case STATUS_SGX_TCB_SIGNING_CERT_CHAIN_UNTRUSTED:
        return SGX_QL_TCBINFO_CHAIN_ERROR;
    case STATUS_TCB_SW_HARDENING_NEEDED:
        return SGX_QL_TCB_SW_HARDENING_NEEDED;
    case STATUS_TCB_CONFIGURATION_AND_SW_HARDENING_NEEDED:
        return SGX_QL_TCB_CONFIGURATION_AND_SW_HARDENING_NEEDED;
    case STATUS_TDX_MODULE_MISMATCH:
        return SGX_QL_TDX_MODULE_MISMATCH;
    case STATUS_INVALID_QUOTE_SIGNATURE:
    case STATUS_SGX_CRL_INVALID_SIGNATURE:
    case STATUS_SGX_QE_IDENTITY_INVALID_SIGNATURE:
        return SGX_QL_RESULT_INVALID_SIGNATURE;
    default:
        return SGX_QL_ERROR_UNEXPECTED;
    }
}

/**
 * Map Status error code to sgx_ql_qv_result_t.
 *
 * @param status_err[IN] - Status error code.
 *
 * @return sgx_ql_qv_result_t that matches status_err.
 *
 **/
static sgx_ql_qv_result_t status_error_to_ql_qve_result(Status status_err) {
    switch (status_err)
    {
    case STATUS_OK:
        return SGX_QL_QV_RESULT_OK;
    case STATUS_SGX_ENCLAVE_IDENTITY_INVALID_SIGNATURE:
    case STATUS_SGX_QE_IDENTITY_INVALID_SIGNATURE:
    case STATUS_INVALID_QUOTE_SIGNATURE:
    case STATUS_INVALID_QE_REPORT_SIGNATURE:
    case STATUS_SGX_CRL_INVALID_SIGNATURE:
    case STATUS_TCB_INFO_INVALID_SIGNATURE:
        return SGX_QL_QV_RESULT_INVALID_SIGNATURE;
    case STATUS_PCK_REVOKED:
    case STATUS_TCB_REVOKED:
    case STATUS_SGX_TCB_SIGNING_CERT_REVOKED:
    case STATUS_SGX_PCK_REVOKED:
    case STATUS_SGX_INTERMEDIATE_CA_REVOKED:
        return SGX_QL_QV_RESULT_REVOKED;
    case STATUS_TCB_CONFIGURATION_NEEDED:
        return SGX_QL_QV_RESULT_CONFIG_NEEDED;
    case STATUS_TCB_OUT_OF_DATE_CONFIGURATION_NEEDED:
        return SGX_QL_QV_RESULT_OUT_OF_DATE_CONFIG_NEEDED;
    case STATUS_TCB_OUT_OF_DATE:
    case STATUS_SGX_ENCLAVE_IDENTITY_OUT_OF_DATE:
    case STATUS_SGX_ENCLAVE_REPORT_ISVSVN_OUT_OF_DATE:
    case STATUS_QE_IDENTITY_OUT_OF_DATE:
        return SGX_QL_QV_RESULT_OUT_OF_DATE;
    case STATUS_TCB_SW_HARDENING_NEEDED:
        return SGX_QL_QV_RESULT_SW_HARDENING_NEEDED;
    case STATUS_TCB_CONFIGURATION_AND_SW_HARDENING_NEEDED:
        return SGX_QL_QV_RESULT_CONFIG_AND_SW_HARDENING_NEEDED;
    case STATUS_TCB_TD_RELAUNCH_ADVISED:
        return TEE_QV_RESULT_TD_RELAUNCH_ADVISED;
    case STATUS_TCB_TD_RELAUNCH_ADVISED_CONFIGURATION_NEEDED:
        return TEE_QV_RESULT_TD_RELAUNCH_ADVISED_CONFIG_NEEDED;
    default:
        return SGX_QL_QV_RESULT_UNSPECIFIED;
    }
}

/**
 * Check the CRL is PEM encoding or not
 *
 **/
static bool check_pem_crl(char *crl, uint32_t size)
{
    if (crl == NULL || size < CRL_MIN_SIZE)
        return false;

    if (strncmp(crl, PEM_CRL_PREFIX, PEM_CRL_PREFIX_SIZE) == 0)
        return true;

    return false;
}

/**
 * Check the CRL is hex string or not
 *
 **/
static bool check_hex_crl(char *crl, uint32_t size)
{
    if (crl == NULL || size < CRL_MIN_SIZE)
        return false;

    //only check length = size-1, as the last item may be nul terminator
    for (uint32_t i = 0; i < size - 1; i++) {
        if (!isxdigit(static_cast<unsigned char>(crl[i]))) {
            return false;
        }
    }

    return true;
}

/**
 * Convert char to hex string
 *
 **/
static std::string byte_to_hexstring(const uint8_t* data, size_t len, bool big_endian)
{
    if(data == NULL || len == 0){
       return {};
    }
    std::vector<uint8_t> tmp_vec(data, data + len);
    if(big_endian){
        reverse(tmp_vec.begin(), tmp_vec.end());    //align the endian in the appraisal
    }
    return bytesToHexString(tmp_vec);

}

#ifdef SERVTD_ATTEST

int getTdxModuleTcblevel(const json::TcbInfo* tcbInfo,
    const Quote& quote, uint8_t& tcbLevel)
{
    const auto& tdxModuleVersion = quote.getTeeTcbSvn()[1];
    const auto& tdxModuleIsvSvn = quote.getTeeTcbSvn()[0];
    tcbLevel = 0;

    if (quote.getHeader().version > constants::QUOTE_VERSION_3 && tdxModuleVersion == 0)
    {
        return 0;
    }

    const std::string tdxModuleIdentityId = "TDX_" + bytesToHexString({ tdxModuleVersion });

    const auto& found = std::find_if(tcbInfo->getTdxModuleIdentities().begin(),
        tcbInfo->getTdxModuleIdentities().end(),
        [&](const auto& tdxModuleIdentity)
        {
            std::string id = tdxModuleIdentity.getId();
            std::transform(id.begin(), id.end(), id.begin(),
                ::toupper); // convert to uppercase
            return (id == tdxModuleIdentityId);
        });
    if (found == std::end(tcbInfo->getTdxModuleIdentities())) {
        return -1;
    }
    const auto& foundTdxModuleTcbLevel = std::find_if(found->getTcbLevels().begin(),
        found->getTcbLevels().end(),
        [&](const auto& tdxModuleTcbLevel)
        {
            return tdxModuleIsvSvn >= tdxModuleTcbLevel.getTcb().getIsvSvn();
        });
    if (foundTdxModuleTcbLevel == std::end(found->getTcbLevels()))
    {
        return -1;
    }
    tcbLevel = static_cast<uint8_t>(foundTdxModuleTcbLevel->getTcb().getIsvSvn());
    return 0;
}
#endif //SERVTD_ATTEST

/**
 * Given a quote with cert type 5, extract PCK Cert chain and return it.
 * @param p_quote[IN] - Pointer to a quote buffer.
 * @param quote_size[IN] - Size of input quote buffer.
 * @param p_pck_cert_chain_size[OUT] - Pointer to a extracted chain size.
 * @param pp_pck_cert_chain[OUT] - Pointer to a pointer to a buffer to write PCK Cert chain to.
 *
 * @return quote3_error_t code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 *      - SGX_QL_PCK_CERT_UNSUPPORTED_FORMAT
 *      - SGX_QL_QUOTE_CERTIFICATION_DATA_UNSUPPORTED
 *      - SGX_QL_ERROR_UNEXPECTED
 **/
static quote3_error_t extract_chain_from_quote(const uint8_t *p_quote,
    uint32_t quote_size,
    uint32_t* p_pck_cert_chain_size,
    uint8_t** pp_pck_cert_chain) {

    if (p_quote == NULL || quote_size < QUOTE_MIN_SIZE || p_pck_cert_chain_size == NULL || pp_pck_cert_chain == NULL || *pp_pck_cert_chain != NULL) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }

    Status pck_res = STATUS_MISSING_PARAMETERS;
    quote3_error_t ret = SGX_QL_ERROR_UNEXPECTED;
    uint16_t p_pck_cert_chain_type = 0;
    do {
        //get certification data size
        //
        pck_res = sgxAttestationGetQECertificationDataSize(
            p_quote,
            quote_size,
            p_pck_cert_chain_size);
        if (pck_res != STATUS_OK) {
            ret = status_error_to_quote3_error(pck_res);
            break;
        }
        //for some reason sgxAttestationGetQECertificationDataSize successfully returned, with chain_size == 0
        //
        if (*p_pck_cert_chain_size == 0) {
            break;
        }

        //verify quote format, allocate memory for certification data, then fill it with the certification data from the quote
        //sgxAttestationGetQECertificationDataSize doesn't calculate the value with '\0',
        //hence we need to allocate p_pck_cert_chain_size + 1 (+1 for '\0')
        //
        *pp_pck_cert_chain = (uint8_t*)malloc(1 + *p_pck_cert_chain_size);
        if (*pp_pck_cert_chain == NULL) {
            ret = SGX_QL_ERROR_OUT_OF_MEMORY;
            break;
        }

        //sgxAttestationGetQECertificationData expects p_pck_cert_chain_size to be exactly as returned
        //from sgxAttestationGetQECertificationDataSize
        //
        pck_res = sgxAttestationGetQECertificationData(
            p_quote,
            quote_size,
            *p_pck_cert_chain_size,
            *pp_pck_cert_chain,
            &p_pck_cert_chain_type);
        if (pck_res != STATUS_OK) {
            ret = status_error_to_quote3_error(pck_res);
            break;
        }
        (*pp_pck_cert_chain)[(*p_pck_cert_chain_size)] = '\0';

        //validate quote certification type
        //
        if (p_pck_cert_chain_type != QUOTE_CERT_TYPE) {
            ret = SGX_QL_QUOTE_CERTIFICATION_DATA_UNSUPPORTED;
            break;
        }

        ret = SGX_QL_SUCCESS;
    } while (0);

    if (ret != SGX_QL_SUCCESS) {
        if (*pp_pck_cert_chain != NULL) {
            free(*pp_pck_cert_chain);
            *pp_pck_cert_chain = NULL;
        }
    }
    return ret;
}

/**
 * Extract FMSPc and CA from a given quote with cert type 5.
 * @param p_quote[IN] - Pointer to a quote buffer.
 * @param quote_size[IN] - Size of input quote buffer.
 * @param p_fmsp_from_quote[OUT] - Pointer to a buffer to write fmsp to.
 * @param fmsp_from_quote_size[IN] - Size of fmsp buffer.
 * @param p_ca_from_quote[OUT] - Pointer to a buffer to write CA to.
 * @param ca_from_quote_size[IN] - Size of CA buffer.
 *
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 *      - SGX_QL_ATT_KEY_CERT_DATA_INVALID
 *      - SGX_QL_QUOTE_CERTIFICATION_DATA_UNSUPPORTED
 *      - SGX_QL_ERROR_UNEXPECTED
 **/
quote3_error_t get_fmspc_ca_from_quote(const uint8_t* p_quote, uint32_t quote_size,
    unsigned char* p_fmsp_from_quote, uint32_t fmsp_from_quote_size,
    unsigned char* p_ca_from_quote, uint32_t ca_from_quote_size) {

    if (SGXSSL_init())
        return SGX_QL_SERVICE_UNAVAILABLE;

    if (p_quote == NULL ||
        quote_size < QUOTE_MIN_SIZE ||
        !sgx_is_within_enclave(p_quote, quote_size) ||
        p_fmsp_from_quote == NULL || fmsp_from_quote_size < FMSPC_SIZE ||
        !sgx_is_within_enclave(p_fmsp_from_quote, fmsp_from_quote_size) ||
        p_ca_from_quote == NULL || ca_from_quote_size < CA_SIZE ||
        !sgx_is_within_enclave(p_ca_from_quote, ca_from_quote_size))
    {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }

    quote3_error_t ret = SGX_QL_ERROR_UNEXPECTED;
    uint32_t pck_cert_chain_size = 0;
    uint8_t* p_pck_cert_chain = NULL;

    do {
        ret = extract_chain_from_quote(p_quote, quote_size, &pck_cert_chain_size, &p_pck_cert_chain);
        if (ret != SGX_QL_SUCCESS || p_pck_cert_chain == NULL || pck_cert_chain_size == 0) {
            break;
        }

        //convert certification data to string
        //
        CertificateChain chain;
        if (chain.parse((reinterpret_cast<const char*>(p_pck_cert_chain))) != STATUS_OK || chain.length() != EXPECTED_CERTIFICATE_COUNT_IN_PCK_CHAIN) {
            ret = SGX_QL_PCK_CERT_UNSUPPORTED_FORMAT;
            break;
        }
        //extract data from certificates
        //
        auto topmost_cert = chain.getTopmostCert();
        x509::PckCertificate topmost_pck_cert;
        //compare to nullptr (C++ way of comparing pointers to NULL), otherwise gcc will report a compilation warning
        //
        if (topmost_cert == nullptr) {
            ret = SGX_QL_PCK_CERT_CHAIN_ERROR;
            break;
        }
        try {
            topmost_pck_cert = x509::PckCertificate(*topmost_cert);
        }
        catch (...) {
            ret = SGX_QL_PCK_CERT_UNSUPPORTED_FORMAT;
            break;
        }

        auto fmspc_from_cert = topmost_pck_cert.getFmspc();
        auto issuer = topmost_cert->getIssuer().getCommonName();
        if (issuer.find(PROCESSOR_ISSUER) != std::string::npos) {
            if (memcpy_s(p_ca_from_quote, sizeof(PROCESSOR_ISSUER_ID), PROCESSOR_ISSUER_ID, sizeof(PROCESSOR_ISSUER_ID)) != 0) {
                ret = SGX_QL_ERROR_UNEXPECTED;
                break;
            }
        }
        else if (issuer.find(PLATFORM_ISSUER) != std::string::npos) {
            if (memcpy_s(p_ca_from_quote, sizeof(PLATFORM_ISSUER_ID), PLATFORM_ISSUER_ID, sizeof(PLATFORM_ISSUER_ID)) != 0) {
                ret = SGX_QL_ERROR_UNEXPECTED;
                break;
            }
        }
        else {
            ret = SGX_QL_PCK_CERT_UNSUPPORTED_FORMAT;
            break;
        }
        if (memcpy_s(p_fmsp_from_quote, fmsp_from_quote_size,
            fmspc_from_cert.data(), fmspc_from_cert.size()) != 0) {
            ret = SGX_QL_ERROR_UNEXPECTED;
            break;
        }

        ret = SGX_QL_SUCCESS;
    } while (0);

    //free allocated memory
    //
    free(p_pck_cert_chain);

    return ret;
}


#ifdef SERVTD_ATTEST

constexpr const char* tcbStatusToString(TcbStatus status)
{
    switch (status) {
        case TcbStatus::UpToDate:                     return "UpToDate";
        case TcbStatus::ConfigurationNeeded:          return "ConfigurationNeeded";
        case TcbStatus::OutOfDate:                    return "OutOfDate";
        case TcbStatus::OutOfDateConfigurationNeeded: return "OutOfDateConfigurationNeeded";
        case TcbStatus::Revoked:                      return "Revoked";
        default:                                      return "Unknown";
    }
}

/**
    * @brief Get the matching QE TCB level based on ISVSVN
    * @param enclaveIdentity The QE identity
    * @param quote The quote object containing ISVSVN information
    * @return The matching TCB level object if found, otherwise throws an exception
*/
json::IdentityTcbLevel getMatchingQETcbLevel(const json::EnclaveIdentity &enclaveIdentity, const Quote& quote) {

    // Get matching QE identity TCB levels.
    const auto& qe_identity_tcb_levels = enclaveIdentity.getIdentityTcbLevels();

    // Ensure the QE identity has at least one TCBLevel.
    if (qe_identity_tcb_levels.empty()) {
        throw SGX_QL_QEIDENTITY_UNSUPPORTED_FORMAT;  //FIXME(pre-existing): throws raw integer error code. Consider throwing a proper exception, descended from std::exception
    }

    const json::IdentityTcbLevel * matchingTCBLevel = nullptr;

    // The premise of this code is that the server returns a sequence ordered from top to bottom, and
    // we need to find the largest TCB level among the TCB Levels smaller than ours based on ISVSVN.
    for (const auto& tcbLevel : qe_identity_tcb_levels) {
        if (tcbLevel.getIsvsvn() <= quote.getQeReport().isvSvn) {
            matchingTCBLevel = &tcbLevel;
            break;
        }
    }
    if (matchingTCBLevel){
        return *matchingTCBLevel;
    }

    throw SGX_QL_TCBINFO_UNSUPPORTED_FORMAT;  //FIXME(pre-existing): throws raw integer error code. Consider throwing a proper exception, descended from std::exception
}
/**
 * @brief Return supplemental data for TD Migration
 *
 * @param quote [IN]  Pointer to quote buffer
 * @param pckCert [IN] Pointer to the platform certificate (PCK)
 * @param tcb_info_obj [IN] Pointer to TcbInfo object that contains the TCB
 * information for this quote generation request
 * @param p_fmspc [IN] Pointer to a buffer containing the FMSPC for this quote
 * generation request
 * @param p_fmspc_size [IN] Size of fmspc
 * @param qe_tcb_info [IN]  Pointer to a buffer containing qe tcb info
 * @param enclaveIdentity The QE identity
 * @param p_servtd_supplemental_data [IN/OUT] Pointer to a data buffer. Must be
 * allocated by caller
 * @param p_servtd_supplemental_data_size [IN/OUT] Pointer to size of buffer
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_TCBINFO_UNSUPPORTED_FORMAT
 */
static quote3_error_t servtd_set_quote_supplemental_data(
    const Quote &quote, const x509::PckCertificate &pckCert,
    const json::TcbInfo *tcb_info_obj, uint8_t *p_fmspc, size_t p_fmspc_size,
    const json::IdentityTcbLevel &qe_tcb_info, const json::EnclaveIdentity &enclaveIdentity, uint8_t *p_servtd_supplemental_data,
    uint32_t *p_servtd_supplemental_data_size) {

    if (tcb_info_obj == NULL) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    if (p_fmspc == NULL || p_fmspc_size != FMSPC_SIZE) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    if (p_servtd_supplemental_data == NULL ||
        p_servtd_supplemental_data_size == NULL) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    if ((*p_servtd_supplemental_data_size) <
        sizeof(struct servtd_tdx_quote_suppl_data)) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    if (quote.getHeader().teeType != constants::TEE_TYPE_TDX) {
        return status_error_to_quote3_error(STATUS_UNSUPPORTED_QUOTE_FORMAT);
    }
    struct servtd_tdx_quote_suppl_data *p_servtd_suppl_data =
        reinterpret_cast<struct servtd_tdx_quote_suppl_data *>(
            p_servtd_supplemental_data);

    // Hint: Always return sgx_report2_body_t(584 bytes) per design
    // For V4 quote return sgx_report2_body_t directly, for V5 quote return
    // report body w/o mr_servicetd & tee_tcb_svn2

    if (memcpy_s(reinterpret_cast<uint8_t *>(p_servtd_suppl_data),
                 sizeof(sgx_report2_body_t),
                 reinterpret_cast<const uint8_t *>(&(quote.getTdReport10())),
                 constants::TD_REPORT10_BYTE_LEN) != 0) {
        return SGX_QL_ERROR_UNEXPECTED;
    }

    if (memcpy_s(p_servtd_suppl_data->fmspc, FMSPC_SIZE, p_fmspc,
                 p_fmspc_size) != 0) {
        return SGX_QL_ERROR_UNEXPECTED;
    }
    // get platform TCB date and TCB level in TCB Info
    //
    auto tcb = getMatchingTcbLevel(tcb_info_obj, pckCert, quote);
    auto tdx_svn = tcb.getTdxTcbComponents();
    if (tdx_svn.size() == SGX_CPUSVN_SIZE) {
        for (size_t i = 0; i < SGX_CPUSVN_SIZE; i++) {
            p_servtd_suppl_data->tdx_tcb_components[i] = tdx_svn[i].getSvn();
        }
    }
    p_servtd_suppl_data->pce_svn = static_cast<uint16_t>(tcb.getPceSvn());
    auto sgx_svn = tcb.getSgxTcbComponents();
    if (sgx_svn.size() == SGX_CPUSVN_SIZE) {
        for (size_t i = 0; i < SGX_CPUSVN_SIZE; i++) {
            p_servtd_suppl_data->sgx_tcb_components[i] = sgx_svn[i].getSvn();
        }
    }

    p_servtd_suppl_data->platform_tcb_date = tcb.getTcbDate();

    auto st = tcb.getStatus();
    size_t len = st.length();

    if (len > TCB_STATUS_LEN - 1)
        return SGX_QL_ERROR_UNEXPECTED;

    std::copy_n(st.c_str(), len, p_servtd_suppl_data->tcb_status);
    p_servtd_suppl_data->tcb_status[len] = '\0';

    // Get QE TCB date and TCB status
    p_servtd_suppl_data->qe_tcb_date = qe_tcb_info.getTcbDate();

    auto qe_st = qe_tcb_info.getTcbStatus();
    const char* qe_status_str = tcbStatusToString(qe_st);
    size_t qe_status_len = strlen(qe_status_str);

    if (qe_status_len > TCB_STATUS_LEN - 1) {
        return SGX_QL_ERROR_UNEXPECTED;
    }

    std::copy_n(qe_status_str, qe_status_len, p_servtd_suppl_data->qe_tcb_status);

    p_servtd_suppl_data->qe_tcb_status[qe_status_len] = '\0';

    p_servtd_suppl_data->tcb_date = (p_servtd_suppl_data->platform_tcb_date < p_servtd_suppl_data->qe_tcb_date) ?
                                    p_servtd_suppl_data->platform_tcb_date : p_servtd_suppl_data->qe_tcb_date;

    // Get Tdx Module major version
    p_servtd_suppl_data->tdx_module_major_ver = quote.getTeeTcbSvn()[1];
    uint8_t matchedTcbLevel = 0;
    auto ret = getTdxModuleTcblevel(tcb_info_obj, quote, matchedTcbLevel);
    // For the quote with TDX module major is 0, fill svn with 0
    if (ret == 0) {
        p_servtd_suppl_data->tdx_module_svn = matchedTcbLevel;
    }
    else {
        return SGX_QL_TDX_MODULE_MISMATCH;
    }
    auto qe_report = quote.getQeReport();
    p_servtd_suppl_data->misc_select = qe_report.miscSelect;
    auto misc_mask = enclaveIdentity.getMiscselectMask();
    if(misc_mask.size() == MISCSELECTMASK_LEN) {
        std::copy(misc_mask.begin(), misc_mask.end(), p_servtd_suppl_data->misc_select_mask);
    }
    if (memcpy_s(&(p_servtd_suppl_data->attributes),
                 sizeof(p_servtd_suppl_data->attributes),
                 qe_report.attributes.data(),
                 sizeof(qe_report.attributes)) != 0) {
        return SGX_QL_ERROR_UNEXPECTED;
    }

    auto attr_mask = enclaveIdentity.getAttributesMask();
    if(attr_mask.size() == ATTRIBUTESELECTMASK_LEN) {
        std::copy(attr_mask.begin(), attr_mask.end(), p_servtd_suppl_data->attributes_mask);
    }

    if (memcpy_s(p_servtd_suppl_data->mr_enclave.m,
                 sizeof(p_servtd_suppl_data->mr_enclave.m),
                 qe_report.mrEnclave.data(),
                 sizeof(qe_report.mrEnclave)) != 0) {
        return SGX_QL_ERROR_UNEXPECTED;
    }
    if (memcpy_s(p_servtd_suppl_data->mr_signer.m,
                 sizeof(p_servtd_suppl_data->mr_signer.m),
                 qe_report.mrSigner.data(), sizeof(qe_report.mrSigner)) != 0) {
        return SGX_QL_ERROR_UNEXPECTED;
    }
    p_servtd_suppl_data->isv_prod_id = qe_report.isvProdID;
    p_servtd_suppl_data->isv_svn =
        static_cast<uint16_t>(qe_tcb_info.getIsvsvn());
    *p_servtd_supplemental_data_size =
        sizeof(struct servtd_tdx_quote_suppl_data);
    return SGX_QL_SUCCESS;
}
#endif

/**
 * Setup supplemental data.
 * @param quote[IN] - Pointer to quote buffer.
 * @param chain[IN] - Pointer to CertificateChain object containing PCK Cert chain (for quote with cert type 5, this should be extracted from the quote).
 * @param tcb_info_obj[IN] - Pointer to TcbInfo object.
 * @param qe_identity_obj[IN] - Quoting Enclave Identity.
 * @param verCollatInfo - Verification collateral info structure.
 * @param crls[IN] - X.509 certificate CRL chain.
 * @param supplemental_dates[IN] - Supplemental dates structure.
 * @param p_supplemental_data[IN/OUT] - Pointer to a supplemental data buffer. Must be allocated by caller (untrusted code).

 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 *      - SGX_QL_TCBINFO_UNSUPPORTED_FORMAT
 *      - SGX_QL_PCK_CERT_CHAIN_ERROR
 *      - SGX_QL_ATT_KEY_CERT_DATA_INVALID
 *      - SGX_QL_QUOTE_CERTIFICATION_DATA_UNSUPPORTED
 *      - SGX_QL_ERROR_UNEXPECTED
 **/
static quote3_error_t qve_set_quote_supplemental_data(const Quote &quote,
                                                      const CertificateChain *chain,
                                                      const json::TcbInfo *tcb_info_obj,
                                                      const json::EnclaveIdentity &qe_identity_obj,
                                                      const verification_collateral_info_t &verCollatInfo,
                                                      const char *crls[],
                                                      const supplemental_dates_t &supplemental_dates,
                                                      uint8_t *p_supplemental_data) {
    if (chain == NULL ||
        tcb_info_obj == NULL ||
        crls == NULL ||
        crls[0] == NULL ||
        crls[1] == NULL ||
        p_supplemental_data == NULL) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }

    quote3_error_t ret = SGX_QL_ERROR_INVALID_PARAMETER;
    uint32_t supp_ver = 0;
    sgx_ql_qv_supplemental_t* supplemental_data = reinterpret_cast<sgx_ql_qv_supplemental_t*> (p_supplemental_data);

    // the input supplemental data version should never be 0
    if (supplemental_data->version == 0) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    else
    {
        // clear the memory
        supp_ver = supplemental_data->version;
        memset_s(supplemental_data, sizeof(sgx_ql_qv_supplemental_t), 0, sizeof(sgx_ql_qv_supplemental_t));
    }

    //Set default values
    supplemental_data->version = supp_ver;
    supplemental_data->dynamic_platform = PCK_FLAG_UNDEFINED;
    supplemental_data->cached_keys = PCK_FLAG_UNDEFINED;
    supplemental_data->smt_enabled = PCK_FLAG_UNDEFINED;

    //Start collecting supplemental data
    //
    do {
        //some of the required supplemental data exist only on V2 & V3 TCBInfo, validate TCBInfo version.
        //
        uint32_t version = tcb_info_obj->getVersion();
        if (version != 2 && version != 3) {
            ret = SGX_QL_TCBINFO_UNSUPPORTED_FORMAT;
            break;
        }

        version = qe_identity_obj.getVersion();
        if (!(version == 2 || version == 3)) {
            ret = SGX_QL_QEIDENTITY_UNSUPPORTED_FORMAT;
            break;
        } 

        pckparser::CrlStore root_ca_crl;
        if (root_ca_crl.parse(crls[0]) != true) {
            ret = SGX_QL_ERROR_INVALID_PARAMETER;
            break;
        }

        pckparser::CrlStore pck_crl;
        if (pck_crl.parse(crls[1]) != true) {
            ret = SGX_QL_ERROR_INVALID_PARAMETER;
            break;
        }

        //get certificates objects from chain
        //
        auto chain_root_ca_cert = chain->getRootCert();
        auto chain_pck_cert = chain->getPckCert();

        //compare to nullptr (C++ way of comparing pointers to NULL), otherwise gcc will report a compilation warning
        //
        if (chain_root_ca_cert == nullptr || chain_pck_cert == nullptr) {
            ret = SGX_QL_PCK_CERT_CHAIN_ERROR;
            break;
        }
        auto pck_cert_tcb = chain_pck_cert->getTcb();

        //version should be set in wrapper functions
        //
        supplemental_data->earliest_issue_date = supplemental_dates.earliest_issue_date;
        supplemental_data->latest_issue_date = supplemental_dates.latest_issue_date;
        supplemental_data->earliest_expiration_date = supplemental_dates.earliest_expiration_date;
        supplemental_data->qe_iden_earliest_issue_date = supplemental_dates.qe_iden_earliest_issue_date;
        supplemental_data->qe_iden_latest_issue_date = supplemental_dates.qe_iden_latest_issue_date;
        supplemental_data->qe_iden_earliest_expiration_date = supplemental_dates.qe_iden_earliest_expiration_date;
        supplemental_data->tcb_level_date_tag = 0;
        supplemental_data->platform_tcb_level_date_tag = 0;
        supplemental_data->qe_iden_tcb_level_date_tag = 0;

        // Copy as much of the advisory list as both buffers allow, always
        // reserving one byte for the NUL terminator. Using a compile-time min
        // keeps this safe if either buffer size changes independently.
        // A plain constexpr ternary is used instead of std::min because MSVC
        // (C2131) does not reliably treat std::min as a constant expression here.
        // Use std::memcpy (not the memcpy_s macro): in non-trusted builds
        // memcpy_s is redefined to memcpy(dst, src, dstSize), which would
        // ignore sa_list_copy_len and over-read launch_advisory_ids.
        constexpr size_t sa_list_copy_len =
            (static_cast<size_t>(MAX_SA_LIST_SIZE) < static_cast<size_t>(VER_COLLAT_ADVISORY_IDS_SIZE)
                 ? static_cast<size_t>(MAX_SA_LIST_SIZE)
                 : static_cast<size_t>(VER_COLLAT_ADVISORY_IDS_SIZE)) - 1;
        std::memcpy(supplemental_data->sa_list, verCollatInfo.launch_advisory_ids, sa_list_copy_len);
        supplemental_data->sa_list[sa_list_copy_len] = '\0';

        // Supplemental data minor_version 5: "current" TCB endorsement values
        if (supplemental_data->major_version == 3 &&
            supplemental_data->minor_version >= 5) {
            supplemental_data->tcb_date_current = verCollatInfo.current_tcb_date;
            supplemental_data->tcb_status_current = tcb_status_string_to_ql_qve_result(verCollatInfo.current_tcb_status);
            std::memcpy(supplemental_data->sa_list_current, verCollatInfo.current_advisory_ids, sa_list_copy_len);
            supplemental_data->sa_list_current[sa_list_copy_len] = '\0';
        }

        //get matching QE identity TCB level
        //
        try {
            //get matching QE identity TCB level
            //
            const json::IdentityTcbLevel &identityTcbLevel = qe_identity_obj.getTcbLevel(quote.getQeReport().isvSvn);

            const json::TcbStatus qe_identity_status = identityTcbLevel.getTcbStatus();
            supplemental_data->qe_iden_status = status_error_to_ql_qve_result(qe_identity_status);
            const time_t qe_identity_date = identityTcbLevel.getTcbDate();

            //get TCB date of TCB level in TCB Info
            //
            const auto tcb = getMatchingTcbLevel(tcb_info_obj, *chain_pck_cert, quote);
            const auto matching_tcb_info_tcb_date = tcb.getTcbDate();

            //sanity check for TCB dates
            //
            if (qe_identity_date <= 0 || matching_tcb_info_tcb_date <= 0 || verCollatInfo.launch_tcb_date <= 0) {
                ret = SGX_QL_ERROR_UNEXPECTED;
                break;
            }
            //QE identity TCB level date
            supplemental_data->qe_iden_tcb_level_date_tag = qe_identity_date;

            //platform TCB level date
            supplemental_data->platform_tcb_level_date_tag = matching_tcb_info_tcb_date;

            supplemental_data->tcb_level_date_tag = verCollatInfo.launch_tcb_date;

        }

        catch(...) {
            ret = SGX_QL_ERROR_UNEXPECTED;
            break;
        }

        //make sure that long int value returned in getCrlNum doesn't overflow
        //
        long tmp_crl_num = pck_crl.getCrlNum();
        if (tmp_crl_num > UINT32_MAX || tmp_crl_num < 0) {
            ret = SGX_QL_ERROR_UNEXPECTED;
            break;
        }
        supplemental_data->pck_crl_num = static_cast<uint32_t>(tmp_crl_num);

        //make sure that long int value returned in getCrlNum doesn't overflow
        //
        tmp_crl_num = root_ca_crl.getCrlNum();
        if (tmp_crl_num > UINT32_MAX || tmp_crl_num < 0) {
            ret = SGX_QL_ERROR_UNEXPECTED;
            break;
        }

        supplemental_data->root_ca_crl_num = (uint32_t)tmp_crl_num;

        if (qe_identity_obj.getTcbEvaluationDataNumber() <= tcb_info_obj->getTcbEvaluationDataNumber()) {
            supplemental_data->tcb_eval_ref_num = qe_identity_obj.getTcbEvaluationDataNumber();
        }
        else {
            supplemental_data->tcb_eval_ref_num = tcb_info_obj->getTcbEvaluationDataNumber();
        }

        // generates SHA-384 hash of CERT chain root CA's public key
        //
        const auto &pub_key_data = chain_root_ca_cert->getPubKey();
        if (SHA384((const unsigned char *)pub_key_data.data(), pub_key_data.size(), supplemental_data->root_key_id) == NULL) {
            ret = SGX_QL_ERROR_UNEXPECTED;
            break;
        }

        //get PPID value from PCK Cert
        //
        auto pck_cert_ppid = chain_pck_cert->getPpid();

        //validate PPID buffer size
        //
        if (sizeof(sgx_key_128bit_t) != pck_cert_ppid.size()) {
            ret = SGX_QL_PCK_CERT_UNSUPPORTED_FORMAT;
            break;
        }

        //copy PPID value into supplemental data buffer
        //
        if (memcpy_s(supplemental_data->pck_ppid, sizeof(sgx_key_128bit_t),
            pck_cert_ppid.data(), pck_cert_ppid.size()) != 0) {
            ret = SGX_QL_ERROR_UNEXPECTED;
            break;
        }

        //get CpuSvn value from PCK Cert
        //
        auto pck_cert_tcb_cpusvn = pck_cert_tcb.getCpuSvn();

        //validate CpuSvn buffer size
        //
        if (sizeof(supplemental_data->tcb_cpusvn.svn) != pck_cert_tcb_cpusvn.size()) {
            ret = SGX_QL_PCK_CERT_UNSUPPORTED_FORMAT;
            break;
        }

        //copy CpuSvn value into supplemental data buffer
        //
        if (memcpy_s(supplemental_data->tcb_cpusvn.svn, sizeof(supplemental_data->tcb_cpusvn.svn),
            pck_cert_tcb_cpusvn.data(), pck_cert_tcb_cpusvn.size()) != 0) {
            ret = SGX_QL_ERROR_UNEXPECTED;
            break;
        }

        //make sure unsigned int value returned in getPceSvn matches uint16_t size, prevent overflow
        //
        unsigned int tmp_pce_svn = pck_cert_tcb.getPceSvn();
        if (tmp_pce_svn > UINT16_MAX) {
            ret = SGX_QL_ERROR_UNEXPECTED;
            break;
        }

        supplemental_data->tcb_pce_isvsvn = (sgx_isv_svn_t)pck_cert_tcb.getPceSvn();
        supplemental_data->pce_id = *(chain_pck_cert->getPceId().data());

        x509::SgxType tmp_sgx_type = chain_pck_cert->getSgxType();
        if (tmp_sgx_type > UINT8_MAX) {
            ret = SGX_QL_ERROR_UNEXPECTED;
            break;
        }

        supplemental_data->sgx_type = (uint8_t)tmp_sgx_type;


        //try to get flags for multi-package platforms
        //
        if (supplemental_data->sgx_type == x509::Scalable || supplemental_data->sgx_type == x509::ScalableWithIntegrity) {
            try {
                auto pck_cert = chain->getTopmostCert();
                auto platform_cert = x509::PlatformPckCertificate(*pck_cert);


                //get platform instance ID from PCK Cert
                //
                auto platform_instance_id = platform_cert.getPlatformInstanceId();

                //copy platform instance ID value into supplemental data buffer
                //
                if (memcpy_s(supplemental_data->platform_instance_id, 16,
                    platform_instance_id.data(), platform_instance_id.size()) != 0) {
                    ret = SGX_QL_ERROR_UNEXPECTED;
                    break;
                }

                //get configuration data from PCK Cert
                //
                auto sgx_configuration = platform_cert.getConfiguration();

                if (sgx_configuration.isDynamicPlatform())
                    supplemental_data->dynamic_platform = PCK_FLAG_TRUE;

                if (sgx_configuration.isCachedKeys())
                    supplemental_data->cached_keys = PCK_FLAG_TRUE;

                if (sgx_configuration.isSmtEnabled())
                    supplemental_data->smt_enabled = PCK_FLAG_TRUE;
                else
                    supplemental_data->smt_enabled = PCK_FLAG_FALSE;
            }
            catch (...) {
                ret = SGX_QL_PCK_CERT_UNSUPPORTED_FORMAT;
                break;
            }
        }

        ret = SGX_QL_SUCCESS;
    } while (0);

    if (ret != SGX_QL_SUCCESS) {
        memset_s(supplemental_data, sizeof(*supplemental_data), 0, sizeof(*supplemental_data));
        supplemental_data->dynamic_platform = PCK_FLAG_UNDEFINED;
        supplemental_data->cached_keys = PCK_FLAG_UNDEFINED;
        supplemental_data->smt_enabled = PCK_FLAG_UNDEFINED;
    }

    return ret;
}


#ifndef SERVTD_ATTEST
/**
 * Get supplemental data required size.
 * @param p_data_size[OUT] - Pointer to hold the size of the buffer in bytes required to contain all of the supplemental data.
 *
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 **/
quote3_error_t sgx_qve_get_quote_supplemental_data_size(
    uint32_t *p_data_size) {
    if (SGXSSL_init())
        return SGX_QL_SERVICE_UNAVAILABLE;

    if (p_data_size == NULL ||
        (sgx_is_within_enclave(p_data_size, sizeof(*p_data_size)) == 0)) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    *p_data_size = sizeof(sgx_ql_qv_supplemental_t);
    return SGX_QL_SUCCESS;
}


/**
 * Get supplemental data version.
 * @param p_version[OUT] - Pointer to hold the version of the supplemental data.
 *
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 **/
quote3_error_t sgx_qve_get_quote_supplemental_data_version(
    uint32_t *p_version) {
    if (SGXSSL_init())
        return SGX_QL_SERVICE_UNAVAILABLE;

    if (p_version == NULL ||
        (sgx_is_within_enclave(p_version, sizeof(*p_version)) == 0)) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    supp_ver_t tmp;
    tmp.major_version = SUPPLEMENTAL_DATA_VERSION;
    tmp.minor_version = SUPPLEMENTAL_V3_LATEST_MINOR_VERSION;

    *p_version = tmp.version;
    return SGX_QL_SUCCESS;
}
#endif


#ifdef SGX_TRUSTED
#ifndef SERVTD_ATTEST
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
static quote3_error_t sgx_qve_generate_report(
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
#endif //SERVTD_ATTEST
#endif //SGX_TRUSTED

#define IS_IN_ENCLAVE_POINTER(p, size) (p && (strnlen(p, size) == size - 1) && sgx_is_within_enclave(p, size))

//CRL may DER encoding, so don't use to strnlen to check the length
static bool is_collateral_deep_copied(const struct _sgx_ql_qve_collateral_t *p_quote_collateral) {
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
 * Perform quote verification.
 *
 * @param p_quote[IN] - Pointer to an SGX Quote.
 * @param quote_size[IN] - Size of the buffer pointed to by p_quote (in bytes).
 * @param p_quote_collateral[IN] - This is a pointer to the Quote Certification Collateral provided by the caller.
 * @param expiration_check_date[IN] - This is the date that the QvE will use to determine if any of the inputted collateral have expired.
 * @param p_collateral_expiration_status[OUT] - Address of the outputted expiration status.  This input must not be NULL.
 * @param p_quote_verification_result[OUT] - Address of the outputted quote verification result.
 * @param p_qve_report_info[IN/OUT] - This parameter is optional.  If not NULL, the QvE will generate a report with using the target_info provided in the sgx_ql_qe_report_info_t structure.
 * @param supplemental_data_size[IN] - Size of the buffer pointed to by p_supplemental_data (in bytes).
 * @param p_supplemental_data[IN/OUT] - The parameter is optional.  If it is NULL, supplemental_data_size must be 0.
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
quote3_error_t sgx_qve_verify_quote(
    const uint8_t *p_quote,
    uint32_t quote_size,
    const struct _sgx_ql_qve_collateral_t *p_quote_collateral,
    const time_t expiration_check_date,
    uint32_t *p_collateral_expiration_status,
    sgx_ql_qv_result_t *p_quote_verification_result,
    sgx_ql_qe_report_info_t *p_qve_report_info,
    uint32_t supplemental_data_size,
    uint8_t *p_supplemental_data
#ifdef SERVTD_ATTEST
    ,const uint8_t* root_pub_key,
    uint32_t root_pub_key_size,
    uint8_t *p_td_report_body,
	uint32_t *p_td_report_body_size) {
#else
    ) {
#endif

    if (SGXSSL_init())
        return SGX_QL_SERVICE_UNAVAILABLE;

    //validate result parameter pointers and set default values
    //in case of any invalid result parameter, set outputs_set = 0 and then return invalid (after setting
    //default values of valid result parameters)
    //
    bool outputs_set = 1;
    if (p_collateral_expiration_status &&
        sgx_is_within_enclave(p_collateral_expiration_status, sizeof(*p_collateral_expiration_status))) {
        *p_collateral_expiration_status = 1;
    }
    else {
        outputs_set = 0;
    }

    if (p_quote_verification_result &&
        sgx_is_within_enclave(p_quote_verification_result, sizeof(*p_quote_verification_result))) {
        *p_quote_verification_result = SGX_QL_QV_RESULT_UNSPECIFIED;
    }
    else {
        outputs_set = 0;
    }

    //check if supplemental data required, and validate its size matches sgx_ql_qv_supplemental_t struct. if so, set it to 0 before
    //
    if (p_supplemental_data) {
        if (supplemental_data_size == sizeof(sgx_ql_qv_supplemental_t) &&
            sgx_is_within_enclave(p_supplemental_data, supplemental_data_size)) {
        }
        else {
            outputs_set = 0;
        }
    }
    if (outputs_set == 0) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
#ifdef SERVTD_ATTEST
   if (p_td_report_body == NULL || root_pub_key == NULL || p_td_report_body_size == NULL || (*p_td_report_body_size) < sizeof(servtd_tdx_quote_suppl_data) || root_pub_key_size <= 0)  {
           return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    unsigned char fmspc_from_quote[FMSPC_SIZE] = { 0 };
    unsigned char ca_from_quote[CA_SIZE] = { 0 };
    bool collateral_flag = false;

    if (SGX_QL_SUCCESS != get_fmspc_ca_from_quote(p_quote, quote_size, fmspc_from_quote, FMSPC_SIZE, ca_from_quote, CA_SIZE)) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }

    if(p_quote_collateral == NULL) {
        tdx_verify_error_t coll_ret = tdx_att_get_collateral((const uint8_t *) fmspc_from_quote, FMSPC_SIZE, (const char *)ca_from_quote, (tdx_ql_qve_collateral_t**)&p_quote_collateral);
        if(coll_ret != TDX_VERIFY_SUCCESS)
        {
            return SGX_QL_UNABLE_TO_GET_COLLATERAL;
        }

        collateral_flag = true;
    }

#endif

    //validate parameters
    //
    if (p_quote == NULL ||
        quote_size < QUOTE_MIN_SIZE ||
        !sgx_is_within_enclave(p_quote, quote_size) ||
        p_quote_collateral == NULL ||
        !sgx_is_within_enclave(p_quote_collateral, sizeof(*p_quote_collateral)) ||
        !is_collateral_deep_copied(p_quote_collateral) ||
        expiration_check_date <= 0 ||
        (p_qve_report_info != NULL && !sgx_is_within_enclave(p_qve_report_info, sizeof(*p_qve_report_info))) ||
        (p_supplemental_data == NULL && supplemental_data_size != 0)) {

#ifdef SERVTD_ATTEST
        if(p_quote_collateral != NULL && collateral_flag) {
			tdx_att_free_collateral((tdx_ql_qve_collateral_t*)p_quote_collateral);
			p_quote_collateral = NULL;
	    }
#endif
        //one or more invalid parameters
        //
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }

    //validate collateral version
    //
    if (p_quote_collateral->version != QVE_COLLATERAL_VERSION1 &&
         p_quote_collateral->version != QVE_COLLATERAL_VERSION3 &&
         p_quote_collateral->version != QVE_COLLATERAL_VERSOIN31 &&
         p_quote_collateral->version != QVE_COLLATERAL_VERSION4) {
#ifdef SERVTD_ATTEST
        if(p_quote_collateral != NULL && collateral_flag) {
			tdx_att_free_collateral((tdx_ql_qve_collateral_t*)p_quote_collateral);
			p_quote_collateral = NULL;
	    }
#endif

        return SGX_QL_COLLATERAL_VERSION_NOT_SUPPORTED;
    }

    //define local variables
    //
    supplemental_dates_t supplemental_dates{};
    Status collateral_verification_res = STATUS_SGX_ENCLAVE_REPORT_MRSIGNER_MISMATCH;
    quote3_error_t ret = SGX_QL_ERROR_INVALID_PARAMETER;
    uint32_t pck_cert_chain_size = 0;
    uint8_t *p_pck_cert_chain = NULL;
    time_t set_time = 0;
    CertificateChain chain;
    json::TcbInfo tcb_info_obj;
    std::vector<uint8_t> hardcode_root_pub_key;
    std::string root_cert_str;
    std::string root_crl;
    std::string pck_crl;

    //start the verification operation
    //
    do {
        //setup expiration check date to verify against (trusted time)
        //
        set_time = intel::sgx::dcap::getCurrentTime(&expiration_check_date);

        // defense-in-depth to make sure current time is set as expected.
        //
        if (set_time != expiration_check_date) {
            ret = SGX_QL_ERROR_UNEXPECTED;
            break;
        }

        //extract PCK Cert chain from the given quote
        //
        ret = extract_chain_from_quote(p_quote, quote_size, &pck_cert_chain_size, &p_pck_cert_chain);
        if (ret != SGX_QL_SUCCESS || !p_pck_cert_chain) {
            break;
        }

        try
        {
            //parse tcbInfo JSON string into TcbInfo object
            //
            tcb_info_obj = json::TcbInfo::parse(p_quote_collateral->tcb_info);
        }
        catch (...)
        {
            //unable to parse tcbInfo JSON, return an error
            //
            ret = status_error_to_quote3_error(STATUS_SGX_TCB_INFO_INVALID);
            break;
        }

        //parse PCK Cert chain into CertificateChain object. return error in case of failure
        //
        if (chain.parse((reinterpret_cast<const char*>(p_pck_cert_chain))) != STATUS_OK ||
            chain.length() != EXPECTED_CERTIFICATE_COUNT_IN_PCK_CHAIN) {
            ret = SGX_QL_PCK_CERT_CHAIN_ERROR;
            break;
        }

        //if user provide DER encoding Root CA CRL, try to convert it to hex encoding
        //
        if (!check_pem_crl(p_quote_collateral->root_ca_crl, p_quote_collateral->root_ca_crl_size)) {
            if (!check_hex_crl(p_quote_collateral->root_ca_crl, p_quote_collateral->root_ca_crl_size)) {

                root_crl = byte_to_hexstring(reinterpret_cast<const uint8_t*>(p_quote_collateral->root_ca_crl), p_quote_collateral->root_ca_crl_size, false);

                if (root_crl.empty())
                    break;
            }
        }

        //if user provide DER encoding PCK CRL, try to convert it to hex encoding
        //
        if (!check_pem_crl(p_quote_collateral->pck_crl, p_quote_collateral->pck_crl_size)) {
            if (!check_hex_crl(p_quote_collateral->pck_crl, p_quote_collateral->pck_crl_size)) {

                pck_crl = byte_to_hexstring(reinterpret_cast<const uint8_t*>(p_quote_collateral->pck_crl), p_quote_collateral->pck_crl_size, false);

                if (pck_crl.empty())
                    break;
            }
        }

        //create CRLs combined array
        //
        std::array<const char*, 2> crls;

        if (!root_crl.empty())
            crls[0] = root_crl.c_str();
        else
            crls[0] = p_quote_collateral->root_ca_crl;

        if (!pck_crl.empty())
            crls[1] = pck_crl.c_str();
        else
            crls[1] = p_quote_collateral->pck_crl;


        //extract root CA from PCK cert chain in quote
        auto root_cert = chain.getRootCert();
        x509::Certificate root_cert_x509;

        //compare to nullptr (C++ way of comparing pointers to NULL), otherwise gcc will report a compilation warning
        //
        if (root_cert == nullptr) {
            ret = SGX_QL_PCK_CERT_CHAIN_ERROR;
            break;
        }

        try
        {
            root_cert_x509 = x509::Certificate(*root_cert);
        }
        catch (...)
        {
            ret = SGX_QL_PCK_CERT_UNSUPPORTED_FORMAT;
            break;
        }

        auto root_pub_key_from_cert = root_cert_x509.getPubKey();
#ifdef SERVTD_ATTEST
        std::copy(root_pub_key, root_pub_key + root_pub_key_size, std::back_inserter(hardcode_root_pub_key));
#else
        std::copy(std::begin(INTEL_ROOT_PUB_KEY), std::end(INTEL_ROOT_PUB_KEY), std::back_inserter(hardcode_root_pub_key));
#endif

        //check root public key
        //
        if (hardcode_root_pub_key != root_pub_key_from_cert) {
            ret = SGX_QL_PCK_CERT_CHAIN_ERROR;
            break;
        }

        //convert root cert to string
        //
        root_cert_str = root_cert_x509.getPem();
        if (root_cert_str.empty()) {
            ret = SGX_QL_PCK_CERT_CHAIN_ERROR;
            break;
        }

        json::EnclaveIdentity enclaveIdentity;
        try
        {
            enclaveIdentity = json::EnclaveIdentity::parse(reinterpret_cast<const char*>(p_quote_collateral->qe_identity));
        }
        catch (...)
        {
            ret = SGX_QL_QEIDENTITY_UNSUPPORTED_FORMAT;
            break;
        }

        CertificateChain qe_identity_issuer_chain;
        if (qe_identity_issuer_chain.parse((reinterpret_cast<const char*>(p_quote_collateral->qe_identity_issuer_chain))) != STATUS_OK) {
            ret = SGX_QL_PCK_CERT_CHAIN_ERROR;
            break;
        }

        CertificateChain tcb_info_issuer_chain;
        if (tcb_info_issuer_chain.parse((reinterpret_cast<const char*>(p_quote_collateral->tcb_info_issuer_chain))) != STATUS_OK) {
            ret = SGX_QL_PCK_CERT_CHAIN_ERROR;
            break;
        }

        CertificateChain pck_crl_issuer_chain;
        if (pck_crl_issuer_chain.parse((reinterpret_cast<const char*>(p_quote_collateral->pck_crl_issuer_chain))) != STATUS_OK) {
            ret = SGX_QL_PCK_CERT_CHAIN_ERROR;
            break;
        }

        pckparser::CrlStore root_ca_crl_store;
        if (root_ca_crl_store.parse(crls[0]) != true) {
            ret = SGX_QL_CRL_UNSUPPORTED_FORMAT;
            break;
        }

        pckparser::CrlStore pck_crl_store;
        if (pck_crl_store.parse(crls[1]) != true) {
            ret = SGX_QL_CRL_UNSUPPORTED_FORMAT;
            break;
        }

        ret = qve_get_collateral_dates(
                chain,
                tcb_info_obj,
                enclaveIdentity,
                qe_identity_issuer_chain,
                tcb_info_issuer_chain,
                pck_crl_issuer_chain,
                root_ca_crl_store,
                pck_crl_store,
                supplemental_dates);
        if (ret != SGX_QL_SUCCESS) {
            break;
        }

        // Sentinel: tracks whether any of the three standalone sub-verifiers
        // (PCK cert chain, TCB info, QE identity) observed an expiry error.
        // Used below to prevent the quote-level expiry check from clearing a
        // flag that was already latched by an earlier sub-verifier.
        bool early_expiry_detected = false;

        //parse and verify PCK certificate chain
        //
        collateral_verification_res = sgxAttestationVerifyPCKCertificate((const char*)p_pck_cert_chain, crls.data(), root_cert_str.c_str(), &expiration_check_date);
        if (collateral_verification_res != STATUS_OK) {
            if (is_expiration_error(collateral_verification_res)) {
                *p_collateral_expiration_status = 1;
                early_expiry_detected = true;
            }
            else {
                ret = status_error_to_quote3_error(collateral_verification_res);
                break;
            }
        }

        //parse and verify TCB info
        //
        collateral_verification_res = sgxAttestationVerifyTCBInfo(p_quote_collateral->tcb_info, p_quote_collateral->tcb_info_issuer_chain, crls[0], root_cert_str.c_str(), &expiration_check_date);
        if (collateral_verification_res != STATUS_OK) {
            if (is_expiration_error(collateral_verification_res)) {
                *p_collateral_expiration_status = 1;
                early_expiry_detected = true;
            }
            else {
                ret = status_error_to_quote3_error(collateral_verification_res);
                break;
            }
        }

        //parse and verify QE identity
        //
        collateral_verification_res = sgxAttestationVerifyEnclaveIdentity(p_quote_collateral->qe_identity, p_quote_collateral->qe_identity_issuer_chain, crls[0], root_cert_str.c_str(), &expiration_check_date);
        if (collateral_verification_res != STATUS_OK) {
            if (is_expiration_error(collateral_verification_res)) {
                *p_collateral_expiration_status = 1;
                early_expiry_detected = true;
            }
            else {
                ret = status_error_to_quote3_error(collateral_verification_res);
                break;
            }
        }

        //parse and verify the quote, update verification results
        //
        std::vector<uint8_t> serializedCollateral(sizeof(verification_collateral_info_t));
        std::memset(serializedCollateral.data(), 0x00, serializedCollateral.size());
        collateral_verification_res = sgxAttestationVerifyQuoteEx(
            p_quote,
            quote_size,
            chain.getPckCert()->getPem().c_str(),
            crls[1],
            p_quote_collateral->tcb_info,
            p_quote_collateral->qe_identity,
            serializedCollateral.data(),
            static_cast<uint32_t>(serializedCollateral.size()));

        *p_quote_verification_result = status_error_to_ql_qve_result(collateral_verification_res);

        if (is_nonterminal_error(collateral_verification_res)) {
            ret = SGX_QL_SUCCESS;
        }
        else {
            ret = status_error_to_quote3_error(collateral_verification_res);
        }

        // collect supplemental data if required, only if verification completed with non-terminal status
        //
        if (ret == SGX_QL_SUCCESS)
        {
            verification_collateral_info_t verificationCollateralInfo;
            ret = deserializeVerCollatInfo(serializedCollateral, verificationCollateralInfo);

            if (ret != SGX_QL_SUCCESS) {
                break;
            }

            //update collateral expiration status
            // *p_collateral_expiration_status starts at 1 (safe conservative default).
            // early_expiry_detected is true if any of the three standalone sub-verifiers
            // (PCK cert chain, TCB info, QE identity) observed an is_expiration_error().
            // The quote-level result provides a second independent signal.
            // OR the two together: promote to 1 if either fires; clear to 0 only if
            // neither the early sub-checks NOR the quote-level check saw expiry.
            if (verificationCollateralInfo.expiration_date_min <= expiration_check_date) {
                *p_collateral_expiration_status = 1;
            }
            else if (!early_expiry_detected) {
                // No early sub-check fired and quote-level verifier sees fresh collateral.
                *p_collateral_expiration_status = 0;
            }
            // else: early_expiry_detected == true and quote-level check is fresh;
            // preserve the 1 already latched — do not overwrite with 0.

            // We totaly trust user on this, it should be explicitly and clearly
            // mentioned in doc, is there any max quote len other than numeric_limit<uint32_t>::max() ?
            const std::vector<uint8_t> vecQuote(p_quote, std::next(p_quote, quote_size));
            Quote quote;
            if (!quote.parse(vecQuote)) {
                ret = status_error_to_quote3_error(STATUS_UNSUPPORTED_QUOTE_FORMAT);
                break;
            }

            if (p_supplemental_data) {
                ret = qve_set_quote_supplemental_data(quote,
                                                      &chain,
                                                      &tcb_info_obj,
                                                      enclaveIdentity,
                                                      verificationCollateralInfo,
                                                      crls.data(),
                                                      supplemental_dates,
                                                      p_supplemental_data);

                if (ret != SGX_QL_SUCCESS) {
                    break;
                }
            }

#ifdef SERVTD_ATTEST
            memset(p_td_report_body, 0, *p_td_report_body_size);
            try
            {
                // Get the TCB level matching the ISVSVN in the quote.
                auto qe_tcb = getMatchingQETcbLevel(enclaveIdentity, quote);

                auto chain_pck_cert = chain.getPckCert();
                auto p_pckCert = chain_pck_cert.get();
                ret = servtd_set_quote_supplemental_data(
                    quote, *p_pckCert, &tcb_info_obj, fmspc_from_quote,
                    FMSPC_SIZE, qe_tcb, enclaveIdentity, p_td_report_body,
                    p_td_report_body_size);

                if (ret != SGX_QL_SUCCESS)
                {
                    memset(p_td_report_body, 0, *p_td_report_body_size);
                    break;
                }
            }
            catch (...)  // FIXME(pre-existing): getMatchingQETcbLevel/getMatchingTcbLevel throw raw quote3_error_t, not std::exception
            {
                ret = SGX_QL_ERROR_UNEXPECTED;
                break;
            }
#endif
        }

    } while (0);


#ifdef SGX_TRUSTED

    //defense-in-depth: validate that input current_time still returned by getCurrentTime
    //
    if (ret == SGX_QL_SUCCESS && set_time != getCurrentTime(&expiration_check_date)) {
        ret = SGX_QL_ERROR_UNEXPECTED;
    }

    //check if report is required
    //
#ifndef SERVTD_ATTEST
    if (p_qve_report_info != NULL && ret == SGX_QL_SUCCESS) {

        quote3_error_t generate_report_ret = SGX_QL_ERROR_INVALID_PARAMETER;

        //generate a report with the verification result and input collaterals
        //
        generate_report_ret = sgx_qve_generate_report(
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
        }
    }
#else
	if(p_quote_collateral != NULL && collateral_flag) {
			tdx_att_free_collateral((tdx_ql_qve_collateral_t*)p_quote_collateral);
			p_quote_collateral = NULL;
	}
#endif // SERVTD_ATTEST
 #endif //SGX_TRUSTED

    //clear and free allocated memory
    //
    if (p_pck_cert_chain) {
        CLEAR_FREE_MEM(p_pck_cert_chain, pck_cert_chain_size);
    }

    //if any check or operation failed (e.g. generating report, or supplemental data)
    //set p_quote_verification_result to SGX_QL_QV_RESULT_UNSPECIFIED
    //
    if (ret != SGX_QL_SUCCESS) {
        *p_quote_verification_result = SGX_QL_QV_RESULT_UNSPECIFIED;
    }

    return ret;
}
