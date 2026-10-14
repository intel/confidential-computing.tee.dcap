/*
 * Copyright(c) 2011-2026 Intel Corporation
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/*
 * L2 "QvlCore": the JWT-free quote verification API and its helpers.
 *
 * Owns the canonical qvl_core_verify_quote,
 * qvl_core_get_quote_supplemental_data_size, qvl_core_get_quote_supplemental_data_version
 * and qvl_core_get_fmspc_ca_from_quote entrypoints. qve.cpp wraps them under the
 * ECALL names declared by qve.edl.
 */

#ifdef SERVTD_ATTEST
#ifndef SGX_TRUSTED
#define SGX_TRUSTED
#endif //SGX_TRUSTED
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wredundant-decls"  //FIXME(pre-existing): abort()/sgx_register_exception_handler()/mbsnrtowcs()/wcsnrtombs() decls are redundant and already coming from std headers. If OURS are to prevail, they should be included FIRST (ideally avoid redundant decls in the first place).
#include <string>  //Advance-include <string> within warning-silenced region, for the later include (few lines down) to be no-op.
#pragma GCC diagnostic pop
// Must precede __STDC_WANT_LIB_EXT1__ below: pull <cstring> in now, while that is
// still unset, so its include guard is set before the canonical include - tlibc
// then never declares memset_s for the macro below to rewrite into a clash.
#include <cstring>
#define EXPORT_API __attribute__ ((visibility("default")))
#define SGX_TD_VERIFY_ERROR(x)              (0x000000FF&(x))
#endif //SERVTD_ATTEST

// memset_s/memcpy_s: real tlibc implementations in the enclave, compat shims
// elsewhere. See qvl_compat_mem_s.h.
#include "qvl_compat_mem_s.h"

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
#include "qvl_core.h"
#include "qvl_core_internal.h"
#include "qvl_verify_details.h"
#include "qvl_utils.h"



using namespace intel::sgx::dcap;
using namespace intel::sgx::dcap::parser;
using namespace intel::sgx::dcap::constants;

// QvlCore pins no root key: the caller supplies the trust anchor, which keeps it
// compiled into (and, in the QvE, measured with) whoever owns the trust decision.
// Accepted shape is an uncompressed NIST P-256 point, 0x04 || X(32) || Y(32).
static constexpr uint32_t ROOT_PUB_KEY_SIZE = 65;
static constexpr uint8_t ROOT_PUB_KEY_UNCOMPRESSED_PREFIX = 0x04;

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
    case STATUS_INVALID_PARAM:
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
quote3_error_t qvl_core_get_fmspc_ca_from_quote(const uint8_t* p_quote, uint32_t quote_size,
    unsigned char* p_fmsp_from_quote, uint32_t fmsp_from_quote_size,
    unsigned char* p_ca_from_quote, uint32_t ca_from_quote_size) {

    if (p_quote == NULL ||
        quote_size < QUOTE_MIN_SIZE ||
        p_fmsp_from_quote == NULL || fmsp_from_quote_size < FMSPC_SIZE ||
        p_ca_from_quote == NULL || ca_from_quote_size < CA_SIZE)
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

/**
 * Convert initTeeFmspc to Model string.
 * @param initTeeFmspc[IN] - Pointer to a buffer containing initTeeFmspc from quote.
 * @param initTeeFmspcSize[IN] - Size of initTeeFmspc buffer.
 * @param model[OUT] - Pointer to a buffer to write model string to.
 * @param modelSize[IN] - Size of model buffer.
 *
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 **/
quote3_error_t qvl_core_init_tee_fmspc_to_model_string(const uint8_t initTeeFmspc[], uint8_t initTeeFmspcSize, char model[], uint8_t modelSize)
{
    if (initTeeFmspc == NULL || model == NULL || initTeeFmspcSize != 12 || modelSize != 12) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }

    // TDX Module returns different initTeeFmspc formats, so we need to convert it into similar model string format
    if (initTeeFmspc[11] == 0x80)
    {
        // initTeeFmspc in old format
        unsigned char internalModel[6] = {
            (uint8_t)(((initTeeFmspc[7]) & 0xF0) |      // Ext Family ID high
            ((initTeeFmspc[6] >> 4) & 0x0F)),           // Ext Family ID low
            (uint8_t)((initTeeFmspc[6] << 4 & 0xF0) |   // Ext Model ID
            ((initTeeFmspc[5] >> 4) & 0x0F)),           // Zero
            (uint8_t)((initTeeFmspc[5] << 4 & 0xF0) |   // Family ID
            ((initTeeFmspc[4] >> 4) & 0x0F)),           // Model
            (uint8_t)((initTeeFmspc[4] << 4 & 0xF0) |   // Stepping
            (initTeeFmspc[2] & 0x0F)),                  // Platform ID
            0x00, 0x00                                  // Custom SKU
        };
        memcpy(model, byte_to_hexstring(internalModel, sizeof(internalModel), false).c_str(), modelSize);
    }
    else
    {
        // initTeeFmspc contains model in hex string
        memcpy(model, initTeeFmspc, modelSize);
    }
    return SGX_QL_SUCCESS;
}

namespace intel::dcap::qvl_core::internal {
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
quote3_error_t qve_set_quote_supplemental_data(const Quote &quote,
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
        constexpr size_t sa_list_copy_len =
            (static_cast<size_t>(MAX_SA_LIST_SIZE) < static_cast<size_t>(VER_COLLAT_ADVISORY_IDS_SIZE)
                 ? static_cast<size_t>(MAX_SA_LIST_SIZE)
                 : static_cast<size_t>(VER_COLLAT_ADVISORY_IDS_SIZE)) - 1;
        // Return value unchecked: sa_list_copy_len is always < sizeof(sa_list), so
        // this can't fail.
        memcpy_s(supplemental_data->sa_list, sizeof(supplemental_data->sa_list),
                 verCollatInfo.launch_advisory_ids, sa_list_copy_len);
        supplemental_data->sa_list[sa_list_copy_len] = '\0';

        // Supplemental data minor_version 5: "current" TCB endorsement values
        if (supplemental_data->major_version == 3 &&
            supplemental_data->minor_version >= 5)
        {
            supplemental_data->tcb_date_current = verCollatInfo.current_tcb_date;
            supplemental_data->tcb_status_current = tcb_status_string_to_ql_qve_result(verCollatInfo.current_tcb_status);
            // Same invariant as the sa_list copy above -- can't fail.
            memcpy_s(supplemental_data->sa_list_current, sizeof(supplemental_data->sa_list_current),
                     verCollatInfo.current_advisory_ids, sa_list_copy_len);
            supplemental_data->sa_list_current[sa_list_copy_len] = '\0';
        }

        // Supplemental data minor_version 6: "Mig TD" values
        if (supplemental_data->major_version == 3 &&
            supplemental_data->minor_version >= 6)
        {
            supplemental_data->tee_report_type = UNKNOWN_REPORT_TYPE;
            supplemental_data->tee_type = quote.getHeader().teeType;
            if (quote.getHeader().teeType == TEE_TYPE_SGX)
            {
                supplemental_data->tee_report_type = SGX_REPORT;
            }
            supplemental_data->sgx_tdqe_svn = quote.getQeReport().isvSvn;

            if (quote.getHeader().version == QUOTE_VERSION_5)
            {
                supplemental_data->tee_report_type = (uint8_t)quote.getBody().bodyType;
                if (supplemental_data->tee_report_type == TDX15EX_REPORT)
                {
                    // TDX 1.5 EX required for TCB evaluation
                    memcpy(supplemental_data->tdx_init_cpu_svn, quote.getTdReport15Ex().initCpuSvn.data(), sizeof(supplemental_data->tdx_init_cpu_svn));
                    memcpy(supplemental_data->tdx_init_tee_tcb_svn, quote.getTdReport15Ex().initTeeTcbSvn.data(), sizeof(supplemental_data->tdx_init_tee_tcb_svn));
                    if (qvl_core_init_tee_fmspc_to_model_string(quote.getTdReport15Ex().initTeeFmspc.data(), (uint8_t)quote.getTdReport15Ex().initTeeFmspc.size(),
                                                  supplemental_data->tdx_init_tee_fmspc, (uint8_t)sizeof(supplemental_data->tdx_init_tee_fmspc)) != SGX_QL_SUCCESS)
                    {
                        ret = SGX_QL_ERROR_INVALID_PARAMETER;
                        break;
                    }

                    // Rest of the TDX 1.5 EX supplemental data that are available in quote version 5, body type TDX15EX_REPORT
                    supplemental_data->tdx_vmid = quote.getTdReport15Ex().vmid[0];
                    memcpy(supplemental_data->tdx_td_id, quote.getTdReport15Ex().tdId.data(), sizeof(supplemental_data->tdx_td_id));
                    memcpy(supplemental_data->tdx_init_server_td_hash, quote.getTdReport15Ex().initServTdHash.data(), sizeof(supplemental_data->tdx_init_server_td_hash));
                    memcpy(supplemental_data->tdx_init_server_td_attr, quote.getTdReport15Ex().initServTdAttributes.data(), sizeof(supplemental_data->tdx_init_server_td_attr));
                    memcpy(supplemental_data->tdx_curr_server_td_hash, quote.getTdReport15Ex().curServTdHash.data(), sizeof(supplemental_data->tdx_curr_server_td_hash));
                    memcpy(supplemental_data->tdx_curr_server_td_attr, quote.getTdReport15Ex().curServTdAttributes.data(), sizeof(supplemental_data->tdx_curr_server_td_attr));
                }
            }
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

        supplemental_data->qe_iden_tcb_eval_ref_num = qe_identity_obj.getTcbEvaluationDataNumber();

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
                if (memcpy_s(supplemental_data->platform_instance_id, sizeof(supplemental_data->platform_instance_id),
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
} // namespace intel::dcap::qvl_core::internal

// Contract check: the collateral fields QvlCore parses directly as C strings
// (tcb_info, qe_identity, and their issuer chains) must be non-NULL and
// NUL-terminated within their declared size, or json::TcbInfo::parse() /
// CertificateChain::parse() below can read past the caller's buffer.
// This is the only place that scan happens -- qve.cpp's is_collateral_deep_copied
// covers enclave residency and deliberately leaves NUL-termination to here, so
// the enclave path checks each buffer once rather than twice.
// root_ca_crl/pck_crl are excluded: they may be DER-encoded, so
// NUL-termination does not apply to them.
static bool is_collateral_well_formed(const struct _sgx_ql_qve_collateral_t *p_quote_collateral) {
    auto nul_terminated = [](const char *p, uint32_t size) {
        return p != NULL && size > 0 && strnlen(p, size) == size - 1;
    };
    return nul_terminated(p_quote_collateral->pck_crl_issuer_chain, p_quote_collateral->pck_crl_issuer_chain_size) &&
           nul_terminated(p_quote_collateral->tcb_info_issuer_chain, p_quote_collateral->tcb_info_issuer_chain_size) &&
           nul_terminated(p_quote_collateral->tcb_info, p_quote_collateral->tcb_info_size) &&
           nul_terminated(p_quote_collateral->qe_identity_issuer_chain, p_quote_collateral->qe_identity_issuer_chain_size) &&
           nul_terminated(p_quote_collateral->qe_identity, p_quote_collateral->qe_identity_size);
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
quote3_error_t qvl_core_get_quote_supplemental_data_size(
    uint32_t *p_data_size) {
    if (p_data_size == NULL) {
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
quote3_error_t qvl_core_get_quote_supplemental_data_version(
    uint32_t *p_version) {
    if (p_version == NULL) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    supp_ver_t tmp;
    tmp.major_version = SUPPLEMENTAL_DATA_VERSION;
    tmp.minor_version = SUPPLEMENTAL_V3_LATEST_MINOR_VERSION;

    *p_version = tmp.version;
    return SGX_QL_SUCCESS;
}
#endif


/**
 * Perform quote verification.
 *
 * @param p_quote[IN] - Pointer to an SGX Quote.
 * @param quote_size[IN] - Size of the buffer pointed to by p_quote (in bytes).
 * @param p_quote_collateral[IN] - This is a pointer to the Quote Certification Collateral provided by the caller.
 * @param expiration_check_date[IN] - This is the date that the QvE will use to determine if any of the inputted collateral have expired.
 * @param p_collateral_expiration_status[OUT] - Address of the outputted expiration status.  This input must not be NULL.
 * @param p_quote_verification_result[OUT] - Address of the outputted quote verification result.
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
quote3_error_t qvl_core_verify_quote_with_details(
    const uint8_t *p_quote,
    uint32_t quote_size,
    const struct _sgx_ql_qve_collateral_t *p_quote_collateral,
    const time_t expiration_check_date,
    uint32_t *p_collateral_expiration_status,
    sgx_ql_qv_result_t *p_quote_verification_result,
    uint32_t supplemental_data_size,
    uint8_t *p_supplemental_data,
    const uint8_t *root_pub_key,
    uint32_t root_pub_key_size,
    qvl_verification_details_t *p_details) {

    //validate result parameter pointers and set default values
    //in case of any invalid result parameter, set outputs_set = 0 and then return invalid (after setting
    //default values of valid result parameters)
    //
    bool outputs_set = 1;
    if (p_collateral_expiration_status) {
        *p_collateral_expiration_status = 1;
    }
    else {
        outputs_set = 0;
    }

    if (p_quote_verification_result) {
        *p_quote_verification_result = SGX_QL_QV_RESULT_UNSPECIFIED;
    }
    else {
        outputs_set = 0;
    }

    //check if supplemental data required, and validate its size matches sgx_ql_qv_supplemental_t struct. if so, set it to 0 before
    //
    if (p_supplemental_data && supplemental_data_size != sizeof(sgx_ql_qv_supplemental_t)) {
        outputs_set = 0;
    }
    if (outputs_set == 0) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }

    //validate parameters
    //
    if (p_quote == NULL ||
        quote_size < QUOTE_MIN_SIZE ||
        p_quote_collateral == NULL ||
        expiration_check_date <= 0 ||
        (p_supplemental_data == NULL && supplemental_data_size != 0)) {

        //one or more invalid parameters
        //
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }

    if (!is_collateral_well_formed(p_quote_collateral)) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }

    //the trust anchor is the caller's to supply and QvlCore keeps no default, so a
    //missing or malformed one is a hard error -- never a silent fallback
    //
    if (root_pub_key == NULL ||
        root_pub_key_size != ROOT_PUB_KEY_SIZE ||
        root_pub_key[0] != ROOT_PUB_KEY_UNCOMPRESSED_PREFIX) {

        return SGX_QL_ERROR_INVALID_PARAMETER;
    }

    //validate collateral version
    //
    if (p_quote_collateral->version != QVE_COLLATERAL_VERSION1 &&
         p_quote_collateral->version != QVE_COLLATERAL_VERSION3 &&
         p_quote_collateral->version != QVE_COLLATERAL_VERSOIN31 &&
         p_quote_collateral->version != QVE_COLLATERAL_VERSION4) {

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

        std::vector<uint8_t> trusted_root_pub_key;

        // root_pub_key was already rejected if NULL, not 65 bytes, or not 0x04-prefixed
        std::copy(root_pub_key, root_pub_key + root_pub_key_size, std::back_inserter(trusted_root_pub_key));

        //check root public key
        //
        if (trusted_root_pub_key != root_pub_key_from_cert) {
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
                ret = intel::dcap::qvl_core::internal::qve_set_quote_supplemental_data(quote,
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

            // Hand back what we parsed, so a caller rendering the result in its
            // own format does not have to parse the collateral a second time.
            if (p_details != NULL) {
                auto details_pck_cert = chain.getPckCert();
                if (details_pck_cert == nullptr) {
                    ret = SGX_QL_PCK_CERT_CHAIN_ERROR;
                    break;
                }
                // chain was parsed from this quote above, so the PCK cert already
                // carries the FMSPc; re-extracting it would parse the chain twice.
                const auto &details_fmspc = details_pck_cert->getFmspc();
                if (details_fmspc.size() != FMSPC_SIZE) {
                    ret = SGX_QL_PCK_CERT_CHAIN_ERROR;
                    break;
                }
                std::copy(details_fmspc.begin(), details_fmspc.end(), p_details->fmspc);
                p_details->quote = quote;
                p_details->pck_cert = details_pck_cert;
                p_details->tcb_info = tcb_info_obj;
                p_details->qe_identity = enclaveIdentity;
            }
        }

    } while (0);


#ifdef SGX_TRUSTED

    //defense-in-depth: validate that input current_time still returned by getCurrentTime
    //
    if (ret == SGX_QL_SUCCESS && set_time != getCurrentTime(&expiration_check_date)) {
        ret = SGX_QL_ERROR_UNEXPECTED;
    }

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
    uint32_t root_pub_key_size) {
    return qvl_core_verify_quote_with_details(p_quote, quote_size,
        p_quote_collateral,
        expiration_check_date, p_collateral_expiration_status,
        p_quote_verification_result,
        supplemental_data_size, p_supplemental_data,
        root_pub_key, root_pub_key_size, NULL);
}

quote3_error_t qvl_core_map_model_to_fmspc(
    const char* model,
    ll_qvl_attestation_env_t environment,
    char* fmspc)
{
    Status res = STATUS_MISSING_PARAMETERS;
    quote3_error_t ret = TEE_ERROR_UNEXPECTED;

    res = mapModelToFmspc(model, environment, fmspc);
    if (res != STATUS_OK) {
        ret = status_error_to_quote3_error(res);
    }
    else
    {
        ret = TEE_SUCCESS;
    }
    return ret;
}

quote3_error_t qvl_core_verify_collaterals(const struct _sgx_ql_qve_collateral_t *p_collateral,
                                      const time_t expiration_check_date,
                                      const uint8_t *root_pub_key,
                                      uint32_t root_pub_key_size,
                                      const char fmspc[FMSPC_SIZE],
                                      uint32_t *p_collateral_expiration_status)
{
    Status res = STATUS_MISSING_PARAMETERS;
    quote3_error_t ret = TEE_ERROR_UNEXPECTED;
    std::vector<uint8_t> trusted_root_pub_key;
    bool early_expiry_detected = false;
    std::array<const char*, 2> crls;
    std::string root_crl;
    std::string root_cert_str;
    CertificateChain chain;
    constexpr int EXPECTED_NUMBER_OF_CERTS_IN_QE_IDENTITY_CHAIN = 2;
    std::vector<uint8_t> tcb_fmspc;
    json::TcbInfo tcb_info;
    json::EnclaveIdentity qe_identity;
    time_t tcb_info_next_update;
    time_t qe_identity_next_update;

    //validate parameters
    //
    if (p_collateral == NULL ||
        p_collateral_expiration_status == NULL ||
        fmspc == NULL) {
        return TEE_ERROR_INVALID_PARAMETER;
    }

    //the trust anchor is the caller's to supply and QvlCore keeps no default, so a
    //missing or malformed one is a hard error -- never a silent fallback
    //
    if (root_pub_key == NULL ||
        root_pub_key_size != ROOT_PUB_KEY_SIZE ||
        root_pub_key[0] != ROOT_PUB_KEY_UNCOMPRESSED_PREFIX) {

        return TEE_ERROR_INVALID_PARAMETER;
    }

    *p_collateral_expiration_status = 1;
    do {
        //if user provide DER encoding Root CA CRL, try to convert it to hex encoding
        //
        if (!check_pem_crl(p_collateral->root_ca_crl, p_collateral->root_ca_crl_size)) {
            if (!check_hex_crl(p_collateral->root_ca_crl, p_collateral->root_ca_crl_size)) {
                root_crl = byte_to_hexstring(reinterpret_cast<const uint8_t*>(p_collateral->root_ca_crl), p_collateral->root_ca_crl_size, false);

                if (root_crl.empty())
                    break;
            }
        }

        if (!root_crl.empty())
            crls[0] = root_crl.c_str();
        else
            crls[0] = p_collateral->root_ca_crl;

        //parse QE Identity issuer chain into CertificateChain object. return error in case of failure
        //
        if (chain.parse(p_collateral->qe_identity_issuer_chain) != STATUS_OK ||
            chain.length() != EXPECTED_NUMBER_OF_CERTS_IN_QE_IDENTITY_CHAIN) {
            ret = TEE_PCK_CERT_CHAIN_ERROR;
            break;
        }

        //extract root CA from provided chain
        auto root_cert = chain.getRootCert();
        x509::Certificate root_cert_x509;

        //compare to nullptr (C++ way of comparing pointers to NULL), otherwise gcc will report a compilation warning
        //
        if (root_cert == nullptr) {
            ret = TEE_PCK_CERT_CHAIN_ERROR;
            break;
        }

        try
        {
            root_cert_x509 = x509::Certificate(*root_cert);
        }
        catch (...)
        {
            ret = TEE_PCK_CERT_UNSUPPORTED_FORMAT;
            break;
        }

        auto root_pub_key_from_cert = root_cert_x509.getPubKey();

        // root_pub_key was already rejected if NULL, not 65 bytes, or not 0x04-prefixed
        std::copy(root_pub_key, root_pub_key + root_pub_key_size, std::back_inserter(trusted_root_pub_key));

        //check root public key
        //
        if (trusted_root_pub_key != root_pub_key_from_cert) {
            ret = TEE_ERROR_PUB_KEY_ID_MISMATCH; // TEE_ROOT_KEY_ID_MISMATCH
            break;
        }

        root_cert_str = root_cert_x509.getPem();

        //use LL QVL sgxAttestationVerifyTCBInfo to parse and verify TCB Info
        res = sgxAttestationVerifyTCBInfo(p_collateral->tcb_info, p_collateral->tcb_info_issuer_chain, crls[0], root_cert_str.c_str(), &expiration_check_date);
        if (res != STATUS_OK) {
            if (is_expiration_error(res)) {
                *p_collateral_expiration_status = 1;
                early_expiry_detected = true;
            }
            else {
                ret = status_error_to_quote3_error(res); // TEE_INVALID_TD_TCBINFO and TEE_RESULT_INVALID_SIGNATURE
                break;
            }
        }

        //use LL QVL sgxAttestationVerifyEnclaveIdentitty to parse and verify QE Identity
        res = sgxAttestationVerifyEnclaveIdentity(p_collateral->qe_identity, p_collateral->qe_identity_issuer_chain, crls[0], root_cert_str.c_str(), &expiration_check_date);
        if (res != STATUS_OK) {
            if (is_expiration_error(res)) {
                *p_collateral_expiration_status = 1;
                early_expiry_detected = true;
            }
            else {
                ret = status_error_to_quote3_error(res); // TEE_INVALID_TD_TCBINFO and TEE_RESULT_INVALID_SIGNATURE
                break;
            }
        }

        ret = TEE_SUCCESS;
    } while (0);

    if (p_collateral->tcb_info == NULL ||
        p_collateral->tcb_info_size == 0 ||
        memchr(p_collateral->tcb_info, '\0', p_collateral->tcb_info_size) != p_collateral->tcb_info +
                    p_collateral->tcb_info_size - 1)
    {
        // Invalid TCB Info collateral
        return TEE_ERROR_INVALID_PARAMETER;
    }

    try {

        tcb_info = json::TcbInfo::parse(p_collateral->tcb_info);
        qe_identity = json::EnclaveIdentity::parse(p_collateral->qe_identity);
        tcb_fmspc = tcb_info.getFmspc();
        tcb_info_next_update = tcb_info.getNextUpdate();
        qe_identity_next_update = qe_identity.getNextUpdate();
    }
    catch (...)
    {
        // Invalid TCB Info format
        return TEE_ERROR_INVALID_PARAMETER;
    }
    if (tcb_fmspc.size() != FMSPC_SIZE ||
        memcmp(tcb_fmspc.data(), fmspc, FMSPC_SIZE) != 0) {
        // FMSPC from TCB Info does not match mapped FMSPC
        return TEE_ERROR_INVALID_PARAMETER;
    }

    //update collateral expiration status
    // *p_collateral_expiration_status starts at 1 (safe conservative default).
    // *p_collateral_expiration_status = 0 if none of the collaterals has expired (compared to the inputted expiration_check_date)
    // *p_collateral_expiration_status = 1 if one or more of the collaterals has expired (compared to the inputted expiration_check_date)
    if (tcb_info_next_update <= expiration_check_date || qe_identity_next_update <= expiration_check_date) {
        *p_collateral_expiration_status = 1;
    }
    else if (!early_expiry_detected)
    {
        // No early sub-check fired and collateral check is fresh
        *p_collateral_expiration_status = 0;
    }
    // else: early_expiry_detected == true and collateral check is fresh;
    // preserve the 1 already latched — do not overwrite with 0.
    return ret;
}

quote3_error_t qvl_core_tdx_evaluate_tcb(const uint8_t tcbComponents[],
                                  uint32_t pceSvn,
                                  uint16_t qeSvn,
                                  const uint8_t teeTcbSvns[],
                                  const char* tcbInfo,
                                  const char* qeIdentity,   /* optional, NULL allowed */
                                  sgx_ql_qv_result_t* tcbStatus,
                                  time_t* tcbDate,
                                  char advisoryIds[]) // comma-separated list
{
    Status res = STATUS_MISSING_PARAMETERS;
    quote3_error_t ret = TEE_ERROR_UNEXPECTED;
    Status internalTcbStatus = STATUS_MISSING_PARAMETERS;

    do {
        res = tdxEvaluateTCB(tcbComponents, pceSvn, qeSvn, teeTcbSvns, tcbInfo, qeIdentity, &internalTcbStatus, tcbDate, advisoryIds);

        if (res != STATUS_OK) {
            ret = status_error_to_quote3_error(res);
            break;
        }
        *tcbStatus = status_error_to_ql_qve_result(internalTcbStatus);
        ret = TEE_SUCCESS;
    } while (0);

    return ret;
}
