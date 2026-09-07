/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef _QVE_UTILS_H
#define _QVE_UTILS_H

#include <algorithm>
#include <climits>
#include <cstring>
#include <map>
#include <type_traits>

#include "CertVerification/CertificateChain.h"
#include "PckParser/CrlStore.h"
#include "SgxEcdsaAttestation/QuoteVerification.h"
#include "SgxEcdsaAttestation/AttestationParsers.h"
#include "QuoteVerification/Quote.h"
#include <sgx_qve_header.h>
#include <sgx_ql_lib_common.h>

#define NUMBER_OF_DATES_TO_COMPARE 8
#define VER_COLLAT_ADVISORY_IDS_SIZE 450
#define VER_COLLAT_TCB_STATUS_SIZE   50

using namespace intel::sgx::dcap::parser;
using namespace intel::sgx::dcap::parser::x509;
using namespace intel::sgx::dcap::parser::json;
using namespace intel::sgx::dcap::pckparser;


#pragma pack(push, 1) // Set alignment to 1 byte
struct verification_collateral_info_t
{
    // header
    int16_t id {0};
    int16_t version {0};

    // data
    time_t issue_date_min {0};
    time_t issue_date_max {0};
    time_t expiration_date_min {0};

    uint32_t tcb_eval_data_num {0};

    time_t launch_tcb_date {0};
    time_t current_tcb_date {0};

    char launch_advisory_ids[VER_COLLAT_ADVISORY_IDS_SIZE] = {0};
    char current_advisory_ids[VER_COLLAT_ADVISORY_IDS_SIZE] = {0};

    char launch_tcb_status[VER_COLLAT_TCB_STATUS_SIZE] = {0};
    char current_tcb_status[VER_COLLAT_TCB_STATUS_SIZE] = {0};
};
#pragma pack(pop) // Restore default alignment

struct supplemental_dates_t
{
    time_t earliest_issue_date = 0;
    time_t earliest_expiration_date = 0;
    time_t latest_issue_date = 0;
    time_t qe_iden_earliest_issue_date = 0;
    time_t qe_iden_latest_issue_date = 0;
    time_t qe_iden_earliest_expiration_date = 0;
};

template
<
    typename T,
    typename std::enable_if<std::is_integral<T>::value, int>::type = 0
>
T parseBytesLE(const uint8_t *raw, size_t offset = 0)
{
    static_assert(CHAR_BIT == 8, "Requires 8 bit byte");

    static constexpr size_t SIZE = sizeof(T);

    T ret{0};
    for(size_t i = offset, pos = SIZE - 1; i < offset + SIZE; ++i, --pos)
    {
        const size_t op = (SIZE - 1 - pos) * 8;
        ret |= static_cast<T>(raw[i]) << op;
    }

    return ret;
}

/**
 * Check if a given status code is an expiration error or not.
 *
 * @param status_err[IN] - Status error code.
 *
 * @return 1: Status indicates an expiration error.
 * @return 0: Status indicates error other than expiration error.
*
 **/
inline bool is_nonterminal_error(Status status_err) {
    auto nonterminal_errors = {
        STATUS_TCB_OUT_OF_DATE,
        STATUS_TCB_OUT_OF_DATE_CONFIGURATION_NEEDED,
        STATUS_SGX_ENCLAVE_IDENTITY_OUT_OF_DATE,
        STATUS_SGX_ENCLAVE_REPORT_ISVSVN_OUT_OF_DATE,
        STATUS_QE_IDENTITY_OUT_OF_DATE,
        STATUS_SGX_TCB_INFO_EXPIRED,
        STATUS_SGX_PCK_CERT_CHAIN_EXPIRED,
        STATUS_SGX_CRL_EXPIRED,
        STATUS_SGX_SIGNING_CERT_CHAIN_EXPIRED,
        STATUS_SGX_ENCLAVE_IDENTITY_EXPIRED,
        STATUS_TCB_CONFIGURATION_NEEDED,
        STATUS_TCB_SW_HARDENING_NEEDED,
        STATUS_TCB_CONFIGURATION_AND_SW_HARDENING_NEEDED,
        STATUS_TCB_TD_RELAUNCH_ADVISED,
        STATUS_TCB_TD_RELAUNCH_ADVISED_CONFIGURATION_NEEDED
    };

    return std::find(nonterminal_errors.begin(), nonterminal_errors.end(), status_err) != nonterminal_errors.end();
}

/**
 * Check if a given status code is an expiration error or not.
 *
 * @param status_err[IN] - Status error code.
 *
 * @return 1: Status indicates an expiration error.
 * @return 0: Status indicates error other than expiration error.
*
 **/
inline bool is_expiration_error(Status status_err) {
    auto expiration_errors = {
        STATUS_SGX_TCB_INFO_EXPIRED,
        STATUS_SGX_PCK_CERT_CHAIN_EXPIRED,
        STATUS_SGX_CRL_EXPIRED,
        STATUS_SGX_SIGNING_CERT_CHAIN_EXPIRED,
        STATUS_SGX_ENCLAVE_IDENTITY_EXPIRED
    };
    return std::find(expiration_errors.begin(), expiration_errors.end(), status_err) != expiration_errors.end();
}

inline sgx_ql_qv_result_t status_error_to_ql_qve_result(TcbStatus status) {
    const std::map<TcbStatus, sgx_ql_qv_result_t> translation_map = {
            {TcbStatus::UpToDate, SGX_QL_QV_RESULT_OK},
            {TcbStatus::Revoked, SGX_QL_QV_RESULT_REVOKED},
            {TcbStatus::OutOfDate, SGX_QL_QV_RESULT_OUT_OF_DATE},
            {TcbStatus::OutOfDateConfigurationNeeded, SGX_QL_QV_RESULT_OUT_OF_DATE_CONFIG_NEEDED},
            {TcbStatus::ConfigurationNeeded, SGX_QL_QV_RESULT_CONFIG_NEEDED}
    };
    auto ret_it = translation_map.find(status);
    return ret_it != translation_map.end() ? ret_it->second : SGX_QL_QV_RESULT_UNSPECIFIED;
}

/**
 * Map a TCB status string, as emitted by the low-level QVL in the verification
 * collateral info, to sgx_ql_qv_result_t. The accepted strings mirror QVL's
 * STATUS_TO_TCB_STRING_MAP (see StatusPrinter.cpp).
 *
 * @param tcb_status[IN] - NUL-terminated TCB status string.
 *
 * @return sgx_ql_qv_result_t that matches tcb_status, or
 *         SGX_QL_QV_RESULT_UNSPECIFIED if the string is null or unrecognized.
 **/
inline sgx_ql_qv_result_t tcb_status_string_to_ql_qve_result(const char *tcb_status) {
    if (tcb_status == NULL) {
        return SGX_QL_QV_RESULT_UNSPECIFIED;
    }

    // Table-driven lookup. A static const array (rather than std::map) keeps this
    // allocation-free and enclave-safe while remaining easy to keep in sync with
    // QVL's STATUS_TO_TCB_STRING_MAP (see StatusPrinter.cpp).
    static const struct {
        const char *status;
        sgx_ql_qv_result_t result;
    } tcb_status_map[] = {
        { "UpToDate",                             SGX_QL_QV_RESULT_OK },
        { "OutOfDate",                            SGX_QL_QV_RESULT_OUT_OF_DATE },
        { "OutOfDateConfigurationNeeded",         SGX_QL_QV_RESULT_OUT_OF_DATE_CONFIG_NEEDED },
        { "ConfigurationNeeded",                  SGX_QL_QV_RESULT_CONFIG_NEEDED },
        { "ConfigurationAndSWHardeningNeeded",    SGX_QL_QV_RESULT_CONFIG_AND_SW_HARDENING_NEEDED },
        { "SWHardeningNeeded",                    SGX_QL_QV_RESULT_SW_HARDENING_NEEDED },
        { "Revoked",                              SGX_QL_QV_RESULT_REVOKED },
        { "TDRelaunchAdvised",                    TEE_QV_RESULT_TD_RELAUNCH_ADVISED },
        { "TDRelaunchAdvisedConfigurationNeeded", TEE_QV_RESULT_TD_RELAUNCH_ADVISED_CONFIG_NEEDED },
    };

    for (const auto &entry : tcb_status_map) {
        if (strcmp(tcb_status, entry.status) == 0) {
            return entry.result;
        }
    }
    return SGX_QL_QV_RESULT_UNSPECIFIED;
}

/**
 * Check that the tail of a fixed-size report_data field is zero padding.
 *
 * report_data is a fixed-length binary field (no NUL terminator), so it must
 * never be inspected with strlen() -- a fully non-zero field would read past
 * the buffer. A QvE user-data binding stores a SHA-384 digest in the first
 * hash_len bytes and requires every remaining byte in [hash_len, data_len) to
 * be zero.
 *
 * @param report_data[IN] - Pointer to the report_data bytes.
 * @param data_len[IN]    - Total size of the report_data field.
 * @param hash_len[IN]    - Length of the leading digest; bytes after this must be zero.
 *
 * @return true  if report_data is non-null, hash_len <= data_len, and every
 *               byte in [hash_len, data_len) is zero.
 * @return false otherwise.
 **/
inline bool report_data_padding_is_zero(const uint8_t *report_data, size_t data_len, size_t hash_len) {
    if (report_data == nullptr || hash_len > data_len) {
        return false;
    }
    for (size_t i = hash_len; i < data_len; i++) {
        if (report_data[i] != 0) {
            return false;
        }
    }
    return true;
}

/**
 * Helper function to return earliest & latest issue date and expiration date comparing all collaterals.
 * @param cert_chain_obj[IN] - CertificateChain object containing PCK Cert chain (for quote with cert type 5, this should be extracted from the quote).
 * @param tcb_info_obj[IN] - TcbInfo object.
 * @param qe_identity_obj[IN] - Quoting Enclave Identity.
 * @param qe_identity_issuer_chain[IN] - CertificateChain object containing QE Identity Issuer chain in PEM format.
 * @param tcb_info_issuer_chain[IN] - CertificateChain object containing TCB Info Issuer chain in PEM format.
 * @param pck_crl_issuer_chain[IN] - PCK CertificateChain object taken from quote collateral Issuer chain in PEM format.
 * @param root_ca_crl_store[IN] - Root CA CRL store
 * @param pck_crl_store[IN] - Intermediate CA CRL store.
 * @param supplemental_dates_t[OUT] - Pointer to struct to store all supplemental dates.
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_ERROR_INVALID_PARAMETER
 *      - SGX_QL_ATT_KEY_CERT_DATA_INVALID
 *      - SGX_QL_QUOTE_CERTIFICATION_DATA_UNSUPPORTED
 *      - SGX_QL_ERROR_UNEXPECTED
 **/
quote3_error_t qve_get_collateral_dates(const CertificateChain &cert_chain_obj,
                                        const json::TcbInfo &tcb_info_obj,
                                        const json::EnclaveIdentity &qe_identity_obj,
                                        const CertificateChain &qe_identity_issuer_chain,
                                        const CertificateChain &tcb_info_issuer_chain,
                                        const CertificateChain &pck_crl_issuer_chain,
                                        const CrlStore &root_ca_crl_store,
                                        const CrlStore &pck_crl_store,
                                        supplemental_dates_t &supplemental_dates);


time_t getEarliestIssueDate(const CertificateChain &chain);
time_t getLatestIssueDate(const CertificateChain &chain);
time_t getEarliestExpirationDate(const CertificateChain &chain);

quote3_error_t deserializeVerCollatInfo(const std::vector<uint8_t> &bytes, verification_collateral_info_t &info);

bool isTdxTcbHigherOrEqual(const intel::sgx::dcap::Quote& quote, const parser::json::TcbLevel& tcbLevel);
bool isTcbComponentSvnHigherOrEqual(const parser::x509::PckCertificate& pckCert, const parser::json::TcbLevel& tcbLevel);
const json::TcbLevel& getMatchingTcbLevel(const json::TcbInfo *tcbInfo,
                            const x509::PckCertificate &pckCert,
                            const intel::sgx::dcap::Quote &quote);

#endif //_QVE_UTILS_H
