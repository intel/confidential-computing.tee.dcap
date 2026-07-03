// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#include "network_wrapper.h"
#include "pck_cert_selection.h"
#include "sgx_default_qcnl_wrapper.h"

#include <cstdarg>


sgx_qcnl_error_t qcnl_https_request(const char * /*url*/,
                                    const http_header_map & /*header_map*/,
                                    const char * /*req_body*/,
                                    uint32_t /*req_body_size*/,
                                    const uint8_t * /*user_token*/,
                                    uint16_t /*user_token_size*/,
                                    char ** /*resp_msg*/,
                                    uint32_t & /*resp_size*/,
                                    char ** /*resp_header*/,
                                    uint32_t & /*header_size*/)
{
    return SGX_QCNL_NETWORK_ERROR;
}

// The following symbols have C linkage in their declaring headers; define them
// inside an explicit extern "C" block so the linkage stays correct regardless
// of include ordering.
extern "C" {

void qcnl_log(sgx_ql_log_level_t /*level*/, const char * /*fmt*/, ...)
{
}

pck_cert_selection_res_t pck_cert_select(const cpu_svn_t * /*platform_svn*/,
                                                    uint16_t /*pce_isvsvn*/,
                                                    uint16_t /*pce_id*/,
                                                    const char * /*tcb_info*/,
                                                    const char * /*pem_certs*/[],
                                                    uint32_t /*ncerts*/,
                                                    uint32_t * /*best_cert_index*/)
{
    return PCK_CERT_SELECT_INVALID_ARG;
}

pck_cert_selection_res_t pck_cert_select_with_component(const cpu_svn_t * /*platform_svn*/,
                                                        uint16_t /*pce_isvsvn*/,
                                                        uint16_t /*pce_id*/,
                                                        const char * /*tcb_info*/,
                                                        const char * /*pem_certs*/[],
                                                        uint32_t /*ncerts*/,
                                                        uint32_t * /*best_cert_index*/)
{
    return PCK_CERT_SELECT_INVALID_ARG;
}

void sgx_qcnl_free_pck_cert_chain(sgx_ql_config_t * /*p_quote_config*/) {}
void sgx_qcnl_free_pck_crl_chain(uint8_t * /*p_crl_chain*/) {}
void sgx_qcnl_free_tcbinfo(uint8_t * /*p_tcbinfo*/) {}
void sgx_qcnl_free_qe_identity(uint8_t * /*p_qe_identity*/) {}
void sgx_qcnl_free_qve_identity(char * /*p_qve_identity*/, char * /*p_qve_identity_issuer_chain*/) {}
void sgx_qcnl_free_root_ca_crl(uint8_t * /*p_root_ca_crl*/) {}
void tee_qcnl_free_platform_policy(uint8_t * /*p_platform_policy*/) {}

}  // extern "C"


