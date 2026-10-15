/*
 * Copyright (C) 2011-2021 Intel Corporation. All rights reserved.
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

#include "Enclave_t.h" /* print_string */
#include <stdarg.h>
#include <stddef.h> /* offsetof */
#include <stdio.h> /* vsnprintf */
#include <string.h>
#include "sgx_utils.h"
#include "sgx_dcap_root_key_id.h"


sgx_status_t ecall_get_target_info(sgx_target_info_t* target_info) {
    return sgx_self_target(target_info);
}

quote3_error_t ecall_verify_qve_report_and_root_key_id(
    const uint8_t *p_quote,
    uint32_t quote_size,
    const sgx_ql_qe_report_info_t *p_qve_report_info,
    time_t expiration_check_date,
    uint32_t collateral_expiration_status,
    sgx_ql_qv_result_t quote_verification_result,
    const uint8_t *p_supplemental_data,
    uint32_t supplemental_data_size,
    sgx_isv_svn_t qve_isvsvn_threshold)
{
    // The supplemental data is trustworthy only once TVL has verified the QvE
    // report that binds it.
    quote3_error_t ret = sgx_tvl_verify_qve_report_and_identity(p_quote,
                                                                quote_size,
                                                                p_qve_report_info,
                                                                expiration_check_date,
                                                                collateral_expiration_status,
                                                                quote_verification_result,
                                                                p_supplemental_data,
                                                                supplemental_data_size,
                                                                qve_isvsvn_threshold);
    if (ret != TEE_SUCCESS)
        return ret;

    // Redundant here: TVL has just verified a genuine QvE, and QvE always uses
    // the LIV root. This mainly shows how a verifier that does not use QvE and
    // TVL can still check the root key id - in an enclave, against an id built
    // into it rather than passed by the host.
    const size_t root_key_id_offset = offsetof(sgx_ql_qv_supplemental_t, root_key_id);
    if (supplemental_data_size < root_key_id_offset + ROOT_KEY_ID_SIZE)
        return TEE_ERROR_INVALID_PARAMETER;
    if (!tee_qv_root_key_id_matches(p_supplemental_data + root_key_id_offset,
                                    ROOT_KEY_ID_SIZE,
                                    INTEL_ROOT_KEY_ID_LIV))
        return TEE_ROOT_CA_UNTRUSTED;

    return TEE_SUCCESS;
}
