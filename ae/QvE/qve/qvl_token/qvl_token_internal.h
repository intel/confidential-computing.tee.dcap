/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef QVL_TOKEN_INTERNAL_H
#define QVL_TOKEN_INTERNAL_H

#include <time.h>
#include <sgx_qve_header.h>
#include "rapidjson/document.h"

namespace intel::dcap::qvl_token::internal {
/**
 * Append the TDX QE Identity entry of the QVT result token to obj.
 *
 * @param request_id[IN] - REQUEST_ID_LEN bytes of request nonce.
 * @param verification_date[IN] - Verification time recorded in the audit section.
 * @param p_supplemental_data[IN] - Optional. If NULL, the measurement section is left empty.
 * @param obj[IN/OUT] - JSON array the entry is pushed onto.
 * @param allocator[IN] - Allocator of the document that owns obj.
 */
void tdx_qe_identity_generator(
    const char *request_id,
    time_t verification_date,
    const sgx_ql_qv_supplemental_t *p_supplemental_data,
    rapidjson::Value &obj,
    rapidjson::MemoryPoolAllocator<rapidjson::CrtAllocator> &allocator);

} // namespace intel::dcap::qvl_token::internal

#endif //QVL_TOKEN_INTERNAL_H
