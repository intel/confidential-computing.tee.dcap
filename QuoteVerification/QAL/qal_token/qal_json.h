/**
* Copyright (c) 2011-2025, Intel Corporation
*
* Redistribution and use in source and binary forms, with or without
* modification, are permitted provided that the following conditions are met:
*
*    * Redistributions of source code must retain the above copyright notice,
*      this list of conditions and the following disclaimer.
*    * Redistributions in binary form must reproduce the above copyright
*      notice, this list of conditions and the following disclaimer in the
*      documentation and/or other materials provided with the distribution.
*    * Neither the name of Intel Corporation nor the names of its contributors
*      may be used to endorse or promote products derived from this software
*      without specific prior written permission.
*
* THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
* AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
* IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
* DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE
* FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
* DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
* SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
* CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
* OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
* OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

#pragma once
#include <string>
#include <stdint.h>
#include <map>
#include <sgx_ql_lib_common.h>

#define FMSPC_SIZE 6
typedef enum _claim_type_t
{
    HEADER,
    PAYLOAD
} claim_type_t;

typedef struct __policy_t
{
    std::string description;
    std::string policy;
} policy_t;

extern const std::map<std::string, policy_t> g_default_policy_map;

// Opaque parse context; defined in qal_json.cpp. Callers hold only a pointer.
struct construct_json_ctx;

quote3_error_t construct_complete_json(const uint8_t *p_verification_result_token,
                                       uint8_t **p_qaps, uint8_t qaps_count,
                                       const uint8_t *p_default_platform_policy,
                                       uint32_t default_platform_policy_size,
                                       std::string &output_json);

// construct_complete_json split so the caller can fetch a default platform
// policy (keyed by fmspc) between the phases, without the engine fetching or
// re-parsing the input. finalize consumes p_ctx (frees it even on error).
quote3_error_t construct_complete_json_parse(const uint8_t *p_verification_result_token,
                                             uint8_t **p_qaps, uint8_t qaps_count,
                                             construct_json_ctx **pp_ctx,
                                             uint8_t fmspc[FMSPC_SIZE],
                                             bool *p_need_default_platform_policy);

quote3_error_t construct_complete_json_finalize(construct_json_ctx *p_ctx,
                                                const uint8_t *p_default_platform_policy,
                                                uint32_t default_platform_policy_size,
                                                std::string &output_json);

std::string get_info_from_jwt(const char *p_jwt_str,
                              const char *claim_name,
                              claim_type_t ctype,
                              std::string &signature,
                              std::string &jwk);
