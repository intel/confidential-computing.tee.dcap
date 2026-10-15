/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

/* The comparators, built as C against the SDK's tlibc (see Makefile). */

#include "sgx_dcap_root_key_id.h"

bool trusted_root_key_id_matches(const uint8_t *p_root_key_id, size_t root_key_id_size, const char *p_ref);
bool trusted_token_root_key_id_matches(const char *p_token_root_key_id, size_t token_root_key_id_size, const char *p_ref);

bool trusted_root_key_id_matches(const uint8_t *p_root_key_id, size_t root_key_id_size, const char *p_ref)
{
    return tee_qv_root_key_id_matches(p_root_key_id, root_key_id_size, p_ref);
}

bool trusted_token_root_key_id_matches(const char *p_token_root_key_id, size_t token_root_key_id_size, const char *p_ref)
{
    return tee_qv_token_root_key_id_matches(p_token_root_key_id, token_root_key_id_size, p_ref);
}
