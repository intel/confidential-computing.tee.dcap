/*
 * Copyright(c) 2011-2026 Intel Corporation
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/**
 * @file qvl_utils.h
 * @brief Helpers shared between QvlCore and QvlToken.
 *
 * Internal to the QVL implementation: these are not part of the verification API
 * and no external consumer should rely on them. They are declared here only
 * because QvlToken needs them, and the header is C++ only.
 *
 * @note None of these is expected to survive as-is once QvlCore and QvlToken
 *       become separate components. byte_to_hexstring is a general purpose
 *       formatter that fits AttestationCommons, SGXSSL_init should become an
 *       internal lazy initialisation of QvlCore, and is_collateral_deep_copied
 *       is an enclave boundary check that belongs with the enclave glue.
 */

#ifndef _QVL_UTILS_H_
#define _QVL_UTILS_H_

#include <stdint.h>
#include <string>

// SGX SDK header: defines _sgx_ql_qve_collateral_t, used below.
#include <sgx_ql_quote.h>

/**
 * Initialise the SGXSSL/OpenSSL provider used by quote verification.
 *
 * Idempotent, and expected to be called before any verification work. Not
 * thread-safe: the QvE is single threaded.
 *
 * @return 0 on success, non-zero if the provider could not be initialised.
 */
int SGXSSL_init(void);

/**
 * Format a byte buffer as a lowercase hex string.
 *
 * @param data[IN] - Pointer to the bytes to format.
 * @param len[IN] - Number of bytes to read from data.
 * @param big_endian[IN] - true to emit the bytes in order, false to reverse them.
 *
 * @return The formatted string, or an empty string if data is NULL or len is 0.
 */
std::string byte_to_hexstring(const uint8_t* data, size_t len, bool big_endian);

/**
 * Check that a collateral structure and everything it points at lie inside the
 * enclave, i.e. that the caller's collateral was deep copied across the boundary
 * rather than left in untrusted memory.
 *
 * @param p_quote_collateral[IN] - Collateral to check.
 *
 * @return true if the structure and all of its buffers are within the enclave.
 */
bool is_collateral_deep_copied(const struct _sgx_ql_qve_collateral_t *p_quote_collateral);

#endif //_QVL_UTILS_H_
