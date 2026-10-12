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
 *       formatter that fits AttestationCommons.
 */

#ifndef _QVL_UTILS_H_
#define _QVL_UTILS_H_

#include <stddef.h>
#include <stdint.h>
#include <string>

/**
 * Format a byte buffer as an uppercase hex string.
 *
 * @param data[IN] - Pointer to the bytes to format.
 * @param len[IN] - Number of bytes to read from data.
 * @param big_endian[IN] - true to reverse the bytes first, false to emit them in
 *                         memory order.
 *
 * @return The formatted string, or an empty string if data is NULL or len is 0.
 */
std::string byte_to_hexstring(const uint8_t* data, size_t len, bool big_endian);

#endif //_QVL_UTILS_H_
