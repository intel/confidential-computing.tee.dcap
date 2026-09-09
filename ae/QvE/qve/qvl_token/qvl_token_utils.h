/*
 * Copyright(c) 2011-2026 Intel Corporation
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/**
 * @file qvl_token_utils.h
 * @brief Helpers private to QvlToken.
 *
 * Internal to the QVL implementation: these are not part of the verification API
 * and no external consumer should rely on them.
 */

#ifndef _QVL_TOKEN_UTILS_H_
#define _QVL_TOKEN_UTILS_H_

#include <stddef.h>
#include <string>

/**
 * Base64-encode exactly len bytes from raw_char.
 *
 * Binary-safe: callers MUST pass the exact number of bytes to encode. This does
 * not inspect the buffer for a trailing NUL, because doing so would silently
 * truncate legitimate trailing 0x00 bytes in binary inputs (e.g. the 16-byte
 * request ID, DER-encoded CRLs).
 *
 * @param raw_char[IN] - Pointer to the bytes to encode.
 * @param len[IN] - Number of bytes to read from raw_char.
 *
 * @return The encoded string, or an empty string on bad input or encode failure.
 */
std::string char_to_base64(unsigned char const* raw_char, size_t len);

/**
 * Base64-encode a collateral text field (PEM cert chain, JSON body) whose
 * declared size historically includes a trailing NUL byte.
 *
 * Strips a single trailing '\0' so the output matches the pre-existing
 * behaviour of these fields. Do NOT use for binary buffers.
 *
 * @param text[IN] - Pointer to the text to encode.
 * @param size[IN] - Declared size of text, possibly including a trailing NUL.
 *
 * @return The encoded string, or an empty string if text is NULL.
 */
std::string text_field_to_base64(const char* text, size_t size);

#endif //_QVL_TOKEN_UTILS_H_
