/*
 * Copyright(c) 2011-2026 Intel Corporation
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "qvl_token_utils.h"

#include <climits>

#include <openssl/evp.h>

std::string char_to_base64(unsigned char const* raw_char, size_t len)
{
    if (raw_char == NULL || len == 0) {
        return {};
    }
    // EVP_EncodeBlock takes an int length, NUL-terminates its output and reports
    // the written length as an int, so cap len where the encoded size still fits.
    if (len > 3 * (static_cast<size_t>(INT_MAX) / 4)) {
        return {};
    }

    const size_t encoded_len = 4 * ((len + 2) / 3);
    std::string encoded(encoded_len + 1, '\0');   // +1 for the NUL EVP appends

    const int written = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(&encoded[0]),
                                        raw_char, static_cast<int>(len));
    if (written < 0 || static_cast<size_t>(written) != encoded_len) {
        return {};
    }
    encoded.resize(encoded_len);
    return encoded;
}

std::string text_field_to_base64(const char* text, size_t size)
{
    if(text == NULL){
        return {};
    }
    if(size > 0 && text[size - 1] == '\0'){
        size--;
    }
    return char_to_base64(reinterpret_cast<unsigned char const*>(text), size);
}
