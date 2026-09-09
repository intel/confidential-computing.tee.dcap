/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <gtest/gtest.h>
#include <cstddef>
#include <string>

#include "qvl_token_utils.h"

namespace {

const unsigned char *bytes(const char *s)
{
    return reinterpret_cast<const unsigned char *>(s);
}

// RFC 4648 section 10 vectors.
TEST(CharToBase64, MatchesRfc4648Vectors)
{
    EXPECT_EQ(char_to_base64(bytes("f"), 1), "Zg==");
    EXPECT_EQ(char_to_base64(bytes("fo"), 2), "Zm8=");
    EXPECT_EQ(char_to_base64(bytes("foo"), 3), "Zm9v");
    EXPECT_EQ(char_to_base64(bytes("foob"), 4), "Zm9vYg==");
    EXPECT_EQ(char_to_base64(bytes("fooba"), 5), "Zm9vYmE=");
    EXPECT_EQ(char_to_base64(bytes("foobar"), 6), "Zm9vYmFy");
}

TEST(CharToBase64, RejectsNullAndZeroLength)
{
    EXPECT_EQ(char_to_base64(NULL, 4), "");
    EXPECT_EQ(char_to_base64(bytes("foo"), 0), "");
}

// The reason this helper exists: it must not stop at an embedded or trailing
// NUL, or binary inputs such as the request ID lose bytes.
TEST(CharToBase64, IsBinarySafe)
{
    EXPECT_EQ(char_to_base64(bytes("a\0\0"), 3), "YQAA");
    EXPECT_EQ(char_to_base64(bytes("foo\0"), 4), "Zm9vAA==");
    EXPECT_EQ(char_to_base64(bytes("\0\0\0"), 3), "AAAA");
}

TEST(TextFieldToBase64, StripsOneTrailingNul)
{
    EXPECT_EQ(text_field_to_base64("foo", 4), "Zm9v");   // size counts the NUL
    EXPECT_EQ(text_field_to_base64("foo", 3), "Zm9v");   // size does not
}

TEST(TextFieldToBase64, StripsOnlyTheLastNul)
{
    EXPECT_EQ(text_field_to_base64("foo\0", 5), "Zm9vAA==");
}

TEST(TextFieldToBase64, HandlesNullAndEmpty)
{
    EXPECT_EQ(text_field_to_base64(NULL, 4), "");
    EXPECT_EQ(text_field_to_base64("", 1), "");   // just the NUL, stripped to 0
    EXPECT_EQ(text_field_to_base64("", 0), "");
}

}   // namespace
