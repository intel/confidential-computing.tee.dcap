/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "qcnl_util.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

// ---------------------------------------------------------------------------
// convert_ascii_to_value / convert_value_to_ascii
// ---------------------------------------------------------------------------

TEST(ConvertAsciiToValueTest, DecimalDigits) {
    for (uint8_t c = '0'; c <= '9'; ++c) {
        uint8_t value = 0xff;
        ASSERT_TRUE(convert_ascii_to_value(c, value)) << "char='" << c << "'";
        EXPECT_EQ(value, static_cast<uint8_t>(c - '0'));
    }
}

TEST(ConvertAsciiToValueTest, UpperAndLowerHexDigits) {
    for (uint8_t i = 0; i < 6; ++i) {
        uint8_t upper = 0xff;
        uint8_t lower = 0xff;
        ASSERT_TRUE(convert_ascii_to_value(static_cast<uint8_t>('A' + i), upper));
        ASSERT_TRUE(convert_ascii_to_value(static_cast<uint8_t>('a' + i), lower));
        EXPECT_EQ(upper, static_cast<uint8_t>(10 + i));
        EXPECT_EQ(lower, static_cast<uint8_t>(10 + i));
    }
}

TEST(ConvertAsciiToValueTest, RejectsInvalidChars) {
    uint8_t value = 0;
    EXPECT_FALSE(convert_ascii_to_value('G', value));
    EXPECT_FALSE(convert_ascii_to_value('g', value));
    EXPECT_FALSE(convert_ascii_to_value('/', value));
    EXPECT_FALSE(convert_ascii_to_value(':', value));
    EXPECT_FALSE(convert_ascii_to_value(0x00, value));
    EXPECT_FALSE(convert_ascii_to_value(0xff, value));
}

TEST(ConvertValueToAsciiTest, ValidRangeProducesUppercaseHex) {
    EXPECT_EQ(convert_value_to_ascii(0x00), '0');
    EXPECT_EQ(convert_value_to_ascii(0x09), '9');
    EXPECT_EQ(convert_value_to_ascii(0x0A), 'A');
    EXPECT_EQ(convert_value_to_ascii(0x0F), 'F');
}

TEST(ConvertValueToAsciiTest, OutOfRangeReturnsZero) {
    EXPECT_EQ(convert_value_to_ascii(0x10), 0);
    EXPECT_EQ(convert_value_to_ascii(0xff), 0);
}

// ---------------------------------------------------------------------------
// hex_string_to_byte_array / byte_array_to_hex_string
// ---------------------------------------------------------------------------

TEST(HexConversionTest, RoundTripIsIdentity) {
    const uint8_t bytes[] = {0x00, 0x01, 0xAB, 0xCD, 0xFE, 0xFF};
    constexpr uint32_t kSize = sizeof(bytes);
    uint8_t hex[kSize * 2] = {0};
    uint8_t back[kSize] = {0};

    ASSERT_TRUE(byte_array_to_hex_string(bytes, kSize, hex, kSize * 2));
    EXPECT_EQ(0, std::memcmp(hex, "0001ABCDFEFF", kSize * 2));

    ASSERT_TRUE(hex_string_to_byte_array(hex, kSize * 2, back, kSize));
    EXPECT_EQ(0, std::memcmp(bytes, back, kSize));
}

TEST(HexConversionTest, ByteArrayToHexRejectsBadSizes) {
    uint8_t in[2] = {0xAA, 0xBB};
    uint8_t out[4] = {0};
    // out_size must equal 2 * in_size
    EXPECT_FALSE(byte_array_to_hex_string(in, 2, out, 3));
    EXPECT_FALSE(byte_array_to_hex_string(nullptr, 2, out, 4));
    EXPECT_FALSE(byte_array_to_hex_string(in, 2, nullptr, 4));
}

TEST(HexConversionTest, HexStringToByteArrayRejectsBadSizes) {
    const uint8_t in[4] = {'A', 'A', 'B', 'B'};
    uint8_t out[2] = {0};
    EXPECT_FALSE(hex_string_to_byte_array(in, 3, out, 2));   // odd / mismatched
    EXPECT_FALSE(hex_string_to_byte_array(nullptr, 4, out, 2));
    EXPECT_FALSE(hex_string_to_byte_array(in, 4, nullptr, 2));
}

TEST(HexConversionTest, HexStringToByteArrayRejectsNonHex) {
    const uint8_t in[4] = {'Z', '0', '0', '0'};
    uint8_t out[2] = {0};
    EXPECT_FALSE(hex_string_to_byte_array(in, 4, out, 2));
}

// ---------------------------------------------------------------------------
// unescape
// ---------------------------------------------------------------------------

TEST(UnescapeTest, ReplacesPercentEncodedBytes) {
    EXPECT_EQ(unescape("hello%20world"), "hello world");
    EXPECT_EQ(unescape("%2F%2Fpath"), "//path");
}

TEST(UnescapeTest, PassesThroughPlainStrings) {
    EXPECT_EQ(unescape(""), "");
    EXPECT_EQ(unescape("ab"), "ab");          // shorter than 3 chars
    EXPECT_EQ(unescape("abc"), "abc");
}

TEST(UnescapeTest, IgnoresMalformedPercentSequence) {
    // '%ZZ' is not valid hex -> the '%' is kept verbatim.
    EXPECT_EQ(unescape("%ZZ"), "%ZZ");
    // Trailing '%' with insufficient chars after is kept as-is.
    EXPECT_EQ(unescape("abc%"), "abc%");
}

// ---------------------------------------------------------------------------
// http_header_to_map
// ---------------------------------------------------------------------------

TEST(HttpHeaderToMapTest, ParsesSimpleHeaders) {
    const char header[] =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: 42\r\n"
        "\r\n";
    std::unordered_map<std::string, std::string> map;
    http_header_to_map(header, sizeof(header) - 1, map);

    // The implementation lowercases field names so the lookup is
    // case-insensitive on the caller side.
    EXPECT_EQ(map["content-type"], "application/json");
    EXPECT_EQ(map["content-length"], "42");
    // The status line ("HTTP/1.1 200 OK") has no ": " and must be skipped.
    EXPECT_EQ(map.count("HTTP/1.1 200 OK"), 0u);
}

TEST(HttpHeaderToMapTest, EmptyHeaderProducesEmptyMap) {
    std::unordered_map<std::string, std::string> map;
    http_header_to_map("", 0, map);
    EXPECT_TRUE(map.empty());
}

// ---------------------------------------------------------------------------
// sha256
// ---------------------------------------------------------------------------

TEST(Sha256Test, KnownVectorForEmptyInput) {
    // SHA-256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    const std::string digest = sha256("", 0);
    EXPECT_EQ(digest,
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

TEST(Sha256Test, KnownVectorForAbc) {
    // SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
    const std::string digest = sha256("abc", 3);
    EXPECT_EQ(digest,
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

// ---------------------------------------------------------------------------
// concat_string_with_hex_buf
// ---------------------------------------------------------------------------

TEST(ConcatStringWithHexBufTest, AppendsUppercaseHex) {
    const uint8_t ba[] = {0xDE, 0xAD, 0xBE, 0xEF};
    std::string url = "https://example/api?id=";
    ASSERT_TRUE(concat_string_with_hex_buf(url, ba, sizeof(ba)));
    EXPECT_EQ(url, "https://example/api?id=DEADBEEF");
}

TEST(ConcatStringWithHexBufTest, RejectsOverflowSize) {
    std::string url;
    // ba_size >= UINT32_MAX/2 fails the overflow guard before any alloc.
    EXPECT_FALSE(concat_string_with_hex_buf(url, nullptr, UINT32_MAX / 2));
    EXPECT_TRUE(url.empty());
}

// ---------------------------------------------------------------------------
// req_body_append_para
// ---------------------------------------------------------------------------

TEST(ReqBodyAppendParaTest, AppendsHexEncodedValueIntoJsonBody) {
    // The function strips the surrounding braces of req_body, appends
    // `<para_name>:"<hex>"` and re-wraps the result, so an empty body
    // "{}" should round-trip into `{"key":"AABB"}`.
    const uint8_t data[] = {0xAA, 0xBB};
    std::string body = "{}";
    ASSERT_TRUE(req_body_append_para(body, "\"key\"", data, sizeof(data)));
    EXPECT_EQ(body, "{\"key\":\"AABB\"}");
}

TEST(ReqBodyAppendParaTest, RejectsOverflowSize) {
    std::string body = "{}";
    EXPECT_FALSE(
        req_body_append_para(body, "\"k\"", nullptr, UINT32_MAX / 2));
    EXPECT_EQ(body, "{}");
}

}  // namespace
