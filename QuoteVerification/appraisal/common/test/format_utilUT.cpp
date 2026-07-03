/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

// format_util.h declares `const uint8_t *` without including <stdint.h>;
// include it ourselves first so uint8_t is defined.
#include <cstdint>

#include "format_util.h"

#include <string>

#include "gtest/gtest.h"

namespace {

TEST(BytesToStringTest, EmptyBufferReturnsEmptyString) {
    EXPECT_EQ(bytes_to_string(nullptr, 0), std::string());
}

TEST(BytesToStringTest, EncodesSingleByteAsTwoUpperHex) {
    const uint8_t b = 0xAB;
    EXPECT_EQ(bytes_to_string(&b, 1), "AB");
}

TEST(BytesToStringTest, EncodesAllZeroBytes) {
    const uint8_t buf[4] = {0, 0, 0, 0};
    EXPECT_EQ(bytes_to_string(buf, sizeof(buf)), "00000000");
}

TEST(BytesToStringTest, OutputIsLittleEndian) {
    // The implementation walks the buffer from the last byte down to the
    // first; verify that explicit ordering so a refactor doesn't silently
    // change the on-wire representation.
    const uint8_t buf[3] = {0x11, 0x22, 0x33};
    EXPECT_EQ(bytes_to_string(buf, sizeof(buf)), "332211");
}

TEST(BytesToStringTest, CoversFullNibbleRange) {
    const uint8_t buf[2] = {0x0F, 0xF0};
    EXPECT_EQ(bytes_to_string(buf, sizeof(buf)), "F00F");
}

}  // namespace
