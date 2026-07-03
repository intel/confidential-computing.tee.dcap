/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <gtest/gtest.h>

#include <cstddef>
#include <cstring>
#include <string>

#ifndef MAX_PATH
#define MAX_PATH 260
#endif

// Buffer size used internally by qve_parser.cpp for g_qve_path.
static constexpr size_t kQvePathBufferSize = MAX_PATH + 1;

extern "C" bool sgx_qv_set_qve_path(const char* p_path);
bool get_qve_path(char* p_file_path, size_t buf_size);


// ---------------------------------------------------------------------------
// Test fixture: ensures g_qve_path is reset to an empty state between tests
// by setting it to an empty string (legal input that clears the first byte).
// ---------------------------------------------------------------------------
class QveParserTest : public ::testing::Test {
protected:
    void SetUp() override {
        ASSERT_TRUE(sgx_qv_set_qve_path(""));
    }

    void TearDown() override {
        // Restore to a known empty state for the next test.
        (void)sgx_qv_set_qve_path("");
    }
};


// ---------------------------------------------------------------------------
// sgx_qv_set_qve_path
// ---------------------------------------------------------------------------

TEST_F(QveParserTest, SetQvePathAcceptsValidPath) {
    const char* path = "/opt/intel/sgx-dcap/lib64/libsgx_qve.signed.so.1";

    EXPECT_TRUE(sgx_qv_set_qve_path(path));
}

TEST_F(QveParserTest, SetQvePathAcceptsEmptyString) {
    EXPECT_TRUE(sgx_qv_set_qve_path(""));
}

TEST_F(QveParserTest, SetQvePathAcceptsMaxLengthPath) {
    // The longest accepted path is sizeof(g_qve_path) - 1 == MAX_PATH bytes.
    std::string max_path(kQvePathBufferSize - 1, 'a');

    EXPECT_TRUE(sgx_qv_set_qve_path(max_path.c_str()));
}

TEST_F(QveParserTest, SetQvePathRejectsTooLongPath) {
    // One byte over the limit must be rejected.
    std::string too_long(kQvePathBufferSize, 'a');

    EXPECT_FALSE(sgx_qv_set_qve_path(too_long.c_str()));
}


// ---------------------------------------------------------------------------
// get_qve_path
// ---------------------------------------------------------------------------

TEST_F(QveParserTest, GetQvePathReturnsFalseForNullBuffer) {
    EXPECT_FALSE(get_qve_path(nullptr, kQvePathBufferSize));
}

TEST_F(QveParserTest, GetQvePathReturnsPreviouslySetPath) {
    const char* path = "/usr/local/lib/libsgx_qve.signed.so.1";
    ASSERT_TRUE(sgx_qv_set_qve_path(path));

    char buffer[kQvePathBufferSize] = {};
    EXPECT_TRUE(get_qve_path(buffer, sizeof(buffer)));
    EXPECT_STREQ(buffer, path);
}

TEST_F(QveParserTest, GetQvePathNullTerminatesOnTruncation) {
    // Pre-populate g_qve_path with a long value, then request it into a
    // smaller buffer. Output must be null-terminated even when truncated.
    std::string long_path(kQvePathBufferSize - 1, 'a');
    ASSERT_TRUE(sgx_qv_set_qve_path(long_path.c_str()));

    constexpr size_t kSmallBuf = 16;
    char buffer[kSmallBuf];
    std::memset(buffer, 'X', sizeof(buffer));

    EXPECT_TRUE(get_qve_path(buffer, sizeof(buffer)));
    EXPECT_EQ(buffer[kSmallBuf - 1], '\0');
}
