/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "sgx_base64.h"
#include "mock/sgx_base64_wrap.h"

#include <cstdlib>
#include <cstring>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"

namespace {

// Helper: encode and wrap into an owning std::string for easy comparison.
std::string EncodeOwned(const char *data, int length) {
    char *raw = base64_encode(data, length);
    if (raw == nullptr) {
        return std::string();
    }
    std::string out(raw);
    ::free(raw);
    return out;
}

TEST(Base64EncodeTest, RejectsNullInput) {
    EXPECT_EQ(base64_encode(nullptr, 0), nullptr);
    EXPECT_EQ(base64_encode(nullptr, 4), nullptr);
}

TEST(Base64EncodeTest, RejectsNegativeLength) {
    const char input[] = "abc";
    EXPECT_EQ(base64_encode(input, -1), nullptr);
}

TEST(Base64EncodeTest, EmptyInputReturnsEmptyString) {
    const char input[] = "";
    EXPECT_EQ(EncodeOwned(input, 0), "");
}

// RFC 4648 §10 test vectors.
TEST(Base64EncodeTest, RfcVector_f) {
    EXPECT_EQ(EncodeOwned("f", 1), "Zg==");
}

TEST(Base64EncodeTest, RfcVector_fo) {
    EXPECT_EQ(EncodeOwned("fo", 2), "Zm8=");
}

TEST(Base64EncodeTest, RfcVector_foo) {
    EXPECT_EQ(EncodeOwned("foo", 3), "Zm9v");
}

TEST(Base64EncodeTest, RfcVector_foob) {
    EXPECT_EQ(EncodeOwned("foob", 4), "Zm9vYg==");
}

TEST(Base64EncodeTest, RfcVector_fooba) {
    EXPECT_EQ(EncodeOwned("fooba", 5), "Zm9vYmE=");
}

TEST(Base64EncodeTest, RfcVector_foobar) {
    EXPECT_EQ(EncodeOwned("foobar", 6), "Zm9vYmFy");
}

TEST(Base64EncodeTest, EncodesBinaryWithEmbeddedNulls) {
    const char input[] = {0x00, 0x01, 0x02, static_cast<char>(0xFD),
                          static_cast<char>(0xFE), static_cast<char>(0xFF)};
    EXPECT_EQ(EncodeOwned(input, sizeof(input)), "AAEC/f7/");
}

TEST(Base64EncodeTest, OutputLengthMatchesFormula) {
    // 4 * ceil(N / 3) including '=' padding.
    const char input[] = "hello world";  // 11 bytes
    std::string out = EncodeOwned(input, 11);
    EXPECT_EQ(out.size(), 4u * ((11u + 2u) / 3u));
    EXPECT_EQ(out, "aGVsbG8gd29ybGQ=");
}
// ----------------------------------------------------------------------------
// Failure-path tests driven by the --wrap=calloc / --wrap=EVP_EncodeBlock
// linker seams (see test/sgx_base64_wrap.{h,cpp}).  Together with the
// positive tests above these reach the remaining branches of base64_encode
// that depend on heap-allocation or OpenSSL failures.
// ----------------------------------------------------------------------------

TEST(Base64EncodeTest, ReturnsNullWhenCallocFails) {
    using ::testing::_;
    using ::testing::Return;
    base64_wrap::AllocOpensslMockScope mock;
    EXPECT_CALL(*mock, calloc(_, _))
        .WillRepeatedly(Return(static_cast<void *>(nullptr)));

    EXPECT_EQ(base64_encode("foo", 3), nullptr);
}

TEST(Base64EncodeTest, ReturnsNullWhenEvpEncodeReturnsNegative) {
    using ::testing::_;
    using ::testing::Return;
    base64_wrap::AllocOpensslMockScope mock;
    EXPECT_CALL(*mock, EVP_EncodeBlock(_, _, _)).WillRepeatedly(Return(-1));

    EXPECT_EQ(base64_encode("foo", 3), nullptr);
}

TEST(Base64EncodeTest, ReturnsNullWhenEvpEncodeShortWrites) {
    using ::testing::_;
    using ::testing::Return;
    base64_wrap::AllocOpensslMockScope mock;
    EXPECT_CALL(*mock, EVP_EncodeBlock(_, _, _)).WillRepeatedly(Return(3));

    EXPECT_EQ(base64_encode("foo", 3), nullptr);
}


}  // namespace
