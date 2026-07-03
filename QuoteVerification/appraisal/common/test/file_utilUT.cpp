/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <sys/types.h>
#include <unistd.h>

#include <fcntl.h>
#include "file_util.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "gtest/gtest.h"

namespace {

class FileUtilTest : public ::testing::Test {
   protected:
    void SetUp() override {
        // mkstemp gives us a unique, safely-created path in $TMPDIR (or /tmp).
        char tmpl[] = "/tmp/dcap_file_util_test_XXXXXX";
        int fd = ::mkstemp(tmpl);
        ASSERT_GE(fd, 0);
        ::close(fd);
        path_ = tmpl;
    }

    void TearDown() override {
        if (!path_.empty()) {
            ::unlink(path_.c_str());
        }
    }

    std::string path_;
};

TEST_F(FileUtilTest, WriteThenReadRoundTrip) {
    const uint8_t payload[] = {0x10, 0x20, 0x30, 0x40, 0xFE};
    ASSERT_TRUE(write_buffer_to_file(path_.c_str(), "wb", payload,
                                     sizeof(payload), 0));

    size_t out_size = 0;
    uint8_t *out = read_file_to_buffer(path_.c_str(), &out_size);
    ASSERT_NE(out, nullptr);
    EXPECT_EQ(out_size, sizeof(payload));
    EXPECT_EQ(std::memcmp(out, payload, sizeof(payload)), 0);
    ::free(out);
}

TEST_F(FileUtilTest, WriteRejectsNullArguments) {
    const uint8_t b = 0x42;
    EXPECT_FALSE(write_buffer_to_file(nullptr, "wb", &b, 1, 0));
    EXPECT_FALSE(write_buffer_to_file(path_.c_str(), nullptr, &b, 1, 0));
    EXPECT_FALSE(write_buffer_to_file(path_.c_str(), "wb", nullptr, 1, 0));
}

TEST_F(FileUtilTest, WriteRejectsZeroLengthAndNegativeOffset) {
    const uint8_t b = 0x42;
    EXPECT_FALSE(write_buffer_to_file(path_.c_str(), "wb", &b, 0, 0));
    EXPECT_FALSE(write_buffer_to_file(path_.c_str(), "wb", &b, 1, -1));
}

TEST(FileUtilRead, ReadRejectsNullArguments) {
    size_t sz = 0;
    EXPECT_EQ(read_file_to_buffer(nullptr, &sz), nullptr);
    EXPECT_EQ(read_file_to_buffer("/tmp/does_not_matter", nullptr), nullptr);
}

TEST(FileUtilRead, ReadReturnsNullForMissingFile) {
    size_t sz = 0;
    EXPECT_EQ(read_file_to_buffer("/tmp/__definitely_missing_dcap__", &sz),
              nullptr);
}
// ---------------------------------------------------------------------------
// map_file / unmap_file
// ---------------------------------------------------------------------------

TEST_F(FileUtilTest, MapFileReturnsReadableMappingAndReportsSize) {
    const std::string payload = "mmap-payload";
    {
        FILE *f = ::fopen(path_.c_str(), "wb");
        ASSERT_NE(f, nullptr);
        ASSERT_EQ(::fwrite(payload.data(), 1, payload.size(), f),
                  payload.size());
        ::fclose(f);
    }

    int fd = ::open(path_.c_str(), O_RDONLY);
    ASSERT_GE(fd, 0);
    off_t reported = 0;
    map_handle_t *mh = map_file(fd, &reported);
    ::close(fd);
    ASSERT_NE(mh, nullptr);
    EXPECT_EQ(static_cast<size_t>(reported), payload.size());
    ASSERT_NE(mh->base_addr, nullptr);
    EXPECT_EQ(std::memcmp(mh->base_addr, payload.data(), payload.size()), 0);

    // unmap_file() must release the mapping without crashing.
    unmap_file(mh);
}

TEST_F(FileUtilTest, MapFileAcceptsNullSizeArgument) {
    const char *content = "abc";
    {
        FILE *f = ::fopen(path_.c_str(), "wb");
        ASSERT_NE(f, nullptr);
        ASSERT_EQ(::fwrite(content, 1, 3, f), 3u);
        ::fclose(f);
    }
    int fd = ::open(path_.c_str(), O_RDONLY);
    ASSERT_GE(fd, 0);
    map_handle_t *mh = map_file(fd, nullptr);
    ::close(fd);
    ASSERT_NE(mh, nullptr);
    EXPECT_EQ(mh->length, 3u);
    unmap_file(mh);
}

TEST(FileUtilMap, MapFileReturnsNullForInvalidFd) {
    off_t sz = 0;
    // fstat() on a closed/invalid fd fails -> map_file returns NULL.
    EXPECT_EQ(map_file(-1, &sz), nullptr);
}


}  // namespace
