/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */
#ifndef SGX_BASE64_WRAP_H_
#define SGX_BASE64_WRAP_H_

#include <gmock/gmock.h>
#include <openssl/evp.h>

#include <cstddef>

namespace base64_wrap {

class AllocOpensslMock {
   public:
    virtual ~AllocOpensslMock() = default;
    MOCK_METHOD(void *, calloc, (size_t nmemb, size_t size));
    MOCK_METHOD(int, EVP_EncodeBlock,
                (unsigned char *dst, const unsigned char *src, int srclen));
};

extern AllocOpensslMock *g_alloc_openssl_mock;

class AllocOpensslMockScope {
   public:
    AllocOpensslMockScope();
    ~AllocOpensslMockScope();
    AllocOpensslMockScope(const AllocOpensslMockScope &) = delete;
    AllocOpensslMockScope &operator=(const AllocOpensslMockScope &) = delete;

    ::testing::NiceMock<AllocOpensslMock> &operator*() { return mock_; }
    ::testing::NiceMock<AllocOpensslMock> *operator->() { return &mock_; }

   private:
    ::testing::NiceMock<AllocOpensslMock> mock_;
};

}  // namespace base64_wrap

#endif  // SGX_BASE64_WRAP_H_
