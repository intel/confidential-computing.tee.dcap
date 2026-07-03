// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#include "sgx_base64_wrap.h"

#include <openssl/evp.h>

extern "C" {
void *__real_calloc(size_t nmemb, size_t size);
int __real_EVP_EncodeBlock(unsigned char *dst, const unsigned char *src,
                           int srclen);
}

namespace base64_wrap {

AllocOpensslMock *g_alloc_openssl_mock = nullptr;

AllocOpensslMockScope::AllocOpensslMockScope() {
    using ::testing::_;
    using ::testing::Invoke;
    ON_CALL(mock_, calloc(_, _)).WillByDefault(Invoke(__real_calloc));
    ON_CALL(mock_, EVP_EncodeBlock(_, _, _))
        .WillByDefault(Invoke(__real_EVP_EncodeBlock));
    g_alloc_openssl_mock = &mock_;
}

AllocOpensslMockScope::~AllocOpensslMockScope() {
    g_alloc_openssl_mock = nullptr;
}

}  // namespace base64_wrap

extern "C" {

void *__wrap_calloc(size_t nmemb, size_t size)
{
    if (base64_wrap::g_alloc_openssl_mock) {
        return base64_wrap::g_alloc_openssl_mock->calloc(nmemb, size);
    }
    return __real_calloc(nmemb, size);
}

int __wrap_EVP_EncodeBlock(unsigned char *dst, const unsigned char *src,
                           int srclen)
{
    if (base64_wrap::g_alloc_openssl_mock) {
        return base64_wrap::g_alloc_openssl_mock->EVP_EncodeBlock(
            dst, src, srclen);
    }
    return __real_EVP_EncodeBlock(dst, src, srclen);
}

}  // extern "C"
