// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#ifndef DCAP_QUOTE_TEST_GMOCK_THUNKS_H_
#define DCAP_QUOTE_TEST_GMOCK_THUNKS_H_

#include <gmock/gmock.h>
#include <sgx_pce.h>

namespace dcap_quote_test {

class SgxPceMock {
public:
    virtual ~SgxPceMock() = default;
    MOCK_METHOD(sgx_pce_error_t, sgx_set_pce_enclave_load_policy,
                (sgx_ql_request_policy_t));
    MOCK_METHOD(sgx_pce_error_t, sgx_pce_get_target,
                (sgx_target_info_t*, sgx_isv_svn_t*));
    MOCK_METHOD(sgx_pce_error_t, sgx_get_pce_info,
                (const sgx_report_t*, const uint8_t*, uint32_t, uint8_t,
                 uint8_t*, uint32_t, uint32_t*, sgx_isv_svn_t*,
                 uint16_t*, uint8_t*));
    MOCK_METHOD(sgx_pce_error_t, sgx_pce_sign_report,
                (const sgx_isv_svn_t*, const sgx_cpu_svn_t*,
                 const sgx_report_t*, uint8_t*, uint32_t, uint32_t*));
    MOCK_METHOD(sgx_pce_error_t, sgx_set_pce_path, (const char*));
};

extern SgxPceMock *g_pce_mock;

template <typename Mock, Mock *&Slot>
class MockScope {
public:
    MockScope()  { Slot = &mock_; }
    ~MockScope() { Slot = nullptr; }
    Mock& operator*()  { return mock_; }
    Mock* operator->() { return &mock_; }
private:
    ::testing::NiceMock<Mock> mock_;
};

using SgxPceMockScope = MockScope<SgxPceMock, g_pce_mock>;

}  // namespace dcap_quote_test

#endif  // DCAP_QUOTE_TEST_GMOCK_THUNKS_H_
