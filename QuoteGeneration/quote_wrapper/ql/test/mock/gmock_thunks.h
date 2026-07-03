// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#ifndef DCAP_QL_TEST_GMOCK_THUNKS_H_
#define DCAP_QL_TEST_GMOCK_THUNKS_H_

#include <gmock/gmock.h>

#include "sgx_ql_core_wrapper.h"
#include "sgx_dcap_ql_wrapper.h"
#include <sgx_pce.h>

namespace dcap_ql_test {

class SgxQlCoreMock {
public:
    virtual ~SgxQlCoreMock() = default;
    MOCK_METHOD(quote3_error_t, sgx_ql_set_enclave_load_policy,
                (sgx_ql_request_policy_t));
    MOCK_METHOD(quote3_error_t, sgx_ql_init_quote,
                (sgx_ql_att_key_id_t*, sgx_target_info_t*, bool,
                 size_t*, uint8_t*));
    MOCK_METHOD(quote3_error_t, sgx_ql_get_quote_size,
                (sgx_ql_att_key_id_t*, uint32_t*));
    MOCK_METHOD(quote3_error_t, sgx_ql_get_quote,
                (const sgx_report_t*, sgx_ql_att_key_id_t*,
                 sgx_ql_qe_report_info_t*, uint8_t*, uint32_t));
    MOCK_METHOD(quote3_error_t, sgx_set_qe3_path, (const char*));
    MOCK_METHOD(quote3_error_t, sgx_set_qpl_path, (const char*));
    MOCK_METHOD(quote3_error_t, sgx_set_ide_path, (const char*));
    MOCK_METHOD(quote3_error_t, sgx_ql_get_keyid, (sgx_att_key_id_ext_t*));
};

class SgxPceMock {
public:
    virtual ~SgxPceMock() = default;
    MOCK_METHOD(sgx_pce_error_t, sgx_set_pce_path, (const char*));
};

// Process-wide slots consumed by the extern "C" thunks in *_stubs.cpp.
extern SgxQlCoreMock *g_ql_core_mock;
extern SgxPceMock    *g_pce_mock;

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

using SgxQlCoreMockScope = MockScope<SgxQlCoreMock, g_ql_core_mock>;
using SgxPceMockScope    = MockScope<SgxPceMock,    g_pce_mock>;

}  // namespace dcap_ql_test

#endif  // DCAP_QL_TEST_GMOCK_THUNKS_H_
