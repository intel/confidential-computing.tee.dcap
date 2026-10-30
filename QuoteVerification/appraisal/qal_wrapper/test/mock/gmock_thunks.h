// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#ifndef DCAP_QAL_TEST_GMOCK_THUNKS_H_
#define DCAP_QAL_TEST_GMOCK_THUNKS_H_

#include <gmock/gmock.h>

#include "wrapped_sgx_dcap_qal.h"
#include "qae_wrapper.h"
#include <qal_engine.h> // From QAL
#include <qal_logging.h> // From QAL
#include "sgx_dcap_pcs_com.h"

namespace dcap_qal_test {

class QaeMock {
public:
    virtual ~QaeMock() = default;
    MOCK_METHOD(quote3_error_t, load_enclave,
                (sgx_enclave_id_t*, sgx_target_info_t*));
    MOCK_METHOD(void, unload_enclave, (sgx_enclave_id_t, bool));
    MOCK_METHOD(quote3_error_t, ecall_appraise_quote_result,
                (sgx_enclave_id_t, const uint8_t*, uint8_t**, uint8_t,
                 const time_t, sgx_ql_qe_report_info_t*, uint32_t*,
                 uint8_t**));
    MOCK_METHOD(quote3_error_t, ecall_authenticate_appraisal_result,
                (sgx_enclave_id_t, const uint8_t*, uint32_t, const uint8_t*,
                 const tee_policy_bundle_t*, tee_policy_auth_result_t*,
                 sgx_ql_qe_report_info_t*));
    MOCK_METHOD(quote3_error_t, ecall_authenticate_policy_owner,
                (sgx_enclave_id_t, const uint8_t*, uint32_t, const uint8_t*,
                 const uint8_t**, uint32_t, tee_policy_auth_result_t*,
                 sgx_ql_qe_report_info_t*));
};

class QalEngineMock {
public:
    virtual ~QalEngineMock() = default;
    MOCK_METHOD(quote3_error_t, qal_appraisal_parse,
                (const uint8_t*, uint8_t**, uint8_t, qal_appraisal_ctx_t**,
                 uint8_t*, bool*));
    MOCK_METHOD(quote3_error_t, qal_appraisal_evaluate,
                (qal_appraisal_ctx_t*, const uint8_t*, uint32_t, time_t,
                 uint32_t*, uint8_t**));
    MOCK_METHOD(void, qal_appraisal_ctx_free, (qal_appraisal_ctx_t*));
    MOCK_METHOD(quote3_error_t, qal_authenticate_appraisal_result,
                (const uint8_t*, uint32_t, const char*,
                 const tee_policy_bundle_t*, tee_policy_auth_result_t*));
    MOCK_METHOD(quote3_error_t, qal_authenticate_policy_owner,
                (const uint8_t*, uint32_t, const char*,
                 const char**, uint32_t, tee_policy_auth_result_t*));
};

class QplMock {
public:
    virtual ~QplMock() = default;
    MOCK_METHOD(quote3_error_t, tee_dcap_get_default_platform_policy,
                (const uint8_t*, uint16_t, uint8_t**, uint32_t*));
    MOCK_METHOD(quote3_error_t, tee_dcap_free_platform_policy, (uint8_t*));
};

extern QaeMock       *g_qae_mock;
extern QalEngineMock *g_qal_engine_mock;
extern QplMock       *g_qpl_mock;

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

using QaeMockScope       = MockScope<QaeMock,       g_qae_mock>;
using QalEngineMockScope = MockScope<QalEngineMock, g_qal_engine_mock>;
using QplMockScope       = MockScope<QplMock,       g_qpl_mock>;

}  // namespace dcap_qal_test

#endif  // DCAP_QAL_TEST_GMOCK_THUNKS_H_
