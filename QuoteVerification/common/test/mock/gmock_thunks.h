// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#ifndef DCAP_QV_TEST_GMOCK_THUNKS_H_
#define DCAP_QV_TEST_GMOCK_THUNKS_H_

#include <dlfcn.h>
#include <ctime>
#include <gmock/gmock.h>

#include "sgx_ql_lib_common.h"
#include "sgx_ql_quote.h"
#include "sgx_qve_header.h"
#include "SgxEcdsaAttestation/QuoteVerification.h"

#ifdef __cplusplus
extern "C" {
#endif
quote3_error_t sgx_ql_free_quote_verification_collateral(sgx_ql_qve_collateral_t *);
#ifdef __cplusplus
}
#endif

namespace dcap_qv_test {

// ---- QVL (parser / attestation library) ------------------------------------
class QvlMock {
public:
    virtual ~QvlMock() = default;
    MOCK_METHOD(quote3_error_t, qvl_core_get_quote_supplemental_data_size,
                (uint32_t *p_data_size));
    MOCK_METHOD(quote3_error_t, qvl_core_get_quote_supplemental_data_version,
                (uint32_t *p_version));
    MOCK_METHOD(quote3_error_t, qvl_core_verify_quote,
                (const uint8_t *, uint32_t,
                 const struct _sgx_ql_qve_collateral_t *,
                 const time_t,
                 uint32_t *, sgx_ql_qv_result_t *,
                 uint32_t, uint8_t *,
                 const uint8_t *, uint32_t));
    MOCK_METHOD(quote3_error_t, qvl_core_verify_collaterals,
                (const struct _sgx_ql_qve_collateral_t *,
                 const time_t,
                 const uint8_t *, uint32_t,
                 const char *, uint32_t *));
    MOCK_METHOD(quote3_error_t, qvl_core_map_model_to_fmspc,
                (const char *, ll_qvl_attestation_env_t, char *));
    MOCK_METHOD(quote3_error_t, qvl_token_verify_quote_qvt,
                (const uint8_t *, uint32_t,
                 time_t,
                 const struct _sgx_ql_qve_collateral_t *,
                 const uint8_t *, uint32_t,
                 const sgx_quote_nonce_t *,
                 uint32_t *, uint8_t **,
                 const uint8_t *, uint32_t));
    MOCK_METHOD(quote3_error_t, sgx_qvl_get_fmspc_ca_from_quote,
                (const uint8_t *, uint32_t,
                 unsigned char *, uint32_t,
                 unsigned char *, uint32_t));
    MOCK_METHOD(quote3_error_t, sgx_dcap_retrieve_verification_collateral_internal,
                (const char *, uint16_t,
                 const char *, const char *,
                 struct _sgx_ql_qve_collateral_t **));
};

// ---- QPL (untrusted quote-provider) ----------------------------------------
class QplMock {
public:
    virtual ~QplMock() = default;
    MOCK_METHOD(quote3_error_t, sgx_ql_free_quote_verification_collateral,
                (sgx_ql_qve_collateral_t *p_quote_collateral));
};

// ---- libdl (runtime symbol loading) ----------------------------------------
// SgxUrtsWrapper resolves the SGX uRTS shared library and its entrypoints via
// dlopen/dlsym at first use. Mocking these lets tests drive the
// urts-not-loaded / symbol-missing / open-fails branches deterministically.
class DlMock {
public:
    virtual ~DlMock() = default;
    MOCK_METHOD(void *, dlopen,  (const char *filename, int flag));
    MOCK_METHOD(void *, dlsym,   (void *handle, const char *symbol));
    MOCK_METHOD(int,    dlclose, (void *handle));
    MOCK_METHOD(char *, dlerror, ());
};

// Process-wide pointers consumed by the extern "C" thunks.  Tests install a
// mock by assigning these in SetUp() and clear them in TearDown(); the
// MockScope helpers below do that automatically.
extern QvlMock *g_qvl_mock;
extern QplMock *g_qpl_mock;
extern DlMock  *g_dl_mock;

template <typename Mock, Mock *&Slot>
class MockScope {
public:
    MockScope() { Slot = &mock_; }
    ~MockScope() { Slot = nullptr; }
    Mock &operator*()  { return mock_; }
    Mock *operator->() { return &mock_; }
private:
    ::testing::NiceMock<Mock> mock_;
};

using QvlMockScope = MockScope<QvlMock, g_qvl_mock>;
using QplMockScope = MockScope<QplMock, g_qpl_mock>;
using DlMockScope  = MockScope<DlMock,  g_dl_mock>;

}  // namespace dcap_qv_test

#endif  // DCAP_QV_TEST_GMOCK_THUNKS_H_
