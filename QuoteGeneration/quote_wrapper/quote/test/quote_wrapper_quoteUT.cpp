// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#include <gtest/gtest.h>
#include <string>

#include "sgx_ql_core_wrapper.h"
#include "sgx_quote_3.h"

namespace {

// ---- sgx_ql_set_enclave_load_policy --------------------------------------

TEST(SetEnclaveLoadPolicy, RejectsUnsupportedPolicy)
{
    quote3_error_t r = sgx_ql_set_enclave_load_policy(
        static_cast<sgx_ql_request_policy_t>(0xDEAD));
    EXPECT_EQ(SGX_QL_UNSUPPORTED_LOADING_POLICY, r);
}

TEST(SetEnclaveLoadPolicy, AcceptsPersistent)
{
    // The policy itself is supported. The downstream PCE stub fails, so we
    // accept either SGX_QL_SUCCESS or any documented error code -- the key
    // assertion is that we did NOT get SGX_QL_UNSUPPORTED_LOADING_POLICY.
    quote3_error_t r = sgx_ql_set_enclave_load_policy(SGX_QL_PERSISTENT);
    EXPECT_NE(SGX_QL_UNSUPPORTED_LOADING_POLICY, r);
}

TEST(SetEnclaveLoadPolicy, AcceptsEphemeral)
{
    quote3_error_t r = sgx_ql_set_enclave_load_policy(SGX_QL_EPHEMERAL);
    EXPECT_NE(SGX_QL_UNSUPPORTED_LOADING_POLICY, r);
}

// ---- sgx_set_*_path ------------------------------------------------------

TEST(SetQe3Path, AcceptsShortPath)
{
    EXPECT_EQ(SGX_QL_SUCCESS, sgx_set_qe3_path("/tmp/qe3.so"));
}

TEST(SetQe3Path, RejectsTooLongPath)
{
    // Exceeds Linux PATH_MAX (4096), so it is rejected regardless of the
    // platform-specific path-length limit the loader applies.
    std::string p(8192, 'a');
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER, sgx_set_qe3_path(p.c_str()));
}

TEST(SetIdePath, AcceptsShortPath)
{
    EXPECT_EQ(SGX_QL_SUCCESS, sgx_set_ide_path("/tmp/ide.so"));
}

TEST(SetIdePath, RejectsTooLongPath)
{
    std::string p(8192, 'b');
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER, sgx_set_ide_path(p.c_str()));
}

TEST(SetQplPath, AcceptsShortPath)
{
    EXPECT_EQ(SGX_QL_SUCCESS, sgx_set_qpl_path("/tmp/qpl.so"));
}

TEST(SetQplPath, RejectsTooLongPath)
{
    std::string p(8192, 'c');
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER, sgx_set_qpl_path(p.c_str()));
}

// ---- sgx_ql_get_keyid ----------------------------------------------------

TEST(GetKeyid, NullPointerRejected)
{
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER, sgx_ql_get_keyid(NULL));
}

TEST(GetKeyid, ReturnsDefaultEcdsaP256Identity)
{
    sgx_att_key_id_ext_t kid;
    memset(&kid, 0xAA, sizeof(kid));
    EXPECT_EQ(SGX_QL_SUCCESS, sgx_ql_get_keyid(&kid));
    EXPECT_EQ(SGX_QL_ALG_ECDSA_P256, kid.base.algorithm_id);
    EXPECT_EQ(1u, kid.base.prod_id);
    EXPECT_EQ(32u, kid.base.mrsigner_length);
}

// ---- sgx_ql_init_quote: parameter validation -----------------------------

TEST(InitQuote, NullPubKeyIdSizeRejected)
{
    sgx_target_info_t qe_target_info{};
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              sgx_ql_init_quote(NULL, &qe_target_info, false, NULL, NULL));
}

TEST(InitQuote, AttKeyIdNonZeroIdRejected)
{
    sgx_ql_att_key_id_t kid{};
    kid.id = 1;  // must be 0
    size_t sz = 0;
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              sgx_ql_init_quote(&kid, NULL, false, &sz, NULL));
}

TEST(InitQuote, AttKeyIdBadVersionRejected)
{
    sgx_ql_att_key_id_t kid{};
    kid.version = 2;  // must be 0
    size_t sz = 0;
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              sgx_ql_init_quote(&kid, NULL, false, &sz, NULL));
}

TEST(InitQuote, AttKeyIdBadMrsignerLengthRejected)
{
    sgx_ql_att_key_id_t kid{};
    kid.mrsigner_length = 16;  // must be 32
    size_t sz = 0;
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              sgx_ql_init_quote(&kid, NULL, false, &sz, NULL));
}

TEST(InitQuote, AttKeyIdUnknownMrsignerRejected)
{
    sgx_ql_att_key_id_t kid{};
    kid.mrsigner_length = 32;
    memset(kid.mrsigner, 0x42, 32);  // doesn't match g_qe_mrsigner
    size_t sz = 0;
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              sgx_ql_init_quote(&kid, NULL, false, &sz, NULL));
}

// With no QE3/ID enclave file installed, init_quote with a non-NULL
// p_pub_key_id buffer will fall through to ECDSA256Quote::init_quote(),
// which fails to load the enclave and the error gets translated by the
// big switch.
TEST(InitQuote, NoEnclavePresentReturnsKnownError)
{
    size_t sz = 1024;
    uint8_t buf[1024];
    quote3_error_t r = sgx_ql_init_quote(NULL, NULL, false, &sz, buf);
    EXPECT_NE(SGX_QL_SUCCESS, r);
    // Must lie in the documented range.
    EXPECT_GE(r, SGX_QL_ERROR_MIN);
    EXPECT_LE(r, SGX_QL_ERROR_MAX);
}

// ---- sgx_ql_get_quote_size: parameter validation -------------------------

TEST(GetQuoteSize, NullSizePointerRejected)
{
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              sgx_ql_get_quote_size(NULL, NULL));
}

TEST(GetQuoteSize, NoEnclavePresentReturnsKnownError)
{
    uint32_t sz = 0;
    quote3_error_t r = sgx_ql_get_quote_size(NULL, &sz);
    EXPECT_NE(SGX_QL_SUCCESS, r);
    EXPECT_GE(r, SGX_QL_ERROR_MIN);
    EXPECT_LE(r, SGX_QL_ERROR_MAX);
}

// ---- sgx_ql_get_quote: parameter validation ------------------------------

TEST(GetQuote, NullReportRejected)
{
    uint8_t quote_buf[1024];
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              sgx_ql_get_quote(NULL, NULL, NULL, quote_buf, sizeof(quote_buf)));
}

TEST(GetQuote, NullQuoteBufferRejected)
{
    sgx_report_t rpt{};
    EXPECT_EQ(SGX_QL_ERROR_INVALID_PARAMETER,
              sgx_ql_get_quote(&rpt, NULL, NULL, NULL, 1024));
}

TEST(GetQuote, NoEnclavePresentReturnsKnownError)
{
    sgx_report_t rpt{};
    uint8_t quote_buf[8192];
    quote3_error_t r = sgx_ql_get_quote(&rpt, NULL, NULL,
                                        quote_buf, sizeof(quote_buf));
    EXPECT_NE(SGX_QL_SUCCESS, r);
    EXPECT_GE(r, SGX_QL_ERROR_MIN);
    EXPECT_LE(r, SGX_QL_ERROR_MAX);
}

}  // namespace
