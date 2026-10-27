// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#include <gtest/gtest.h>
#include "sgx_error.h"
#include "sgx_eid.h"

extern "C" sgx_status_t sgx_ecall(sgx_enclave_id_t eid,
                                  int index,
                                  const void *ocall_table,
                                  void *ms);

TEST(SgxUrtsWrapperTest, SgxEcall_UrtsNotLoaded_ReturnsFeatureNotSupported)
{
    EXPECT_EQ(SGX_ERROR_FEATURE_NOT_SUPPORTED,
              sgx_ecall(/*eid=*/0, /*index=*/0,
                        /*ocall_table=*/nullptr, /*ms=*/nullptr));
}
