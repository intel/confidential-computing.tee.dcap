// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#include <gtest/gtest.h>

// Include order is the fixture here - do not reorder or let a formatter sort these.
// This translation unit sees LL QVL first; envEnumDcapFirstUT.cpp sees DCAP QVL first.
#include "qvl_core.h"
#include "sgx_dcap_quoteverify.h"

#include "envEnumHeaderOrder.h"

TEST(EnvEnumHeaderOrder, LlQvlIncludedFirst_BothEnumsSurvive)
{
    dcap_qv_test::expect_both_env_enums_usable();
}
