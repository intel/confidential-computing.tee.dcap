// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#include <gtest/gtest.h>

extern "C" bool sgx_qv_set_qpl_path(const char *p_path);

TEST(ConfigTest, SetQplPath_ValidShortPath_ReturnsTrue)
{
    EXPECT_TRUE(sgx_qv_set_qpl_path("/tmp/libdcap_quoteprov.so.1"));
}
