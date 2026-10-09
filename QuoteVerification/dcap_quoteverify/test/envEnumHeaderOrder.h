// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

// Shared assertions for the two header-order translation units. Including this
// after both public headers is the point: the checks must hold whichever one the
// compiler saw first.

#ifndef DCAP_QV_TEST_ENV_ENUM_HEADER_ORDER_H_
#define DCAP_QV_TEST_ENV_ENUM_HEADER_ORDER_H_

#include <type_traits>

// The two enums were once a single typedef shared behind
// TEE_ATTESTATION_ENV_T_DEFINED, so whichever header a translation unit included
// first won and the other silently skipped its definition. Distinct types is what
// says that is gone; collapse it back and this fails to compile.
static_assert(!std::is_same<tee_attestation_env_t, ll_qvl_attestation_env_t>::value,
              "DCAP QVL and LL QVL must declare separate attestation environment types");

// Values are ABI, independently on each side.
static_assert(static_cast<int>(TEE_ATT_ENV_LIV) == 0, "TEE_ATT_ENV_LIV must stay 0");
static_assert(static_cast<int>(TEE_ATT_ENV_SBX) == 1, "TEE_ATT_ENV_SBX must stay 1");
static_assert(static_cast<int>(TEE_ATT_ENV_VAL) == 2, "TEE_ATT_ENV_VAL must stay 2");

static_assert(static_cast<int>(LL_QVL_ATT_ENV_LIV) == 0, "LL_QVL_ATT_ENV_LIV must stay 0");
static_assert(static_cast<int>(LL_QVL_ATT_ENV_SBX) == 1, "LL_QVL_ATT_ENV_SBX must stay 1");
static_assert(static_cast<int>(LL_QVL_ATT_ENV_VAL) == 2, "LL_QVL_ATT_ENV_VAL must stay 2");

namespace dcap_qv_test {

// Both enumerator sets have to be nameable from here; a skipped definition shows
// up as a compile error rather than as a failing assertion.
inline void expect_both_env_enums_usable()
{
    const tee_attestation_env_t pub[] = { TEE_ATT_ENV_LIV, TEE_ATT_ENV_SBX, TEE_ATT_ENV_VAL };
    const ll_qvl_attestation_env_t low[] = { LL_QVL_ATT_ENV_LIV, LL_QVL_ATT_ENV_SBX, LL_QVL_ATT_ENV_VAL };

    for (int i = 0; i < 3; ++i) {
        EXPECT_EQ(i, static_cast<int>(pub[i]));
        EXPECT_EQ(i, static_cast<int>(low[i]));
    }
}

} // namespace dcap_qv_test

#endif //DCAP_QV_TEST_ENV_ENUM_HEADER_ORDER_H_
