/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ec_key.h"

#include <string>

#include "gtest/gtest.h"

namespace {

// ~1/256 of P-384 coordinates have a leading zero byte, which the pre-fix
// BN_bn2bin mis-encoded into an off-curve JWK. Generate enough keys to hit that
// case with near-certainty (without the fix the assertions trip ~1/128 per key).
constexpr int kKeyGenIterations = 2048;

TEST(EcKeyJwk, GeneratedCoordinatesAreValidFixedWidth) {
    for (int i = 0; i < kKeyGenIterations; ++i) {
        std::string jwk, priv_key;
        ASSERT_EQ(0, generate_ec384_keys(jwk, priv_key)) << "iteration " << i;

        std::string pem;
        ASSERT_TRUE(convert_jwk_to_pem_str(jwk, pem)) << "iteration " << i;
    }
}

}  // namespace
