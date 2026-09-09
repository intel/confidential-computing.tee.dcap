/*
 * Copyright(c) 2011-2026 Intel Corporation
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "qvl_utils.h"

#include <algorithm>
#include <vector>

#include "OpensslHelpers/Bytes.h"

std::string byte_to_hexstring(const uint8_t* data, size_t len, bool big_endian)
{
    if(data == NULL || len == 0){
       return {};
    }
    std::vector<uint8_t> tmp_vec(data, data + len);
    if(big_endian){
        std::reverse(tmp_vec.begin(), tmp_vec.end());    //align the endian in the appraisal
    }
    return intel::sgx::dcap::bytesToHexString(tmp_vec);
}
