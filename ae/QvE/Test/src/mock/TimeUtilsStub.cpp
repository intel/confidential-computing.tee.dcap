/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <ctime>
#include "Utils/TimeUtils.h"

namespace intel { namespace sgx { namespace dcap {

    struct tm * gmtime(const time_t * timep)
    {
        return std::gmtime(timep);
    }

}}} // namespace intel::sgx::dcap
