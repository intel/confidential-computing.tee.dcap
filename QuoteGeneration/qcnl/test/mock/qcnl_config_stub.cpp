/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "qcnl_config.h"

namespace {
struct QcnlConfigTestStub : QcnlConfig {};
}  // namespace

std::shared_ptr<QcnlConfig> QcnlConfig::myInstance;

std::shared_ptr<QcnlConfig> QcnlConfig::Instance() {
    if (!myInstance) {
        myInstance = std::shared_ptr<QcnlConfig>(new QcnlConfigTestStub());
    }
    return myInstance;
}
