/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <stdarg.h>

extern "C" void se_trace_internal(int /*debug_level*/, const char * /*fmt*/, ...) {
    // No-op for unit tests.
}
