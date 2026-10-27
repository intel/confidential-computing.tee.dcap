// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause

#include "se_thread.h"

#include <cstdarg>

extern "C" {

void se_trace_internal(int /*level*/, const char * /*fmt*/, ...) {}

void se_mutex_init(se_mutex_t * /*m*/)   {}
int  se_mutex_lock(se_mutex_t * /*m*/)   { return 1; }
int  se_mutex_unlock(se_mutex_t * /*m*/) { return 1; }
int  se_mutex_destroy(se_mutex_t * /*m*/){ return 1; }

}  // extern "C"
