/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "qal_trace.h"

// Untrusted-only: the enclave build compiles the trace macros away and its libc
// has no stdout/stderr.
#ifndef BUILD_QAE

#include <mutex>
#include <stdarg.h>
#include <stdio.h>

// Silent until the embedder opts in through qal_set_logging_callback.
static std::mutex g_qal_config_mutex;
static qal_logging_callback_t g_qal_logger = NULL;
static int g_qal_log_level = QAL_LOG_NONE;

void qal_set_logging_callback(qal_logging_callback_t callback, int log_level)
{
    std::lock_guard<std::mutex> lock(g_qal_config_mutex);
    if (callback == g_qal_logger && log_level == g_qal_log_level)
        return;
    g_qal_logger = callback;
    g_qal_log_level = log_level;
}

int qal_trace_enabled(int level)
{
    std::lock_guard<std::mutex> lock(g_qal_config_mutex);
    return level <= g_qal_log_level;
}

void qal_trace_internal(int level, const char *fmt, ...)
{
    qal_logging_callback_t logger;
    int configured_level;
    {
        std::lock_guard<std::mutex> lock(g_qal_config_mutex);
        logger = g_qal_logger;
        configured_level = g_qal_log_level;
    }

    if (level > configured_level)
        return;

    va_list args;
    va_start(args, fmt);

    if (logger != NULL && level > QAL_LOG_NONE)
    {
        char message[2500];
        vsnprintf(message, sizeof(message), fmt, args);
        va_end(args);
        message[sizeof(message) - 1] = 0;
        // Callback levels are 0-based: QAL_LOG_ERROR arrives as 0.
        logger(level - 1, message);
        return;
    }

    if (level == QAL_LOG_NOTICE)
        vfprintf(stdout, fmt, args);
    else
        vfprintf(stderr, fmt, args);
    va_end(args);
}

#endif /* BUILD_QAE */
