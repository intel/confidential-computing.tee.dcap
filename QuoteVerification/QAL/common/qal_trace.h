/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

typedef enum
{
    QAL_LOG_NONE = 0,
    QAL_LOG_ERROR,
    QAL_LOG_WARNING,
    QAL_LOG_NOTICE,
    QAL_LOG_DEBUG
} qal_log_level_t;

typedef void (*qal_logging_callback_t)(int level, const char *message);

#ifdef BUILD_QAE

#define QAL_TRACE(level, fmt, ...)
#define qal_trace(level, fmt, ...)

#else

#ifdef __cplusplus
extern "C" {
#endif

// Host integration point: routes QAL diagnostics into the embedder's logger.
// Without it QAL writes to stdout/stderr, and logs nothing at QAL_LOG_NONE.
// A trace already in flight may still reach a callback being replaced.
void qal_set_logging_callback(qal_logging_callback_t callback, int log_level);

// Advisory fast path; qal_trace_internal makes the binding decision.
int qal_trace_enabled(int level);

void qal_trace_internal(int level, const char *fmt, ...);

#ifdef __cplusplus
}
#endif

#define QAL_TRACE(level, fmt, ...)                                                          \
    do {                                                                                    \
        int qal_lvl_ = (level);                                                             \
        if (qal_trace_enabled(qal_lvl_))                                                    \
            qal_trace_internal(qal_lvl_, "[%s %s:%d] " fmt,                                 \
                               __FUNCTION__, __FILE__, __LINE__, ##__VA_ARGS__);            \
    } while (0)

#define qal_trace(level, fmt, ...)                                                          \
    do {                                                                                    \
        int qal_lvl_ = (level);                                                             \
        if (qal_trace_enabled(qal_lvl_))                                                    \
            qal_trace_internal(qal_lvl_, fmt, ##__VA_ARGS__);                               \
    } while (0)

#endif /* BUILD_QAE */
