/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "qal_trace.h"

#include <string>
#include <vector>

#include "gtest/gtest.h"

namespace {

struct Call {
    int level;
    std::string message;
};

std::vector<Call> g_calls;

void RecordingCallback(int level, const char *message)
{
    g_calls.push_back({level, message});
}

class QalTraceTest : public ::testing::Test {
protected:
    void SetUp() override
    {
        g_calls.clear();
        qal_set_logging_callback(RecordingCallback, QAL_LOG_NONE);
    }

    void TearDown() override
    {
        qal_set_logging_callback(nullptr, QAL_LOG_NONE);
    }
};

TEST_F(QalTraceTest, MacroSuppressesCallsAboveConfiguredLevel)
{
    qal_set_logging_callback(RecordingCallback, QAL_LOG_ERROR);

    QAL_TRACE(QAL_LOG_DEBUG, "should be suppressed");
    EXPECT_TRUE(g_calls.empty());

    QAL_TRACE(QAL_LOG_ERROR, "should pass through");
    EXPECT_EQ(1u, g_calls.size());
}

TEST_F(QalTraceTest, CallbackReceivesZeroBasedLevelAndFormattedMessage)
{
    qal_set_logging_callback(RecordingCallback, QAL_LOG_DEBUG);

    qal_trace_internal(QAL_LOG_ERROR, "value=%d", 42);

    ASSERT_EQ(1u, g_calls.size());
    // Public contract is 0-based (SGX_QL_LOG_ERROR == 0), one less than qal_log_level_t.
    EXPECT_EQ(QAL_LOG_ERROR - 1, g_calls[0].level);
    EXPECT_EQ("value=42", g_calls[0].message);
}

TEST_F(QalTraceTest, MessageIsTruncatedAtBufferLimit)
{
    qal_set_logging_callback(RecordingCallback, QAL_LOG_DEBUG);

    std::string long_message(3000, 'a');
    qal_trace_internal(QAL_LOG_ERROR, "%s", long_message.c_str());

    ASSERT_EQ(1u, g_calls.size());
    EXPECT_EQ(2499u, g_calls[0].message.size());
}

TEST_F(QalTraceTest, DispatchEnforcesTheLevelItReadWithTheCallback)
{
    qal_set_logging_callback(RecordingCallback, QAL_LOG_ERROR);

    qal_trace_internal(QAL_LOG_DEBUG, "above the configured level");

    EXPECT_TRUE(g_calls.empty());
}

}  // namespace
