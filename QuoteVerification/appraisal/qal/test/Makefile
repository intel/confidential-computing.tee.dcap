# Copyright(c) 2026 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause

ROOT_PATH := ../../../..
include $(ROOT_PATH)/QuoteVerification/buildenv.mk

SRC_PATH        := ..
APPRAISAL_COMMON := $(SRC_PATH)/../common
DCAP_QV_INC     := $(ROOT_PATH)/QuoteVerification/dcap_quoteverify/inc
COMMON_INT_INC  := $(ROOT_PATH)/QuoteGeneration/common/inc/internal
COMMON_INT_LX   := $(COMMON_INT_INC)/linux
COMMON_SRC_PATH := $(ROOT_PATH)/QuoteGeneration/common/src

SRC_UNDER_TEST := $(SRC_PATH)/appraisal.cpp

C_SRC_COMMON   := $(COMMON_SRC_PATH)/se_thread.c $(COMMON_SRC_PATH)/se_trace.c
COMMON_INCLUDE := -I$(COMMON_INT_INC) -I$(COMMON_INT_LX)

QAL_DIR := $(DCAP_QV_DIR)/QAL
# All four QAL layer -I are used: appraisal.cpp (under test) and the mocks include a header from each layer.
INCLUDE := -I$(SRC_PATH) -I$(APPRAISAL_COMMON) -I$(DCAP_QV_INC) \
           -I$(QAL_DIR)/qal_core -I$(QAL_DIR)/qal_token \
           -I$(QAL_DIR)/common -I$(QAL_DIR)/include \
           -I./mock/wasm_stub -I$(COMMON_INT_INC) -I$(COMMON_INT_LX) \
           -isystem$(SGX_SDK)/include

TEST_CXXFLAGS := -DDISABLE_TRACE
TEST_LDFLAGS  := -lpthread -ldl

include $(ROOT_PATH)/unittest.mk
