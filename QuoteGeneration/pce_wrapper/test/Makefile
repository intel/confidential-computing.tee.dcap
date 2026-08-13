# Copyright(c) 2026 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause

ROOT_PATH := ../../..
include $(ROOT_PATH)/QuoteVerification/buildenv.mk

SRC_PATH        := ..
COMMON_INT_INC  := $(ROOT_PATH)/QuoteGeneration/common/inc/internal
COMMON_INT_LX   := $(COMMON_INT_INC)/linux
COMMON_SRC_PATH := $(ROOT_PATH)/QuoteGeneration/common/src
AE_DEP_PATH     := $(ROOT_PATH)/ae/dep

SRC_UNDER_TEST := $(SRC_PATH)/pce_wrapper.cpp

C_SRC_COMMON   := $(COMMON_SRC_PATH)/se_thread.c $(COMMON_SRC_PATH)/se_trace.c
COMMON_INCLUDE := -I$(COMMON_INT_INC) -I$(COMMON_INT_LX)

EDL_FILES := $(AE_DEP_PATH)/pce/pce.edl

# Recursive: GEN_PATH is derived by unittest.mk, included at the bottom.
INCLUDE = -I$(SRC_PATH) -I$(COMMON_INT_INC) -I$(COMMON_INT_LX) \
          -I$(AE_DEP_PATH)/common -I$(AE_DEP_PATH)/inc \
          -I$(AE_DEP_PATH)/inc/internal -I$(GEN_PATH) \
          -isystem$(SGX_SDK)/include

TEST_CXXFLAGS := -DDISABLE_TRACE
TEST_LDFLAGS  := -L$(SGX_SDK)/lib64 -Wl,-rpath,$(SGX_SDK)/lib64 \
                 -lsgx_urts -lpthread -ldl

include $(ROOT_PATH)/unittest.mk
