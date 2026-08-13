# Copyright(c) 2026 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause

ROOT_PATH := ../../../..
include $(ROOT_PATH)/QuoteVerification/buildenv.mk

SRC_PATH        := ..
INC_PATH        := $(SRC_PATH)/inc
COMMON_INC      := $(ROOT_PATH)/QuoteGeneration/quote_wrapper/common/inc
COMMON_INT_INC  := $(ROOT_PATH)/QuoteGeneration/common/inc/internal
COMMON_INT_LX   := $(COMMON_INT_INC)/linux
COMMON_SRC_PATH := $(ROOT_PATH)/QuoteGeneration/common/src
QE3_EDL_DIR     := $(ROOT_PATH)/ae/qe3

SRC_UNDER_TEST := $(SRC_PATH)/qe_logic.cpp \
                  $(SRC_PATH)/sgx_ql_core_wrapper.cpp

# qe_logic needs the thread/trace primitives, so link them rather than stub them.
C_SRC_COMMON   := $(COMMON_SRC_PATH)/se_thread.c $(COMMON_SRC_PATH)/se_trace.c
COMMON_INCLUDE := -I$(COMMON_INT_INC) -I$(COMMON_INT_LX)

EDL_FILES := $(QE3_EDL_DIR)/qe3.edl $(ROOT_PATH)/ae/id_enclave/id_enclave.edl

# Recursive: GEN_PATH is derived by unittest.mk, included at the bottom.
INCLUDE = -I$(INC_PATH) -I$(SRC_PATH) -I$(COMMON_INC) -I$(COMMON_INT_INC) \
          -I$(COMMON_INT_LX) -I$(QE3_EDL_DIR) -I$(GEN_PATH) \
          -isystem$(SGX_SDK)/include

TEST_CXXFLAGS := -DDISABLE_TRACE
TEST_LDFLAGS  := -L$(SGX_SDK)/lib64 -Wl,-rpath,$(SGX_SDK)/lib64 \
                 -lsgx_urts -lpthread -ldl

include $(ROOT_PATH)/unittest.mk
