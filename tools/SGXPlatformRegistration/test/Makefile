# Copyright(c) 2026 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause

ROOT_PATH := ../../..
include $(ROOT_PATH)/QuoteVerification/buildenv.mk

TOOL_PATH := ..
SRC_PATH  := $(TOOL_PATH)/src
INC_PATH  := $(TOOL_PATH)/include

SRC_UNDER_TEST := $(SRC_PATH)/uefi/src/MPUefi.cpp \
                  $(SRC_PATH)/uefi/src/FSUefi.cpp \
                  $(SRC_PATH)/uefi/src/uefi_logger.cpp \
                  $(SRC_PATH)/common/src/logger.cpp

# Recursive: TEST_PATH gets its default in unittest.mk, included at the bottom.
INCLUDE = -I$(INC_PATH) \
          -I$(INC_PATH)/c_wrapper \
          -I$(SRC_PATH)/uefi/inc \
          -I$(SRC_PATH)/common/inc \
          -I$(SRC_PATH)/management/inc \
          -I$(ROOT_PATH)/QuoteGeneration/common/inc/internal \
          -I$(TEST_PATH)/mocks \
          -isystem$(SGX_SDK)/include

TEST_CXXFLAGS := -DMP_VERIFY_INTERNAL_DATA_STRUCT_WRITE=0
TEST_LDFLAGS  := -lpthread

include $(ROOT_PATH)/unittest.mk
