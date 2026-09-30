# Copyright(c) 2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#
# Unit tests for QAL/common/ec_key.cpp and QAL/common/qal_trace.cpp.
# Co-located with the source so they move with it when QAL becomes a submodule.

ROOT_PATH := ../../../..
include $(ROOT_PATH)/QuoteVerification/buildenv.mk

SRC_PATH  := $(ROOT_PATH)/QuoteVerification/QAL/common
TEST_PATH := $(SRC_PATH)/test

SRC_UNDER_TEST := $(SRC_PATH)/ec_key.cpp $(SRC_PATH)/qal_trace.cpp

INCLUDE := -I$(SRC_PATH) \
           -I$(DCAP_EXTERNAL_DIR)/jwt-cpp/include \
           -I$(QVL_SRC_PATH)/ThirdParty/rapidjson/include \
           -I$(PREBUILD_OPENSSL_PATH)/inc \
           -isystem$(SGX_SDK)/include

TEST_LDFLAGS := -L$(PREBUILD_OPENSSL_PATH)/lib/linux64 -lcrypto -lpthread -ldl

include $(ROOT_PATH)/unittest.mk
