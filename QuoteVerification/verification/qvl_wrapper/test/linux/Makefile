# Copyright(c) 2026 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause

ROOT_PATH := ../../../../..
include $(ROOT_PATH)/QuoteVerification/buildenv.mk

SRC_PATH := ../../linux
INC_PATH := ../../inc

SRC_UNDER_TEST := $(SRC_PATH)/qve_parser.cpp

INCLUDE := -I$(INC_PATH) -I$(SRC_PATH) -I$(SRC_PATH)/.. \
           -I$(ROOT_PATH)/QuoteVerification/dcap_quoteverify/inc \
           -I$(ROOT_PATH)/QuoteVerification/common/inc \
           -I$(ROOT_PATH)/QuoteGeneration/common/inc/internal \
           -I$(ROOT_PATH)/QuoteGeneration/common/inc/internal/linux \
           -isystem$(SGX_SDK)/include

TEST_CXXFLAGS := -Wconversion
TEST_LDFLAGS  := -lpthread -ldl

include $(ROOT_PATH)/unittest.mk
