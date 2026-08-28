# Copyright(c) 2026 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause
#
# Unit tests for the tee_appraisal_tool helper sources (file_util, format_util).

ROOT_PATH := ../../../..
include $(ROOT_PATH)/QuoteVerification/buildenv.mk

SRC_PATH  := ..
TEST_PATH := .

# ec_key.cpp is intentionally omitted: it pulls in jwt-cpp + rapidjson + the
# full OpenSSL EVP API; add it (and a few -I/-l flags below) when extending
# the suite.
SRC_UNDER_TEST := $(SRC_PATH)/format_util.cpp \
                  $(SRC_PATH)/file_util.cpp

INCLUDE := -I$(SRC_PATH) \
           -I$(ROOT_PATH)/QuoteGeneration/common/inc/internal \
           -isystem$(SGX_SDK)/include

TEST_LDFLAGS := -lpthread -ldl

include $(ROOT_PATH)/unittest.mk
