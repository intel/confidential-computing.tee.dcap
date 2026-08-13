# Copyright(c) 2026 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause
#
# appraisal/common/ carries no build files, so its tests are built by qal - the
# component that compiles format_util.cpp and file_util.cpp.

ROOT_PATH := ../../../../..
include $(ROOT_PATH)/QuoteVerification/buildenv.mk

SRC_PATH  := $(ROOT_PATH)/QuoteVerification/appraisal/common
TEST_PATH := $(SRC_PATH)/test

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
