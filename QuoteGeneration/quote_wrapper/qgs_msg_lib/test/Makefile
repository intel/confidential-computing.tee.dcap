# Copyright(c) 2026 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause

ROOT_PATH := ../../../..
include $(ROOT_PATH)/QuoteVerification/buildenv.mk

SRC_PATH := ..
INC_PATH := $(SRC_PATH)/inc

SRC_UNDER_TEST := $(SRC_PATH)/qgs_msg_lib.cpp

INCLUDE := -I$(INC_PATH)

TEST_LDFLAGS := -lpthread

include $(ROOT_PATH)/unittest.mk
