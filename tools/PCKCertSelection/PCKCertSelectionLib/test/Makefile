# Copyright(c) 2026 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause

ROOT_PATH := ../../../..
include $(ROOT_PATH)/QuoteVerification/buildenv.mk

SRC_PATH    := ..
INC_PATH    := $(SRC_PATH)/../include
QVL_PATH    := $(ROOT_PATH)/QuoteVerification/verification/QVL/Src
OPENSSL_DIR := $(ROOT_PATH)/prebuilt/openssl

SRC_UNDER_TEST := $(SRC_PATH)/config_selector.cpp \
                  $(SRC_PATH)/pck_cert_selection.cpp \
                  $(SRC_PATH)/pck_sorter.cpp \
                  $(SRC_PATH)/tcb_manager.cpp

# Mirrors LIB_INCLUDE_PATHS in ../Makefile: these sources parse certificates and
# TCB info through the QVL parsers.
INCLUDE := -I$(SRC_PATH) -I$(INC_PATH) \
           -I$(OPENSSL_DIR)/inc \
           -I$(QVL_PATH)/AttestationParsers/include \
           -I$(QVL_PATH)/AttestationParsers/src \
           -I$(QVL_PATH)/AttestationCommons/include \
           -I$(QVL_PATH)/AttestationCommons/include/Utils \
           -I$(QVL_PATH)/ThirdParty/rapidjson/include \
           -I$(ROOT_PATH)/QuoteGeneration/common/inc/internal

# The QVL objects ../Makefile leaves next to its sources, minus the four this
# suite compiles itself. Recursive, so the wildcard runs after that build.
EXTRA_OBJS = $(filter-out $(SRC_UNDER_TEST:.cpp=.o),$(wildcard $(SRC_PATH)/*.o))

TEST_LDFLAGS := -L$(OPENSSL_DIR)/lib/linux64 -lcrypto -lpthread -ldl

include $(ROOT_PATH)/unittest.mk
