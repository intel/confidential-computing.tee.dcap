# Copyright(c) 2011-2019 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause

ROOT_PATH := ../../..
include $(ROOT_PATH)/QuoteVerification/buildenv.mk

SRC_PATH     := ../qve
TEST_PATH    := ./src
INCLUDE_PATH := ../Include
QVL_SRC      := $(ROOT_PATH)/QuoteVerification/QVL/Src

SRC_UNDER_TEST := $(SRC_PATH)/qvl_core/qve_logic.cpp $(SRC_PATH)/qvl_token/qvl_token_utils.cpp

INCLUDE := -I$(INCLUDE_PATH) -I$(SRC_PATH) -I$(SRC_PATH)/qvl_core -I$(SRC_PATH)/qvl_token -I$(TEST_PATH)/mock \
           -I$(PREBUILD_OPENSSL_PATH)/inc \
           -I$(QVL_SRC)/AttestationLibrary/src \
           -I$(QVL_SRC)/AttestationLibrary/include \
           -I$(QVL_SRC)/AttestationParsers/include \
           -I$(QVL_SRC)/AttestationCommons/include \
           -isystem$(SGX_SDK)/include \
           -isystem$(ROOT_PATH)/external/jwt-cpp/include

TEST_CXXFLAGS := -DITT_ARCH_IA64 -Wconversion
TEST_LDFLAGS  := -L$(PREBUILD_OPENSSL_PATH)/lib/linux64 -lcrypto -lpthread -ldl

include $(ROOT_PATH)/unittest.mk
