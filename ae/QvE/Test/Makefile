# Copyright(c) 2011-2019 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause

ROOT_PATH := ../../..
include $(ROOT_PATH)/QuoteVerification/buildenv.mk

# Shared with ae/QvE, so an overridden QVL_ROOT_PATH selects the same checkout here.
QVL_ROOT     := $(QVL_ROOT_PATH)
QVL_SRC      := $(QVL_SRC_PATH)

QVE_PATH     := ../qve
# unittest.mk derives the object list and the compile rule from SRC_PATH, so it
# must be the root the sources under test actually live under.
SRC_PATH     := $(QVL_ROOT)
TEST_PATH    := ./src
INCLUDE_PATH := ../Include

SRC_UNDER_TEST := $(SRC_PATH)/qvl_core/qve_logic.cpp $(SRC_PATH)/qvl_core/qvl_core.cpp $(SRC_PATH)/qvl_core/qvl_utils.cpp \
                  $(SRC_PATH)/qvl_token/qvl_token.cpp $(SRC_PATH)/qvl_token/qvl_token_utils.cpp

INCLUDE := -I$(INCLUDE_PATH) -I$(QVE_PATH) -I$(QVL_ROOT)/qvl_core -I$(QVL_ROOT)/qvl_token -I$(TEST_PATH)/mock \
           -I$(PREBUILD_OPENSSL_PATH)/inc \
           -I$(QVL_SRC)/AttestationLibrary/src \
           -I$(QVL_SRC)/AttestationLibrary/include \
           -I$(QVL_SRC)/AttestationParsers/include \
           -I$(QVL_SRC)/AttestationCommons/include \
           -isystem$(QVL_SRC)/ThirdParty/rapidjson/include \
           -isystem$(SGX_SDK)/include \
           -isystem$(ROOT_PATH)/external/jwt-cpp/include

TEST_CXXFLAGS := -DITT_ARCH_IA64 -Wconversion
# --gc-sections: the qvl_core.cpp/qvl_token.cpp entry points not under test need the full QVL.
TEST_LDFLAGS  := -L$(PREBUILD_OPENSSL_PATH)/lib/linux64 -lcrypto -lpthread -ldl -Wl,--gc-sections

include $(ROOT_PATH)/unittest.mk
