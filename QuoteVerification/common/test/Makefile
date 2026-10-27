# Copyright(c) 2026 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause

ROOT_PATH := ../../..
include $(ROOT_PATH)/QuoteVerification/buildenv.mk

QV_PATH     := $(ROOT_PATH)/QuoteVerification
SRC_PATH    := ..
LINUX_PATH  := $(SRC_PATH)/linux
INC_PATH    := $(SRC_PATH)/inc
QVE_EDL_DIR := $(ROOT_PATH)/ae/QvE/qve

SRC_UNDER_TEST := $(LINUX_PATH)/config.cpp \
                  $(SRC_PATH)/sgx_urts_wrapper.cpp \
                  $(SRC_PATH)/sgx_dcap_pcs_com.cpp

# The shared test doubles in ./mock include "qve_u.h"-dependent headers, so the
# header is generated into build/gen/linux. Header-only: the thunks themselves
# are never linked here. qve.edl imports sgx_tsgxssl.edl, so the sgxssl package
# must be prepared first (run ../../prepare_sgxssl.sh).
EDL_FILES        := $(QVE_EDL_DIR)/qve.edl
EDL_HEADER_ONLY  := 1
EDL_GEN_SUBDIR   := /linux
SGXSSL_PACKAGE_PATH ?= $(ROOT_PATH)/QuoteVerification/sgxssl/Linux/package
EDL_SEARCH_PATHS := $(SGXSSL_PACKAGE_PATH)/include \
                    $(SGXSSL_PACKAGE_PATH)/include/nofilefunc

# Recursive: BUILD_PATH is derived by unittest.mk, included at the bottom.
INCLUDE = -I$(INC_PATH) -I$(SRC_PATH) -I$(LINUX_PATH) \
          -I$(QV_PATH)/dcap_quoteverify/inc \
          -I$(QV_PATH)/verification/qvl_wrapper/inc \
          -I$(QAL_ROOT_PATH)/common \
          -I$(QVE_EDL_DIR) -I$(BUILD_PATH)/gen \
          -I$(ROOT_PATH)/ae/QvE/Include \
          -I$(QVL_ROOT_PATH)/qvl_core/include \
          -I$(ROOT_PATH)/QuoteGeneration/qpl/inc \
          -I$(ROOT_PATH)/QuoteGeneration/common/inc/internal \
          -I$(ROOT_PATH)/QuoteGeneration/common/inc/internal/linux \
          -I$(ROOT_PATH)/QuoteGeneration/quote_wrapper/common/inc \
          -I$(QVL_SRC_PATH)/AttestationParsers/include \
          -I$(QVL_SRC_PATH)/AttestationLibrary/include \
          -I$(QVL_ROOT_PATH)/qvl_core \
          -isystem$(SGX_SDK)/include

TEST_CXXFLAGS := -USGX_TRUSTED -UGEN_STATIC
TEST_LDFLAGS  := $(if $(filter 1,$(DEBUG)),-fsanitize=undefined) -lpthread -Wl,--wrap=sgx_dcap_load_qpl

include $(ROOT_PATH)/unittest.mk
