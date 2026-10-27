# Copyright(c) 2026 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause

ROOT_PATH := ../../../..
include $(ROOT_PATH)/QuoteVerification/buildenv.mk

QV_PATH        := $(ROOT_PATH)/QuoteVerification
QVLW_PATH      := $(QV_PATH)/verification/qvl_wrapper
QV_COMMON_PATH := $(QV_PATH)/common
# Common ancestor, so unittest.mk maps sources from both components below.
SRC_PATH    := $(QV_PATH)
LINUX_PATH  := $(QVLW_PATH)/linux
INC_PATH    := $(QVLW_PATH)/inc
QVE_EDL_DIR := $(ROOT_PATH)/ae/QvE/qve
# Test doubles are shared with common/test.
MOCK_PATH   := $(QV_COMMON_PATH)/test/mock

# The common/ sources are linked in as dependencies of the wrapper; their own
# tests live in common/test.
SRC_UNDER_TEST := $(QV_COMMON_PATH)/linux/config.cpp \
                  $(QV_COMMON_PATH)/sgx_urts_wrapper.cpp \
                  $(QV_COMMON_PATH)/sgx_dcap_pcs_com.cpp \
                  $(QVLW_PATH)/sgx_dcap_quoteverify.cpp \
                  $(QVLW_PATH)/tee_qv_class.cpp

# tee_qv_class.cpp and sgx_dcap_quoteverify.cpp #include "linux/qve_u.h", so
# the header is generated into build/gen/linux and build/gen goes on the
# include path. Header-only: the thunks themselves are never linked here.
# qve.edl imports sgx_tsgxssl.edl, so the sgxssl package must be prepared
# first (run ../../../prepare_sgxssl.sh).
EDL_FILES        := $(QVE_EDL_DIR)/qve.edl
EDL_HEADER_ONLY  := 1
EDL_GEN_SUBDIR   := /linux
SGXSSL_PACKAGE_PATH ?= $(ROOT_PATH)/QuoteVerification/sgxssl/Linux/package
EDL_SEARCH_PATHS := $(SGXSSL_PACKAGE_PATH)/include \
                    $(SGXSSL_PACKAGE_PATH)/include/nofilefunc

# Recursive: BUILD_PATH is derived by unittest.mk, included at the bottom.
INCLUDE = -I$(INC_PATH) -I$(QV_COMMON_PATH)/inc -I$(QV_PATH)/dcap_quoteverify/inc \
          -I$(QVLW_PATH) -I$(LINUX_PATH) -I$(QV_COMMON_PATH)/test \
          -I$(QV_PATH)/appraisal/qal_wrapper \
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
TEST_LDFLAGS  := -L$(LINUX_PATH) -lsgx_dcap_qvl_parser -lsgx_dcap_qvl_attestation \
                 -L$(PREBUILD_OPENSSL_PATH)/lib/linux64 -lcrypto \
                 $(if $(filter 1,$(DEBUG)),-fsanitize=undefined) -lpthread -Wl,--wrap=sgx_dcap_load_qpl

include $(ROOT_PATH)/unittest.mk

$(BIN_PATH)/UnitTests: $(LINUX_PATH)/libsgx_dcap_qvl_parser.a $(LINUX_PATH)/libsgx_dcap_qvl_attestation.a

$(LINUX_PATH)/libsgx_dcap_qvl_parser.a $(LINUX_PATH)/libsgx_dcap_qvl_attestation.a:
	+$(MAKE) -C $(LINUX_PATH) $(notdir $@)
