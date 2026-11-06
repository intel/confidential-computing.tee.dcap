#
# Copyright(c) 2011-2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

# Compile settings shared by the components linked into libsgx_dcap_quoteverify:
# common/, verification/qvl_wrapper/ and the dcap_quoteverify/ joint. One copy
# keeps every component compiling with identical flags.
#
# Include after buildenv.mk, with QV_TOP set to this directory relative to the
# including Makefile.

ifndef QV_TOP
$(error QV_TOP must be set before including qv_component.mk)
endif

ifeq ($(DEBUG), 1)
        SGXSSL_ULIB = sgx_usgxssld
else
        SGXSSL_ULIB = sgx_usgxssl
endif

QV_COMMON_DIR		:= $(QV_TOP)/common
QV_QVLW_DIR		:= $(QV_TOP)/verification/qvl_wrapper
QV_JOINT_DIR		:= $(QV_TOP)/dcap_quoteverify
QVE_SRC_PATH		:= $(QV_TOP)/../ae/QvE
DCAP_QPL_DIR := $(DCAP_QG_DIR)/qpl

# One include list per component, holding only what its sources resolve
# through, so a component cannot pick up headers of another one by accident.
QV_COMMON_INC   := -I$(QV_COMMON_DIR)/inc \
                   -I$(SGX_SDK)/include \
                   -I$(DCAP_QG_DIR)/common/inc/internal \
                   -I$(DCAP_QG_DIR)/common/inc/internal/linux \
                   -I$(DCAP_QPL_DIR)/inc
QV_QVLW_INC     := -I$(QVE_SRC_PATH)/Include \
                   $(addprefix -I,$(QVL_INCLUDE_DIRS)) \
                   -I$(QV_JOINT_DIR)/inc \
                   -I$(QV_COMMON_DIR)/inc \
                   -I$(QV_QVLW_DIR)/inc \
                   -I$(SGX_SDK)/include \
                   -I$(DCAP_QG_DIR)/common/inc/internal \
                   -I$(DCAP_QG_DIR)/common/inc/internal/linux \
                   -I$(PREBUILD_OPENSSL_PATH)/inc

SGX_COMMON_CFLAGS	+= $(CFLAGS) -g -fPIC -Wno-attributes -USGX_TRUSTED
SGX_COMMON_CXXFLAGS	+= $(CXXFLAGS) -g -fPIC -USGX_TRUSTED

ifeq ($(DEBUG), 1)
	SGX_COMMON_CFLAGS += -fsanitize=undefined -O0 -ggdb -g
	SGX_COMMON_CXXFLAGS += -fsanitize=undefined -O0 -ggdb -g
endif

# QvlCore, QvlToken and the engine, from the archives QVL's Make interface builds
# (verification/qvl_wrapper/linux). QvlToken first: it uses QvlCore.
QVL_UNTRUSTED_LIBS := $(QVL_UNTRUSTED_OUT_DIR)/libqvl_token_untrusted.a $(QVL_UNTRUSTED_OUT_DIR)/libqvl_core_untrusted.a
