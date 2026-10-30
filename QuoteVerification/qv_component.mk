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
QAL_DIR := $(QAL_ROOT_PATH)

QVL_LIB_INC		+= -I$(PREBUILD_OPENSSL_PATH)/inc -I$(QVE_SRC_PATH)/Include
QVL_PARSER_INC  += -I$(PREBUILD_OPENSSL_PATH)/inc

# One include list per component, holding only what its sources resolve
# through, so a component cannot pick up headers of another one by accident.
QV_COMMON_INC   := -I$(QV_COMMON_DIR)/inc \
                   -I$(SGX_SDK)/include \
                   -I$(DCAP_QG_DIR)/common/inc/internal \
                   -I$(DCAP_QG_DIR)/common/inc/internal/linux \
                   -I$(DCAP_QPL_DIR)/inc
QV_QVLW_INC     := -I$(QVE_SRC_PATH)/Include \
                   -I$(QVL_ROOT_PATH)/qvl_core \
                   -I$(QVL_ROOT_PATH)/qvl_core/include \
                   -I$(QVL_ROOT_PATH)/qvl_token \
                   -I$(QV_JOINT_DIR)/inc \
                   -I$(QV_COMMON_DIR)/inc \
                   -I$(QV_QVLW_DIR)/inc \
                   -I$(SGX_SDK)/include \
                   -I$(DCAP_QG_DIR)/common/inc/internal \
                   -I$(DCAP_QG_DIR)/common/inc/internal/linux \
                   -I$(PREBUILD_OPENSSL_PATH)/inc \
                   $(QVL_LIB_INC)
# QAL common sources (ec_key, qal_trace) that the joint compiles itself.
QV_QAL_COMMON_INC := -I$(PREBUILD_OPENSSL_PATH)/inc \
                   -I$(QVL_SRC_PATH)/ThirdParty/rapidjson/include \
                   -isystem$(DCAP_EXTERNAL_DIR)/jwt-cpp/include \
                   -I$(QAL_DIR)/common \
                   -I$(QAL_DIR)/include

SGX_COMMON_CFLAGS	+= $(CFLAGS) -g -fPIC -Wno-attributes -USGX_TRUSTED
SGX_COMMON_CXXFLAGS	+= $(CXXFLAGS) -g -fPIC -USGX_TRUSTED

ifeq ($(DEBUG), 1)
	SGX_COMMON_CFLAGS += -fsanitize=undefined -O0 -ggdb -g
	SGX_COMMON_CXXFLAGS += -fsanitize=undefined -O0 -ggdb -g
endif

# Untrusted builds of the QvE logic. Sources live in the QVL submodule; objects
# stay in DCAP's tree so the submodule working copy is not dirtied by this build.
QVE_LOGIC_CPP_SRC ?= $(QVL_ROOT_PATH)/qvl_core/qve_logic.cpp
QVE_LOGIC_CPP_OBJ ?= $(QVE_SRC_PATH)/qve/untrusted_qve_logic.o
QVL_CORE_CPP_SRC ?= $(QVL_ROOT_PATH)/qvl_core/qvl_core.cpp
QVL_CORE_CPP_OBJ ?= $(QVE_SRC_PATH)/qve/untrusted_qvl_core.o
QVL_UTILS_CPP_SRC ?= $(QVL_ROOT_PATH)/qvl_core/qvl_utils.cpp
QVL_UTILS_CPP_OBJ ?= $(QVE_SRC_PATH)/qve/untrusted_qvl_utils.o
QVL_TOKEN_CPP_SRC ?= $(QVL_ROOT_PATH)/qvl_token/qvl_token.cpp
QVL_TOKEN_CPP_OBJ ?= $(QVE_SRC_PATH)/qve/untrusted_qvl_token.o
QVL_TOKEN_UTILS_CPP_SRC ?= $(QVL_ROOT_PATH)/qvl_token/qvl_token_utils.cpp
QVL_TOKEN_UTILS_CPP_OBJ ?= $(QVE_SRC_PATH)/qve/untrusted_qvl_token_utils.o

# qve.cpp is not here: it is the ECALL glue and builds only into the enclave.
QVE_ALL_OBJS := $(QVE_LOGIC_CPP_OBJ) $(QVL_CORE_CPP_OBJ) $(QVL_UTILS_CPP_OBJ) $(QVL_TOKEN_CPP_OBJ) $(QVL_TOKEN_UTILS_CPP_OBJ)

# QVL core archives, built by verification/qvl_wrapper/linux.
QVL_LIB := sgx_dcap_qvl_parser
QVL_PARSER := sgx_dcap_qvl_attestation
QVL_LIB_NAME := lib$(QVL_LIB).a
QVL_PARSER_NAME := lib$(QVL_PARSER).a
