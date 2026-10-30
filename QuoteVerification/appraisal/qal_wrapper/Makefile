#
# Copyright(c) 2011-2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

include ../../buildenv.mk

WARM_Top_Path :=../../../external/wasm-micro-runtime/

WARM_Lib_Path := $(WARM_Top_Path)/product-mini/platforms/linux/build/

JWT_CPP_Path := ../../../external/jwt-cpp/
RAPIDJSON_DIR :=  ../../verification/QVL/Src/ThirdParty/rapidjson/include
PREBUILD_OPENSSL_PATH := ../../../prebuilt/openssl
QAL_DIR := $(QAL_ROOT_PATH)

# All four QAL layer -I (qal_core/qal_token/common/include) are used: appraisal.cpp includes a header from each, and the engine layers compile with these flags.
QAL_Include_Path := -I. \
                -I$(SGX_SDK)/include \
                -I$(PREBUILD_OPENSSL_PATH)/inc \
                -I$(DCAP_QG_DIR)/common/inc/internal/linux \
                -I$(WARM_Top_Path)/core/iwasm/include \
                -I$(JWT_CPP_Path)/include   \
                -I$(COMMON_DIR)/inc/internal \
                -I../../dcap_quoteverify/inc \
                -I../../common/inc \
                -I$(QAL_DIR)/qal_core \
                -I$(QAL_DIR)/qal_token \
                -I$(QAL_DIR)/common \
                -I$(QAL_DIR)/include \
                -I$(RAPIDJSON_DIR)/

QAL_Cpp_Flags := $(CXXFLAGS) -g -fPIC $(QAL_Include_Path)
QAL_C_Flags := $(CFLAGS) -g -fPIC $(QAL_Include_Path)

QAL_Link_Flags := $(COMMON_LDFLAGS) -L$(WARM_Lib_Path) -liwasm  -ldl -lm -lpthread \
                -L$(PREBUILD_OPENSSL_PATH)/lib/linux64 -lcrypto \
                -Wl,--gc-sections -Wl,--version-script=sgx_dcap_qal.lds

WASM_CONFIG ?= -DCMAKE_BUILD_TYPE=Release -DWAMR_BUILD_SIMD=0
ifeq ($(DEBUG), 1)
    WASM_CONFIG := -DCMAKE_BUILD_TYPE=Debug -DWAMR_BUILD_SIMD=0
	QAL_Cpp_Flags += -fsanitize=undefined
    QAL_C_Flags += -fsanitize=undefined
    QAL_Link_Flags += -fsanitize=undefined
endif
# Disable HW bound check to allow potential usage with other languages, such as Golang, Java
WASM_CONFIG += -DWAMR_DISABLE_HW_BOUND_CHECK=1

ifeq ($(USE_LOCAL_WASM), 1)
    QAL_Cpp_Flags += -DUSE_LOCAL_WASM
endif

QAL_Cpp_Files := $(wildcard *.cpp)
QAL_CXX_Obj_Files := $(QAL_Cpp_Files:.cpp=.o)
QAL_CXX_Common_Objs := ec_key.o qal_trace.o

QAL_CORE_DIR := $(QAL_DIR)/qal_core
QAL_CORE_Obj_Files := opa_wasm.o opa_helper.o opa_builtins.o qal_engine.o

QAL_TOKEN_DIR := $(QAL_DIR)/qal_token
QAL_TOKEN_Obj_Files := qal_json.o qal_auth.o

QAL_C_Common_Objs := se_thread.o se_trace.o
QAL_C_Obj_Files := $(QAL_C_Common_Objs) qae_u.o
ifdef QAL_BUILD
QAL_Obj_Files := $(sort $(QAL_CXX_Obj_Files) $(QAL_CXX_Common_Objs) $(QAL_CORE_Obj_Files) $(QAL_TOKEN_Obj_Files) $(QAL_C_Obj_Files))
else
QVL_Cpp_Obj_Files := sgx_dcap_pcs_com.o config.o sgx_urts_wrapper.o
QAL_Obj_Files := $(sort $(QAL_CXX_Obj_Files) $(QAL_CXX_Common_Objs) $(QAL_CORE_Obj_Files) $(QAL_TOKEN_Obj_Files) $(QAL_C_Obj_Files))
endif
Target_Lib_Name := libsgx_dcap_qal.so

Target_Static_Lib_Name := libdcap_qal.a

Enclave_Edl_Search_Path := --search-path $(SGX_SDK)/include

.PHONY: all clean rebuild wasm_lib 

all: $(Target_Lib_Name) $(Target_Static_Lib_Name) | $(BUILD_DIR)
	$(CP) $(Target_Lib_Name) $|

$(BUILD_DIR):
	@$(MKDIR) $@

$(Target_Lib_Name): $(QAL_Obj_Files) wasm_lib $(QVL_Cpp_Obj_Files)
	$(CXX) $(CXXFLAGS) $(QAL_Obj_Files) $(QVL_Cpp_Obj_Files) -shared -Wl,-soname=$@.$(SGX_MAJOR_VER) $(QAL_Link_Flags) -o $@
	ln -sf $(Target_Lib_Name) $(Target_Lib_Name).$(SGX_MAJOR_VER)

$(Target_Static_Lib_Name): $(QAL_Obj_Files) wasm_lib
	 $(CP) $(WARM_Lib_Path)/libiwasm.a $@
	 $(AR) rsD $@ $(QAL_Obj_Files)

sgx_dcap_pcs_com.o: %.o:../../common/%.cpp
	$(CXX) $(QAL_Cpp_Flags) -c $< -o $@
config.o: %.o:../../common/linux/%.cpp
	$(CXX) $(QAL_Cpp_Flags) -c $< -o $@
sgx_urts_wrapper.o: %.o:../../common/sgx_urts_wrapper.cpp
	$(CXX) $(QAL_Cpp_Flags) -c $< -o $@

qae_u.h: $(SGX_EDGER8R) ../../../ae/qae/qae.edl
	$(SGX_EDGER8R) --untrusted ../../../ae/qae/qae.edl $(Enclave_Edl_Search_Path)
	@echo "GEN  =>  $@"

qae_u.c: qae_u.h
qae_u.o: qae_u.c
	$(CC) $(QAL_C_Flags) -c $< -o $@

# qae_u.h (generated bridge header) is #included only by the glue TUs
# (qae_wrapper.cpp, qae_ocalls.cpp), so only the glue objects depend on it.
$(QAL_CXX_Obj_Files): %.o: %.cpp qae_u.h
	$(CXX) $(QAL_Cpp_Flags) -c $< -o $@

# Build each engine layer through its own Makefile: a phony helper per layer runs
# the sub-make and the layer objects depend on it. No chdir, so the relative -I
# still resolve; OUTDIR=$(CURDIR) places the objects here.
.PHONY: qal_core_objs qal_token_objs
qal_core_objs:
	+$(MAKE) -f $(QAL_CORE_DIR)/Makefile qal_core CXX='$(CXX)' QAL_CORE_OUTDIR='$(CURDIR)' QAL_CORE_CXXFLAGS='$(QAL_Cpp_Flags)'

qal_token_objs:
	+$(MAKE) -f $(QAL_TOKEN_DIR)/Makefile qal_token CXX='$(CXX)' QAL_TOKEN_OUTDIR='$(CURDIR)' QAL_TOKEN_CXXFLAGS='$(QAL_Cpp_Flags)'

$(QAL_CORE_Obj_Files): qal_core_objs
$(QAL_TOKEN_Obj_Files): qal_token_objs

$(QAL_C_Common_Objs): %.o:$(COMMON_DIR)/src/%.c
	$(CC) $(QAL_C_Flags) -c $< -o $@

ec_key.o: $(QAL_DIR)/common/ec_key.cpp
	$(CXX) $(QAL_Cpp_Flags) -c $< -o $@

qal_trace.o: $(QAL_DIR)/common/qal_trace.cpp
	$(CXX) $(QAL_Cpp_Flags) -c $< -o $@

wasm_lib:
	test -f $(WARM_Lib_Path)/libiwasm.a || ($(MKDIR) $(WARM_Lib_Path) && cd $(WARM_Lib_Path) && cmake .. $(WASM_CONFIG) && $(MAKE) vmlib)

clean:
	$(RM) $(QAL_Obj_Files) $(Target_Lib_Name) $(Target_Lib_Name).$(SGX_MAJOR_VER) $(Target_Static_Lib_Name) $(BUILD_DIR)/$(Target_Lib_Name) $(QVL_Cpp_Obj_Files)
	$(RM) -r $(WARM_Lib_Path) qae_u.*
	+$(MAKE) -C test        clean
	+$(MAKE) -C $(QAL_DIR)/common/test clean $(QAL_TEST_EXTERNALS)

rebuild:
	$(MAKE)  clean
	$(MAKE)  all

# Unit tests for ./ and for the QAL engine common layer.
.PHONY: unittests test

# QAL's own test Makefile looks for gtest/jwt-cpp two levels above the submodule;
# point it at DCAP's external/ explicitly.
QAL_TEST_EXTERNALS := GTEST_SRC=$(abspath $(DCAP_EXTERNAL_DIR))/gtest/src JWT_ROOT=$(abspath $(DCAP_EXTERNAL_DIR))/jwt-cpp

unittests:
	+$(MAKE) -C test        all
	+$(MAKE) -C $(QAL_DIR)/common/test all $(QAL_TEST_EXTERNALS)

test:
	+$(MAKE) -C test        test
	+$(MAKE) -C $(QAL_DIR)/common/test test $(QAL_TEST_EXTERNALS)

# Last, not first: its `coverage` target would otherwise become the default
# goal ahead of `all`.
include ../../../coverage-report.mk
