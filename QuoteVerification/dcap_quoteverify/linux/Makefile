#
# Copyright(c) 2011-2025 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

include ../../buildenv.mk

ifeq ($(DEBUG), 1)
        SGXSSL_ULIB = sgx_usgxssld
else
        SGXSSL_ULIB = sgx_usgxssl
endif

INSTALL_PATH 		?= /usr/lib/x86_64-linux-gnu
QVE_SRC_PATH		:= ../../../ae/QvE
DCAP_QPL_DIR := $(DCAP_QG_DIR)/qpl
QAL_DIR := $(DCAP_QV_DIR)/QAL

QVL_LIB_INC		+= -I$(PREBUILD_OPENSSL_PATH)/inc -I$(QVE_SRC_PATH)/Include
QVL_PARSER_INC  += -I$(PREBUILD_OPENSSL_PATH)/inc
QVL_VERIFY_INC	:= -I$(QVE_SRC_PATH)/Include \
                   -I$(QVE_SRC_PATH)/qve \
                   -I$(QVL_ROOT_PATH)/qvl_core \
                   -I$(QVL_ROOT_PATH)/qvl_core/include \
                   -I$(QVL_ROOT_PATH)/qvl_token \
                   -I../inc \
                   -I$(DCAP_QG_DIR)/quote_wrapper/common/inc \
                   -I$(SGX_SDK)/include \
                   -I$(DCAP_QG_DIR)/common/inc/internal \
                   -I$(DCAP_QG_DIR)/common/inc/internal/linux \
                   -I$(PREBUILD_OPENSSL_PATH)/inc \
                   $(QVL_LIB_INC) \
                   -I$(DCAP_QPL_DIR)/inc \
                   -I$(QAL_DIR)/common

SGX_COMMON_CFLAGS	+= $(CFLAGS) -g -fPIC -Wno-attributes -USGX_TRUSTED
SGX_COMMON_CXXFLAGS	+= $(CXXFLAGS) -g -fPIC -USGX_TRUSTED

QVL_LIB_OBJS := $(QVL_LIB_FILES:.cpp=_untrusted.o)
QVL_PARSER_OBJS := $(QVL_PARSER_FILES:.cpp=_untrusted.o)

QVL_LIB := sgx_dcap_qvl_parser
QVL_PARSER := sgx_dcap_qvl_attestation
QVL_LIB_NAME := lib$(QVL_LIB).a
QVL_PARSER_NAME := lib$(QVL_PARSER).a

LDUFLAGS	:= -pthread -ldl -L. -l$(QVL_LIB) -l$(QVL_PARSER) $(COMMON_LDFLAGS) -L$(PREBUILD_OPENSSL_PATH)/lib/linux64 -lcrypto
LDUFLAGS	+= -Wl,--version-script=sgx_dcap_quoteverify.lds -Wl,--gc-sections

QVL_VERIFY_CPP_SRCS := $(wildcard ../*.cpp) $(wildcard *.cpp)
QVL_VERIFY_C_SRCS := $(COMMON_DIR)/src/se_trace.c $(COMMON_DIR)/src/se_thread.c
QVL_VERIFY_C_SRCS += qve_u.c

QVL_VERIFY_CPP_OBJS := $(QVL_VERIFY_CPP_SRCS:.cpp=.o)
QVL_VERIFY_CPP_OBJS_STATIC := $(QVL_VERIFY_CPP_SRCS:.cpp=_s.o)
QVL_VERIFY_C_OBJS := $(QVL_VERIFY_C_SRCS:.c=.o)
QVL_LIB_COMMON_OBJS := ec_key.o qal_trace.o

# Sources now live in the QVL submodule; objects stay in DCAP's tree so the
# submodule working copy is not dirtied by this build.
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

QVL_VERIFY_LIB_NAME := libsgx_dcap_quoteverify
QVL_VERIFY_LIB_NAME_Dynamic := $(QVL_VERIFY_LIB_NAME).so
QVL_VERIFY_LIB_NAME_Dynamic_Full := $(QVL_VERIFY_LIB_NAME_Dynamic).$(SGX_VER)
QVL_VERIFY_LIB_NAME_Dynamic_Major := $(QVL_VERIFY_LIB_NAME_Dynamic).$(SGX_MAJOR_VER)
QVL_VERIFY_LIB_NAME_Static := $(QVL_VERIFY_LIB_NAME).a

QAL_APPRAISAL_DIR := $(DCAP_QV_DIR)/appraisal/qal
QAL_APPRAISAL_CPP_SRCS :=$(wildcard $(QAL_APPRAISAL_DIR)/*.cpp)
# Engine objects are emitted here by the appraisal/qal sub-make, so they are not globbable above.
QAL_ENGINE_OBJS := opa_wasm.o opa_helper.o opa_builtins.o qal_json.o qal_auth.o
QAL_CPP_OBJS := $(QAL_APPRAISAL_CPP_SRCS:.cpp=.o) $(addprefix $(QAL_APPRAISAL_DIR)/,$(QAL_ENGINE_OBJS))
QAL_C_OBJS := $(QAL_APPRAISAL_DIR)/qae_u.o
QAL_OBJS := $(sort $(QAL_CPP_OBJS) $(QAL_C_OBJS))
QAL_Static_Lib_Name := libdcap_qal.a
WARM_Lib_Path := $(DCAP_EXTERNAL_DIR)/wasm-micro-runtime/product-mini/platforms/linux/build/
LDUFLAGS += -L$(WARM_Lib_Path) -liwasm
ifeq ($(DEBUG), 1)
	SGX_COMMON_CFLAGS += -fsanitize=undefined -O0 -ggdb -g
	SGX_COMMON_CXXFLAGS += -fsanitize=undefined -O0 -ggdb -g
	LDUFLAGS += -fsanitize=undefined -O0 -ggdb -g
endif

.PHONY: all run


all: install_lib

$(BUILD_DIR):
	@$(MKDIR) $@

install_lib: $(QVL_VERIFY_LIB_NAME_Dynamic) | $(BUILD_DIR)
	@$(CP) $(QVL_VERIFY_LIB_NAME_Dynamic) $|/$(QVL_VERIFY_LIB_NAME_Dynamic_Full)
	@$(LN) $(QVL_VERIFY_LIB_NAME_Dynamic_Full) $|/$(QVL_VERIFY_LIB_NAME_Dynamic_Major)
	@$(LN) $(QVL_VERIFY_LIB_NAME_Dynamic_Major) $|/$(QVL_VERIFY_LIB_NAME_Dynamic)

ifeq ($(GEN_STATIC),1)
	+@$(MAKE) $(QVL_VERIFY_LIB_NAME_Static)
	@$(CP) $(QVL_VERIFY_LIB_NAME_Static) $|
endif


run: all

######## QVL Library Objects ########

qve_u.h: $(QVE_SRC_PATH)/qve/qve.edl $(SGX_EDGER8R)
	@$(SGX_EDGER8R) --untrusted $< $(addprefix --search-path ,$(QVE_SRC_PATH)/qve $(SGX_SDK)/include $(addprefix $(SGXSSL_PACKAGE_PATH)/include/,. $(if $(FIPS),,no)filefunc))
	@echo "GEN  =>  $@"

qve_u.c : qve_u.h

$(QVL_VERIFY_C_OBJS): %.o: %.c qve_u.c
	@$(CC) $(SGX_COMMON_CFLAGS) $(QVL_VERIFY_INC) -c $< -o $@
	@echo "CC  <=  $<"

# Full ec_key: this untrusted lib links qal_auth/qal_json, which call convert_jwk_to_pem_str (absent from the slim QvE copy).
ec_key.o: $(QAL_DIR)/common/ec_key.cpp
	@$(CXX) $(SGX_COMMON_CXXFLAGS) $(QVL_VERIFY_INC) -c $< -o $@
	@echo "CXX  <=  $<"

qal_trace.o: $(QAL_DIR)/common/qal_trace.cpp
	@$(CXX) $(SGX_COMMON_CXXFLAGS) $(QVL_VERIFY_INC) -c $< -o $@
	@echo "CXX  <=  $<"

$(QVL_VERIFY_CPP_OBJS): %.o: %.cpp qve_u.h
	@$(CXX) $(SGX_COMMON_CXXFLAGS) $(QVL_VERIFY_INC) -c $< -o $@
	@echo "CXX  <=  $<"

$(QVL_VERIFY_CPP_OBJS_STATIC): %_s.o: %.cpp qve_u.h
	@$(CXX) -DGEN_STATIC $(SGX_COMMON_CXXFLAGS) $(QVL_VERIFY_INC) -c $< -o $@
	@echo "CXX  <=  $<"

$(QVE_LOGIC_CPP_OBJ): $(QVE_LOGIC_CPP_SRC)
	@$(CXX) $(SGX_COMMON_CXXFLAGS) $(QVL_VERIFY_INC) -c $< -o $(QVE_LOGIC_CPP_OBJ)
	@echo "CXX  <=  $<"

$(QVL_CORE_CPP_OBJ): $(QVL_CORE_CPP_SRC)
	@$(CXX) $(SGX_COMMON_CXXFLAGS) $(QVL_VERIFY_INC) -c $< -o $(QVL_CORE_CPP_OBJ)
	@echo "CXX  <=  $<"

$(QVL_TOKEN_CPP_OBJ): $(QVL_TOKEN_CPP_SRC)
	@$(CXX) $(SGX_COMMON_CXXFLAGS) $(QVL_VERIFY_INC) -c $< -o $(QVL_TOKEN_CPP_OBJ)
	@echo "CXX  <=  $<"

$(QVL_UTILS_CPP_OBJ): $(QVL_UTILS_CPP_SRC)
	@$(CXX) $(SGX_COMMON_CXXFLAGS) $(QVL_VERIFY_INC) -c $< -o $(QVL_UTILS_CPP_OBJ)
	@echo "CXX  <=  $<"

$(QVL_TOKEN_UTILS_CPP_OBJ): $(QVL_TOKEN_UTILS_CPP_SRC)
	@$(CXX) $(SGX_COMMON_CXXFLAGS) $(QVL_VERIFY_INC) -c $< -o $(QVL_TOKEN_UTILS_CPP_OBJ)
	@echo "CXX  <=  $<"

$(QVL_LIB_OBJS): %_untrusted.o: %.cpp
	@$(CXX) $(SGX_COMMON_CXXFLAGS) $(QVL_LIB_INC) -c $< -o $@
	@echo "CXX  <=  $<"

$(QVL_PARSER_OBJS): %_untrusted.o: %.cpp
	@$(CXX) $(SGX_COMMON_CXXFLAGS) $(QVL_PARSER_INC) -c $< -o $@
	@echo "CXX  <=  $<"

$(QVL_LIB_NAME): $(QVL_LIB_OBJS)
	@$(AR) rsD $(QVL_LIB_NAME) $(QVL_LIB_OBJS)

$(QVL_PARSER_NAME): $(QVL_PARSER_OBJS)
	@$(AR) rsD $(QVL_PARSER_NAME) $(QVL_PARSER_OBJS)


$(QVL_VERIFY_LIB_NAME_Dynamic): $(QVL_VERIFY_CPP_OBJS) $(QVL_VERIFY_C_OBJS) $(QVE_ALL_OBJS) $(QVL_LIB_NAME) $(QVL_PARSER_NAME) $(QVL_LIB_COMMON_OBJS) qal
	$(CXX) $(SGX_COMMON_CXXFLAGS) $(QVL_VERIFY_CPP_OBJS) $(QVL_VERIFY_C_OBJS) $(QVE_ALL_OBJS) $(QAL_OBJS) $(QVL_LIB_COMMON_OBJS) -L$(SGXSSL_PACKAGE_PATH)/lib64 -l$(SGXSSL_ULIB) -shared -Wl,-soname=$@.$(SGX_MAJOR_VER) $(LDUFLAGS) -o $@
	@ln -sf $(QVL_VERIFY_LIB_NAME_Dynamic) $(QVL_VERIFY_LIB_NAME_Dynamic).1

$(QVL_VERIFY_LIB_NAME_Static): $(QVL_VERIFY_CPP_OBJS_STATIC) $(QVL_VERIFY_C_OBJS) $(QVE_ALL_OBJS) $(QVL_LIB_NAME) $(QVL_PARSER_NAME) $(QVL_LIB_COMMON_OBJS)
	@$(AR) rsD $(QVL_VERIFY_LIB_NAME_Static) $(QVL_VERIFY_CPP_OBJS_STATIC) $(QVL_VERIFY_C_OBJS) $(QVE_ALL_OBJS) $(QVL_LIB_COMMON_OBJS)

.PHONY: qal
qal:
	+$(MAKE) -C $(QAL_APPRAISAL_DIR) $(QAL_Static_Lib_Name)

force_look:
	true

install: $(QVL_VERIFY_LIB_NAME_Dynamic)
	$(CP) $(QVL_VERIFY_LIB_NAME_Dynamic) $(INSTALL_PATH)
	ln -sf $(INSTALL_PATH)/$(QVL_VERIFY_LIB_NAME_Dynamic) $(INSTALL_PATH)/$(QVL_VERIFY_LIB_NAME_Dynamic).1

uninstall:
	rm -f $(INSTALL_PATH)/$(QVL_VERIFY_LIB_NAME_Dynamic) $(INSTALL_PATH)/$(QVL_VERIFY_LIB_NAME_Dynamic).1

.PHONY: clean

clean:
	@$(RM) *_u.* $(QVL_VERIFY_CPP_OBJS) $(QVL_VERIFY_CPP_OBJS_STATIC) $(QVL_VERIFY_C_OBJS) $(QVL_VERIFY_LIB_NAME_Dynamic) $(QVL_VERIFY_LIB_NAME_Static)
	@$(RM) $(addprefix $(BUILD_DIR)/,$(QVL_VERIFY_LIB_NAME_Dynamic) $(QVL_VERIFY_LIB_NAME_Dynamic_Full) $(QVL_VERIFY_LIB_NAME_Dynamic_Major))
	@$(RM) $(QVL_LIB_OBJS) $(QVL_PARSER_OBJS) $(QVL_LIB_COMMON_OBJS)
	@$(RM) $(QVL_LIB_NAME) $(QVL_PARSER_NAME)
	@$(RM) *.1
	@$(RM) $(QVE_ALL_OBJS)
	+@$(MAKE) -C $(QAL_APPRAISAL_DIR) clean
	+$(MAKE) -C ../test       clean
	+$(MAKE) -C ../test/linux clean
	+$(MAKE) -C ../test/root_key_id clean

# Unit tests for ../ (portable sources) and for ./ (the Linux back end); neither
# directory has a Makefile of its own, both are compiled here. Plus the
# header-only ../inc/sgx_dcap_root_key_id.h.
.PHONY: unittests test

unittests:
	+$(MAKE) -C ../test       all
	+$(MAKE) -C ../test/linux all
	+$(MAKE) -C ../test/root_key_id all

test:
	+$(MAKE) -C ../test       test
	+$(MAKE) -C ../test/linux test
	+$(MAKE) -C ../test/root_key_id test

# Objects land next to the sources, in the component directory above this one.
COV_CAPTURE := $(CURDIR)/..

# Last, not first: its `coverage` target would otherwise become the default
# goal ahead of `all`.
include ../../../coverage-report.mk
