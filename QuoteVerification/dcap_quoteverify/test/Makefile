# Copyright(c) 2026 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause

include ../../buildenv.mk

print-%  : ; @echo $* = $($*)

######## SGX SDK Settings ########
SGX_SDK     ?= /opt/intel/sgxsdk
SGX_EDGER8R ?= $(SGX_SDK)/bin/x64/sgx_edger8r

MKFILE_PATH    := .
SRC_PATH       := $(MKFILE_PATH)/..
LINUX_PATH     := $(SRC_PATH)/linux
INC_PATH       := $(SRC_PATH)/inc
TEST_PATH      := $(MKFILE_PATH)
MOCK_PATH      := $(TEST_PATH)/mock
EXTERNAL_PATH  := $(MKFILE_PATH)/../../../external
GTEST_PATH     := $(EXTERNAL_PATH)/gtest/build

# QvE EDL source -- we generate qve_u.h locally so tee_qv_class.cpp and
# sgx_dcap_quoteverify.cpp can #include "linux/qve_u.h" without depending
# on a prior prod build under ../linux/.
QVE_EDL_DIR := $(MKFILE_PATH)/../../../ae/QvE/qve
QVE_EDL     := $(QVE_EDL_DIR)/qve.edl

BUILD_PATH := $(MKFILE_PATH)/build
GEN_PATH   := $(BUILD_PATH)/gen/linux
QVE_U_H    := $(GEN_PATH)/qve_u.h
DEST_PATH  := $(BUILD_PATH)/release
ifeq ($(DEBUG), 1)
    DEST_PATH := $(BUILD_PATH)/debug
endif

OBJ_PATH       := $(DEST_PATH)/obj
BIN_PATH       := $(DEST_PATH)/bin
OBJ_TEST_PATH  := $(OBJ_PATH)/test
OBJ_MOCK_PATH  := $(OBJ_PATH)/mock
OBJ_SRC_PATH   := $(OBJ_PATH)/dcap_quoteverify

# Production sources under test.
SRC_CONFIG        := $(LINUX_PATH)/config.cpp
SRC_URTS_WRAPPER  := $(SRC_PATH)/sgx_urts_wrapper.cpp
SRC_PCS_COM       := $(SRC_PATH)/sgx_dcap_pcs_com.cpp
SRC_QUOTEVERIFY   := $(SRC_PATH)/sgx_dcap_quoteverify.cpp
SRC_TEE_QV_CLASS  := $(SRC_PATH)/tee_qv_class.cpp
SRC_PROD          := $(SRC_CONFIG) $(SRC_URTS_WRAPPER) $(SRC_PCS_COM) \
                     $(SRC_QUOTEVERIFY) $(SRC_TEE_QV_CLASS)

SRC_TEST := $(wildcard $(TEST_PATH)/*.cpp)
SRC_MOCK := $(wildcard $(MOCK_PATH)/*.cpp)

OBJS_TEST := $(patsubst $(TEST_PATH)/%.cpp,$(OBJ_TEST_PATH)/%.o,$(SRC_TEST))
OBJS_MOCK := $(patsubst $(MOCK_PATH)/%.cpp,$(OBJ_MOCK_PATH)/%.o,$(SRC_MOCK))

# Each production .cpp is built with its own naming to avoid collisions (e.g.
# two "config.o" between linux/config.cpp and any other config.cpp downstream).
OBJ_CONFIG       := $(OBJ_SRC_PATH)/linux_config.o
OBJ_URTS_WRAPPER := $(OBJ_SRC_PATH)/sgx_urts_wrapper.o
OBJ_PCS_COM      := $(OBJ_SRC_PATH)/sgx_dcap_pcs_com.o
OBJ_QUOTEVERIFY  := $(OBJ_SRC_PATH)/sgx_dcap_quoteverify.o
OBJ_TEE_QV_CLASS := $(OBJ_SRC_PATH)/tee_qv_class.o
OBJS_SRC := $(OBJ_CONFIG) $(OBJ_URTS_WRAPPER) $(OBJ_PCS_COM) \
            $(OBJ_QUOTEVERIFY) $(OBJ_TEE_QV_CLASS)

INCLUDE := -I$(INC_PATH) \
           -I$(SRC_PATH) \
           -I$(LINUX_PATH) \
           -I$(MKFILE_PATH)/../../appraisal/qal \
           -I$(QVE_EDL_DIR) \
           -I$(BUILD_PATH)/gen \
           -I$(MKFILE_PATH)/../../../ae/QvE/Include \
           -I$(MKFILE_PATH)/../../../QuoteGeneration/qpl/inc \
           -I$(MKFILE_PATH)/../../../QuoteGeneration/common/inc/internal \
           -I$(MKFILE_PATH)/../../../QuoteGeneration/common/inc/internal/linux \
           -I$(MKFILE_PATH)/../../../QuoteGeneration/quote_wrapper/common/inc \
           -isystem$(SGX_SDK)/include

TESTS_INCLUDE := $(INCLUDE) -I$(TEST_PATH) -isystem$(GTEST_PATH)/include

LD_GTEST := -L$(GTEST_PATH)/lib -lgtest -lgmock_main -lgmock
LDFLAGS  := -lpthread -Wl,--wrap=sgx_dcap_load_qpl

CXX_WARNINGS := -Wall -Wextra -Winit-self -Wpointer-arith -Wreturn-type \
                -Waddress -Wsequence-point -Wformat-security \
                -Wmissing-include-dirs -Wfloat-equal -Wundef -Wshadow \
                -Wcast-align -Wredundant-decls

CXXFLAGS := -std=c++17 -fPIE -fPIC -Wnon-virtual-dtor -fstack-protector \
            -ffunction-sections -fcf-protection $(CXX_WARNINGS) \
            -USGX_TRUSTED -UGEN_STATIC

# Shared gcov/lcov helpers.
include $(MKFILE_PATH)/../../coverage.mk
CXXFLAGS += $(COVERAGE_CXXFLAGS)
LDFLAGS  += $(COVERAGE_LDFLAGS)

.PHONY: all pre-build main-build post-build run-tests ThirdParty clean

all: post-build

pre-build: ThirdParty
	@mkdir -p $(BIN_PATH) $(OBJ_TEST_PATH) $(OBJ_MOCK_PATH) $(OBJ_SRC_PATH) $(GEN_PATH)

main-build: pre-build $(QVE_U_H)
	@echo "Main build"
	$(MAKE) $(BIN_PATH)/UnitTests

# Generate qve_u.h from qve.edl into $(GEN_PATH) so prod sources that
# include "linux/qve_u.h" find it via -I$(BUILD_PATH)/gen.
# qve.edl imports sgx_tsgxssl.edl, so the sgxssl package must be prepared
# first (run ../../prepare_sgxssl.sh). Mirrors the search-path list used
# by the prod ../linux/Makefile rule.
SGXSSL_PACKAGE_PATH ?= $(MKFILE_PATH)/../../sgxssl/Linux/package
SGXSSL_INC_PATHS    := $(SGXSSL_PACKAGE_PATH)/include \
                       $(SGXSSL_PACKAGE_PATH)/include/nofilefunc

$(QVE_U_H): $(QVE_EDL) | pre-build
	@cd $(GEN_PATH) && $(SGX_EDGER8R) --untrusted --header-only \
	    $(abspath $(QVE_EDL)) \
	    --search-path $(abspath $(QVE_EDL_DIR)) \
	    --search-path $(SGX_SDK)/include \
	    $(addprefix --search-path ,$(SGXSSL_INC_PATHS))
	@echo "GEN  =>  $@"

post-build: main-build run-tests

run-tests: $(BIN_PATH)/UnitTests
	@echo "Running unit tests..."
	@$(BIN_PATH)/UnitTests --gtest_output=xml:$(BIN_PATH)/report.xml

ThirdParty:
	+$(MAKE) -C $(EXTERNAL_PATH)

clean:
	rm -rf $(BUILD_PATH)

.NOTPARALLEL: $(OBJS_TEST) $(OBJS_MOCK)

$(BIN_PATH)/UnitTests: $(OBJS_TEST) $(OBJS_MOCK) $(OBJS_SRC)
	$(CXX) $(TESTS_INCLUDE) $(CXXFLAGS) \
	    $(OBJS_TEST) $(OBJS_MOCK) $(OBJS_SRC) $(LD_GTEST) $(LDFLAGS) -o $@
	@echo "$@"

$(OBJ_TEST_PATH)/%.o: $(TEST_PATH)/%.cpp
	$(CXX) -c $(CXXFLAGS) $(TESTS_INCLUDE) $< -o $@
	@echo "$<"

$(OBJ_MOCK_PATH)/%.o: $(MOCK_PATH)/%.cpp
	$(CXX) -c $(CXXFLAGS) $(TESTS_INCLUDE) $< -o $@
	@echo "$<"

$(OBJ_CONFIG): $(SRC_CONFIG)
	$(CXX) -c $(CXXFLAGS) $(INCLUDE) $< -o $@
	@echo "$<"

$(OBJ_URTS_WRAPPER): $(SRC_URTS_WRAPPER)
	$(CXX) -c $(CXXFLAGS) $(INCLUDE) $< -o $@
	@echo "$<"

$(OBJ_PCS_COM): $(SRC_PCS_COM)
	$(CXX) -c $(CXXFLAGS) $(INCLUDE) $< -o $@
	@echo "$<"

$(OBJ_QUOTEVERIFY): $(SRC_QUOTEVERIFY) $(QVE_U_H)
	$(CXX) -c $(CXXFLAGS) $(INCLUDE) $< -o $@
	@echo "$<"

$(OBJ_TEE_QV_CLASS): $(SRC_TEE_QV_CLASS) $(QVE_U_H)
	$(CXX) -c $(CXXFLAGS) $(INCLUDE) $< -o $@
	@echo "$<"
