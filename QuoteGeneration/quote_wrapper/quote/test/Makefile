# Copyright(c) 2026 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause

include ../../../../QuoteVerification/buildenv.mk

print-%  : ; @echo $* = $($*)

######## SGX SDK Settings ########
SGX_SDK ?= /opt/intel/sgxsdk
SGX_EDGER8R ?= $(SGX_SDK)/bin/x64/sgx_edger8r

MKFILE_PATH    := .
SRC_PATH       := $(MKFILE_PATH)/..
INC_PATH       := $(SRC_PATH)/inc
TEST_PATH      := $(MKFILE_PATH)
EXTERNAL_PATH  := $(MKFILE_PATH)/../../../../external
GTEST_PATH     := $(EXTERNAL_PATH)/gtest/build
COMMON_INC     := $(MKFILE_PATH)/../../common/inc
COMMON_INT_INC := $(MKFILE_PATH)/../../../common/inc/internal
COMMON_INT_LX  := $(COMMON_INT_INC)/linux
COMMON_SRC     := $(MKFILE_PATH)/../../../common/src
QE3_EDL_DIR    := $(MKFILE_PATH)/../../../../ae/qe3
ID_EDL_DIR     := $(MKFILE_PATH)/../../../../ae/id_enclave

BUILD_PATH := $(MKFILE_PATH)/build
DEST_PATH  := $(BUILD_PATH)/release
ifeq ($(DEBUG), 1)
    DEST_PATH := $(BUILD_PATH)/debug
endif

OBJ_PATH       := $(DEST_PATH)/obj
BIN_PATH       := $(DEST_PATH)/bin
GEN_PATH       := $(BUILD_PATH)/gen
OBJ_TEST_PATH  := $(OBJ_PATH)/test
OBJ_MOCK_PATH  := $(OBJ_PATH)/mock
OBJ_SRC_PATH   := $(OBJ_PATH)/quote
OBJ_GEN_PATH   := $(OBJ_PATH)/gen
OBJ_COMMON_PATH := $(OBJ_PATH)/common

SRC_TEST   := $(wildcard $(TEST_PATH)/*.cpp)
SRC_MOCK   := $(wildcard $(TEST_PATH)/mock/*.cpp)
OBJS_TEST  := $(patsubst $(TEST_PATH)/%.cpp,$(OBJ_TEST_PATH)/%.o,$(SRC_TEST))
OBJS_MOCK  := $(patsubst $(TEST_PATH)/mock/%.cpp,$(OBJ_MOCK_PATH)/%.o,$(SRC_MOCK))

OBJS_SRC := $(OBJ_SRC_PATH)/qe_logic.o \
            $(OBJ_SRC_PATH)/sgx_ql_core_wrapper.o

# Edger8r-generated untrusted thunks (placed under build/gen so the lcov
# `*/test/*` filter strips them from coverage; they're SDK boilerplate).
GEN_C    := $(GEN_PATH)/qe3_u.c $(GEN_PATH)/id_enclave_u.c
OBJS_GEN := $(OBJ_GEN_PATH)/qe3_u.o $(OBJ_GEN_PATH)/id_enclave_u.o

# Common helpers needed by qe_logic (thread/trace primitives) -- pull from
# QuoteGeneration/common/src so we don't have to stub them.
OBJS_COMMON := $(OBJ_COMMON_PATH)/se_thread.o \
               $(OBJ_COMMON_PATH)/se_trace.o

INCLUDE := -I$(INC_PATH) \
           -I$(SRC_PATH) \
           -I$(COMMON_INC) \
           -I$(COMMON_INT_INC) \
           -I$(COMMON_INT_LX) \
           -I$(QE3_EDL_DIR) \
           -I$(GEN_PATH) \
           -isystem$(SGX_SDK)/include

TESTS_INCLUDE := -I$(TEST_PATH) \
                 -I$(SRC_PATH) \
                 -I$(INC_PATH) \
                 -I$(COMMON_INC) \
                 -I$(COMMON_INT_INC) \
                 -I$(GEN_PATH) \
                 -isystem$(SGX_SDK)/include \
                 -isystem$(GTEST_PATH)/include

LD_GTEST := -L$(GTEST_PATH)/lib -lgtest -lgmock_main -lgmock
LDFLAGS  := -L$(SGX_SDK)/lib64 -Wl,-rpath,$(SGX_SDK)/lib64 \
            -lsgx_urts -lpthread -ldl

CXX_WARNINGS := -Wall -Wextra -Winit-self -Wpointer-arith -Wreturn-type \
                -Waddress -Wsequence-point -Wformat-security \
                -Wmissing-include-dirs -Wfloat-equal -Wundef -Wshadow \
                -Wcast-align -Wredundant-decls

CXXFLAGS := -std=c++17 -fPIE -fPIC -Wnon-virtual-dtor -fstack-protector \
            -ffunction-sections -fcf-protection $(CXX_WARNINGS) \
            -DDISABLE_TRACE

CFLAGS := -fPIE -fPIC -fstack-protector -ffunction-sections -fcf-protection \
          -Wno-attributes

# Shared gcov/lcov branch-coverage helpers.
include $(MKFILE_PATH)/../../../../QuoteVerification/coverage.mk
CXXFLAGS += $(COVERAGE_CXXFLAGS)
CFLAGS   += $(filter-out -fno-default-inline,$(COVERAGE_CXXFLAGS))
LDFLAGS  += $(COVERAGE_LDFLAGS)

.PHONY: all pre-build main-build post-build run-tests ThirdParty clean

all: post-build

pre-build: ThirdParty
	@mkdir -p $(BIN_PATH) $(OBJ_TEST_PATH) $(OBJ_MOCK_PATH) $(OBJ_SRC_PATH) \
	          $(OBJ_GEN_PATH) $(OBJ_COMMON_PATH) $(GEN_PATH)

main-build: pre-build $(GEN_C)
	@echo "Main build"
	$(MAKE) $(BIN_PATH)/UnitTests

post-build: main-build run-tests

run-tests: $(BIN_PATH)/UnitTests
	@echo "Running unit tests..."
	@$(BIN_PATH)/UnitTests --gtest_output=xml:$(BIN_PATH)/report.xml

ThirdParty:
	+$(MAKE) -C $(EXTERNAL_PATH)

clean:
	rm -rf $(BUILD_PATH)

.NOTPARALLEL: $(OBJS_TEST) $(OBJS_MOCK)

# --- Edger8r generation ---------------------------------------------------
$(GEN_PATH)/qe3_u.c $(GEN_PATH)/qe3_u.h: $(QE3_EDL_DIR)/qe3.edl | pre-build
	cd $(GEN_PATH) && $(SGX_EDGER8R) --untrusted $(abspath $(QE3_EDL_DIR)/qe3.edl) \
	    --search-path $(abspath $(QE3_EDL_DIR)) --search-path $(SGX_SDK)/include

$(GEN_PATH)/id_enclave_u.c $(GEN_PATH)/id_enclave_u.h: $(ID_EDL_DIR)/id_enclave.edl | pre-build
	cd $(GEN_PATH) && $(SGX_EDGER8R) --untrusted $(abspath $(ID_EDL_DIR)/id_enclave.edl) \
	    --search-path $(abspath $(ID_EDL_DIR)) --search-path $(SGX_SDK)/include

# --- Link -----------------------------------------------------------------
$(BIN_PATH)/UnitTests: $(OBJS_TEST) $(OBJS_MOCK) $(OBJS_SRC) $(OBJS_GEN) $(OBJS_COMMON)
	$(CXX) $(CXXFLAGS) $(OBJS_TEST) $(OBJS_MOCK) $(OBJS_SRC) $(OBJS_GEN) \
	    $(OBJS_COMMON) $(LD_GTEST) $(LDFLAGS) -o $@
	@echo "$@"

# --- Compile --------------------------------------------------------------
$(OBJ_TEST_PATH)/%.o: $(TEST_PATH)/%.cpp | pre-build $(GEN_C)
	$(CXX) -c $(CXXFLAGS) $(TESTS_INCLUDE) $< -o $@
	@echo "$<"

$(OBJ_MOCK_PATH)/%.o: $(TEST_PATH)/mock/%.cpp | pre-build
	$(CXX) -c $(CXXFLAGS) $(TESTS_INCLUDE) $< -o $@
	@echo "$<"

$(OBJ_SRC_PATH)/%.o: $(SRC_PATH)/%.cpp | pre-build $(GEN_C)
	$(CXX) -c $(CXXFLAGS) $(INCLUDE) $< -o $@
	@echo "$<"

$(OBJ_GEN_PATH)/%.o: $(GEN_PATH)/%.c | pre-build $(GEN_C)
	$(CC) -c $(CFLAGS) $(INCLUDE) $< -o $@
	@echo "$<"

$(OBJ_COMMON_PATH)/%.o: $(COMMON_SRC)/%.c | pre-build
	$(CC) -c $(CFLAGS) -I$(COMMON_INT_INC) -I$(COMMON_INT_LX) $< -o $@
	@echo "$<"
