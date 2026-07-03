# Copyright(c) 2026 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause

include ../../../../QuoteVerification/buildenv.mk

print-%  : ; @echo $* = $($*)

SGX_SDK ?= /opt/intel/sgxsdk

MKFILE_PATH    := .
SRC_PATH       := $(MKFILE_PATH)/..
TEST_PATH      := $(MKFILE_PATH)
EXTERNAL_PATH  := $(MKFILE_PATH)/../../../../external
GTEST_PATH     := $(EXTERNAL_PATH)/gtest/build
COMMON_INT_INC := $(MKFILE_PATH)/../../../../QuoteGeneration/common/inc/internal
COMMON_INT_LX  := $(COMMON_INT_INC)/linux
COMMON_SRC     := $(MKFILE_PATH)/../../../../QuoteGeneration/common/src
APPRAISAL_COMMON := $(MKFILE_PATH)/../../common
DCAP_QV_INC    := $(MKFILE_PATH)/../../../dcap_quoteverify/inc

BUILD_PATH := $(MKFILE_PATH)/build
DEST_PATH  := $(BUILD_PATH)/release
ifeq ($(DEBUG), 1)
    DEST_PATH := $(BUILD_PATH)/debug
endif

OBJ_PATH       := $(DEST_PATH)/obj
BIN_PATH       := $(DEST_PATH)/bin
OBJ_TEST_PATH  := $(OBJ_PATH)/test
OBJ_MOCK_PATH  := $(OBJ_PATH)/mock
OBJ_SRC_PATH   := $(OBJ_PATH)/qal
OBJ_COMMON_PATH := $(OBJ_PATH)/common

SRC_TEST   := $(wildcard $(TEST_PATH)/*.cpp)
SRC_MOCK   := $(wildcard $(TEST_PATH)/mock/*.cpp)
OBJS_TEST  := $(patsubst $(TEST_PATH)/%.cpp,$(OBJ_TEST_PATH)/%.o,$(SRC_TEST))
OBJS_MOCK  := $(patsubst $(TEST_PATH)/mock/%.cpp,$(OBJ_MOCK_PATH)/%.o,$(SRC_MOCK))

OBJS_SRC := $(OBJ_SRC_PATH)/appraisal.o
OBJS_COMMON := $(OBJ_COMMON_PATH)/se_thread.o $(OBJ_COMMON_PATH)/se_trace.o

INCLUDE := -I$(SRC_PATH) -I$(APPRAISAL_COMMON) -I$(DCAP_QV_INC) \
           -I$(TEST_PATH)/mock/wasm_stub \
           -I$(COMMON_INT_INC) -I$(COMMON_INT_LX) \
           -isystem$(SGX_SDK)/include

TESTS_INCLUDE := -I$(TEST_PATH) -I$(SRC_PATH) -I$(APPRAISAL_COMMON) \
                 -I$(DCAP_QV_INC) -I$(TEST_PATH)/mock/wasm_stub \
                 -I$(COMMON_INT_INC) \
                 -isystem$(SGX_SDK)/include \
                 -isystem$(GTEST_PATH)/include

LD_GTEST := -L$(GTEST_PATH)/lib -lgtest -lgmock_main -lgmock
LDFLAGS  := -lpthread -ldl

CXX_WARNINGS := -Wall -Wextra -Winit-self -Wpointer-arith -Wreturn-type \
                -Waddress -Wsequence-point -Wformat-security \
                -Wmissing-include-dirs -Wundef -Wshadow

CXXFLAGS := -std=c++17 -fPIE -fPIC -Wnon-virtual-dtor -fstack-protector \
            -ffunction-sections -fcf-protection $(CXX_WARNINGS) \
            -DDISABLE_TRACE
CFLAGS   := -fPIE -fPIC -fstack-protector -ffunction-sections -fcf-protection \
            -Wno-attributes

include $(MKFILE_PATH)/../../../../QuoteVerification/coverage.mk
CXXFLAGS += $(COVERAGE_CXXFLAGS)
# -fno-default-inline is a C++-only flag; filter it out for the C compiler.
CFLAGS   += $(filter-out -fno-default-inline,$(COVERAGE_CXXFLAGS))
LDFLAGS  += $(COVERAGE_LDFLAGS)

.PHONY: all pre-build main-build post-build run-tests ThirdParty clean

all: post-build

pre-build: ThirdParty
	@mkdir -p $(BIN_PATH) $(OBJ_TEST_PATH) $(OBJ_MOCK_PATH) $(OBJ_SRC_PATH) \
	          $(OBJ_COMMON_PATH)

main-build: pre-build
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

$(BIN_PATH)/UnitTests: $(OBJS_TEST) $(OBJS_MOCK) $(OBJS_SRC) $(OBJS_COMMON)
	$(CXX) $(CXXFLAGS) $(OBJS_TEST) $(OBJS_MOCK) $(OBJS_SRC) $(OBJS_COMMON) \
	    $(LD_GTEST) $(LDFLAGS) -o $@
	@echo "$@"

$(OBJ_TEST_PATH)/%.o: $(TEST_PATH)/%.cpp | pre-build
	$(CXX) -c $(CXXFLAGS) $(TESTS_INCLUDE) $< -o $@
	@echo "$<"

$(OBJ_MOCK_PATH)/%.o: $(TEST_PATH)/mock/%.cpp | pre-build
	$(CXX) -c $(CXXFLAGS) $(TESTS_INCLUDE) $< -o $@
	@echo "$<"

$(OBJ_SRC_PATH)/%.o: $(SRC_PATH)/%.cpp | pre-build
	$(CXX) -c $(CXXFLAGS) $(INCLUDE) $< -o $@
	@echo "$<"

$(OBJ_COMMON_PATH)/%.o: $(COMMON_SRC)/%.c | pre-build
	$(CC) -c $(CFLAGS) -I$(COMMON_INT_INC) -I$(COMMON_INT_LX) $< -o $@
	@echo "$<"
