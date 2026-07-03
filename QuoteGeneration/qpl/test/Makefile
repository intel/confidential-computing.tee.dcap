# Copyright(c) 2026 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause

include ../../../QuoteVerification/buildenv.mk

print-%  : ; @echo $* = $($*)

######## SGX SDK Settings ########
SGX_SDK ?= /opt/intel/sgxsdk

MKFILE_PATH    := .
SRC_PATH       := $(MKFILE_PATH)/..
INC_PATH       := $(SRC_PATH)/inc
TEST_PATH      := $(MKFILE_PATH)
EXTERNAL_PATH  := $(MKFILE_PATH)/../../../external
GTEST_PATH     := $(EXTERNAL_PATH)/gtest/build

BUILD_PATH := $(MKFILE_PATH)/build
DEST_PATH  := $(BUILD_PATH)/release
ifeq ($(DEBUG), 1)
    DEST_PATH := $(BUILD_PATH)/debug
endif

OBJ_PATH       := $(DEST_PATH)/obj
BIN_PATH       := $(DEST_PATH)/bin
OBJ_TEST_PATH  := $(OBJ_PATH)/test
OBJ_MOCK_PATH  := $(OBJ_PATH)/mock
OBJ_SRC_PATH   := $(OBJ_PATH)/qpl

SRC_BASE64 := $(SRC_PATH)/sgx_base64.cpp
SRC_TEST   := $(wildcard $(TEST_PATH)/*.cpp)
SRC_MOCK   := $(wildcard $(TEST_PATH)/mock/*.cpp)

OBJS_TEST := $(patsubst $(TEST_PATH)/%.cpp,$(OBJ_TEST_PATH)/%.o,$(SRC_TEST))
OBJS_MOCK := $(patsubst $(TEST_PATH)/mock/%.cpp,$(OBJ_MOCK_PATH)/%.o,$(SRC_MOCK))
OBJS_SRC  := $(OBJ_SRC_PATH)/$(notdir $(SRC_BASE64:.cpp=.o))

INCLUDE := -I$(INC_PATH)

TESTS_INCLUDE := -I$(INC_PATH) -I$(TEST_PATH) -isystem$(GTEST_PATH)/include

LD_GTEST := -L$(GTEST_PATH)/lib -lgtest -lgmock_main -lgmock
LDFLAGS  := -lpthread -ldl -lcrypto \
            -Wl,--wrap=calloc -Wl,--wrap=EVP_EncodeBlock

CXX_WARNINGS := -Wall -Wextra -Winit-self -Wpointer-arith -Wreturn-type \
                -Waddress -Wsequence-point -Wformat-security \
                -Wmissing-include-dirs -Wfloat-equal -Wundef -Wshadow \
                -Wcast-align -Wconversion -Wredundant-decls

CXXFLAGS := -std=c++17 -fPIE -fPIC -Wnon-virtual-dtor -fstack-protector \
            -ffunction-sections -fcf-protection $(CXX_WARNINGS)

include $(MKFILE_PATH)/../../../QuoteVerification/coverage.mk
CXXFLAGS += $(COVERAGE_CXXFLAGS)
LDFLAGS  += $(COVERAGE_LDFLAGS)

.PHONY: all pre-build main-build post-build run-tests ThirdParty clean

all: post-build

pre-build: ThirdParty
	@mkdir -p $(BIN_PATH) $(OBJ_TEST_PATH) $(OBJ_MOCK_PATH) $(OBJ_SRC_PATH)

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

$(BIN_PATH)/UnitTests: $(OBJS_TEST) $(OBJS_MOCK) $(OBJS_SRC)
	$(CXX) $(INCLUDE) $(TESTS_INCLUDE) $(CXXFLAGS) \
	    $(OBJS_TEST) $(OBJS_MOCK) $(OBJS_SRC) $(LD_GTEST) $(LDFLAGS) -o $@
	@echo "$@"

$(OBJ_TEST_PATH)/%.o: $(TEST_PATH)/%.cpp
	$(CXX) -c $(CXXFLAGS) $(TESTS_INCLUDE) $< -o $@
	@echo "$<"

$(OBJ_MOCK_PATH)/%.o: $(TEST_PATH)/mock/%.cpp
	$(CXX) -c $(CXXFLAGS) $(TESTS_INCLUDE) $< -o $@
	@echo "$<"

$(OBJ_SRC_PATH)/%.o: $(SRC_PATH)/%.cpp
	@$(CXX) -c $(CXXFLAGS) $(INCLUDE) $< -o $@
	@echo "$<"
