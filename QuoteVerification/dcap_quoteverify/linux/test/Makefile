# Copyright(c) 2026 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause

include ../../../buildenv.mk

print-%  : ; @echo $* = $($*)

######## SGX SDK Settings ########
SGX_SDK ?= /opt/intel/sgxsdk

MKFILE_PATH    := .
SRC_PATH       := $(MKFILE_PATH)/..
TEST_PATH      := $(MKFILE_PATH)
EXTERNAL_PATH  := $(MKFILE_PATH)/../../../../external
GTEST_PATH     := $(EXTERNAL_PATH)/gtest/build

BUILD_PATH := $(MKFILE_PATH)/build
DEST_PATH  := $(BUILD_PATH)/release
ifeq ($(DEBUG), 1)
    DEST_PATH := $(BUILD_PATH)/debug
endif

OBJ_PATH       := $(DEST_PATH)/obj
BIN_PATH       := $(DEST_PATH)/bin
OBJ_TEST_PATH  := $(OBJ_PATH)/test
OBJ_SRC_PATH   := $(OBJ_PATH)/qve_parser

SRC_QVE_PARSER := $(SRC_PATH)/qve_parser.cpp
SRC_TEST       := $(wildcard $(TEST_PATH)/*.cpp)

OBJS_TEST := $(patsubst $(TEST_PATH)/%.cpp,$(OBJ_TEST_PATH)/%.o,$(SRC_TEST))
OBJS_SRC  := $(OBJ_SRC_PATH)/$(notdir $(SRC_QVE_PARSER:.cpp=.o))

# Includes needed to compile qve_parser.cpp (which pulls in SGX SDK + DCAP).
INCLUDE := -I$(SRC_PATH) \
           -I$(SRC_PATH)/../inc \
           -I$(MKFILE_PATH)/../../../../QuoteGeneration/quote_wrapper/common/inc \
           -I$(MKFILE_PATH)/../../../../QuoteGeneration/common/inc/internal \
           -I$(MKFILE_PATH)/../../../../QuoteGeneration/common/inc/internal/linux \
           -isystem$(SGX_SDK)/include

TESTS_INCLUDE := -I$(TEST_PATH) -isystem$(GTEST_PATH)/include

LD_GTEST := -L$(GTEST_PATH)/lib -lgtest -lgmock_main -lgmock
LDFLAGS  := -lpthread -ldl

CXX_WARNINGS := -Wall -Wextra -Winit-self -Wpointer-arith -Wreturn-type \
                -Waddress -Wsequence-point -Wformat-security \
                -Wmissing-include-dirs -Wfloat-equal -Wundef -Wshadow \
                -Wcast-align -Wconversion -Wredundant-decls

CXXFLAGS := -std=c++17 -fPIE -fPIC -Wnon-virtual-dtor -fstack-protector \
            -ffunction-sections -fcf-protection $(CXX_WARNINGS)

# Shared gcov/lcov branch-coverage helpers. Provides COVERAGE_CXXFLAGS,
# COVERAGE_LDFLAGS, and the `coverage` target. Toggled by `make COVERAGE=1`.
include $(MKFILE_PATH)/../../../coverage.mk
CXXFLAGS += $(COVERAGE_CXXFLAGS)
LDFLAGS  += $(COVERAGE_LDFLAGS)

.PHONY: all pre-build main-build post-build run-tests ThirdParty clean

all: post-build

pre-build: ThirdParty
	@mkdir -p $(BIN_PATH) $(OBJ_TEST_PATH) $(OBJ_SRC_PATH)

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

# Avoid parallel builds for googletest objects (matches QvE/Test convention).
.NOTPARALLEL: $(OBJS_TEST)

$(BIN_PATH)/UnitTests: $(OBJS_TEST) $(OBJS_SRC)
	$(CXX) $(INCLUDE) $(TESTS_INCLUDE) $(CXXFLAGS) \
	    $(OBJS_TEST) $(OBJS_SRC) $(LD_GTEST) $(LDFLAGS) -o $@
	@echo "$@"

$(OBJ_TEST_PATH)/%.o: $(TEST_PATH)/%.cpp
	$(CXX) -c $(CXXFLAGS) $(TESTS_INCLUDE) $< -o $@
	@echo "$<"

$(OBJ_SRC_PATH)/%.o: $(SRC_PATH)/%.cpp
	@$(CXX) -c $(CXXFLAGS) $(INCLUDE) $< -o $@
	@echo "$<"
