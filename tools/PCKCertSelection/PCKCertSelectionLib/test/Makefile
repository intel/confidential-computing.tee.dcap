# Copyright(c) 2026 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause

include ../../../../QuoteVerification/buildenv.mk

print-%  : ; @echo $* = $($*)

MKFILE_PATH    := .
SRC_PATH       := $(MKFILE_PATH)/..
INC_PATH       := $(MKFILE_PATH)/../../include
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
OBJ_SRC_PATH   := $(OBJ_PATH)/src

SRC_TEST   := $(wildcard $(TEST_PATH)/*.cpp)
OBJS_TEST  := $(patsubst $(TEST_PATH)/%.cpp,$(OBJ_TEST_PATH)/%.o,$(SRC_TEST))

OBJS_SRC := $(OBJ_SRC_PATH)/config_selector.o \
            $(OBJ_SRC_PATH)/pck_cert_selection.o \
            $(OBJ_SRC_PATH)/pck_sorter.o \
            $(OBJ_SRC_PATH)/tcb_manager.o

INCLUDE := -I$(SRC_PATH) -I$(INC_PATH)
TESTS_INCLUDE := -I$(TEST_PATH) -I$(SRC_PATH) -I$(INC_PATH) \
                 -isystem$(GTEST_PATH)/include

LD_GTEST := -L$(GTEST_PATH)/lib -lgtest -lgmock_main -lgmock
LDFLAGS  := -lpthread

CXX_WARNINGS := -Wall -Wextra -Winit-self -Wpointer-arith -Wreturn-type \
                -Waddress -Wsequence-point -Wformat-security \
                -Wmissing-include-dirs -Wundef -Wshadow

CXXFLAGS := -std=c++17 -fPIE -fPIC -Wnon-virtual-dtor -fstack-protector \
            -ffunction-sections -fcf-protection $(CXX_WARNINGS)

# Shared gcov/lcov branch-coverage helpers.
include $(MKFILE_PATH)/../../../../QuoteVerification/coverage.mk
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

.NOTPARALLEL: $(OBJS_TEST)

$(BIN_PATH)/UnitTests: $(OBJS_TEST) $(OBJS_SRC)
	$(CXX) $(CXXFLAGS) $(OBJS_TEST) $(OBJS_SRC) $(LD_GTEST) $(LDFLAGS) -o $@
	@echo "$@"

$(OBJ_TEST_PATH)/%.o: $(TEST_PATH)/%.cpp | pre-build
	$(CXX) -c $(CXXFLAGS) $(TESTS_INCLUDE) $< -o $@
	@echo "$<"

$(OBJ_SRC_PATH)/%.o: $(SRC_PATH)/%.cpp | pre-build
	$(CXX) -c $(CXXFLAGS) $(INCLUDE) $< -o $@
	@echo "$<"
