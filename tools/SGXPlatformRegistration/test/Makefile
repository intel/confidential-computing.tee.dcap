# Copyright(c) 2026 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause

include ../../../QuoteVerification/buildenv.mk

print-%  : ; @echo $* = $($*)

######## SGX SDK Settings ########
SGX_SDK ?= /opt/intel/sgxsdk

MKFILE_PATH    := .
TOOL_PATH      := $(MKFILE_PATH)/..
SRC_PATH       := $(TOOL_PATH)/src
INC_PATH       := $(TOOL_PATH)/include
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
OBJ_SRC_PATH   := $(OBJ_PATH)/mpa

SRC_MPUEFI      := $(SRC_PATH)/uefi/src/MPUefi.cpp
SRC_FSUEFI      := $(SRC_PATH)/uefi/src/FSUefi.cpp
SRC_UEFI_LOGGER := $(SRC_PATH)/uefi/src/uefi_logger.cpp
SRC_LOGGER      := $(SRC_PATH)/common/src/logger.cpp

SRC_TEST := $(wildcard $(TEST_PATH)/*.cpp)

OBJS_TEST := $(patsubst $(TEST_PATH)/%.cpp,$(OBJ_TEST_PATH)/%.o,$(SRC_TEST))
OBJS_SRC  := $(OBJ_SRC_PATH)/MPUefi.o \
             $(OBJ_SRC_PATH)/FSUefi.o \
             $(OBJ_SRC_PATH)/uefi_logger.o \
             $(OBJ_SRC_PATH)/logger.o

INCLUDE := -I$(INC_PATH) \
           -I$(INC_PATH)/c_wrapper \
           -I$(SRC_PATH)/uefi/inc \
           -I$(SRC_PATH)/common/inc \
           -I$(SRC_PATH)/management/inc \
           -I$(MKFILE_PATH)/../../../QuoteGeneration/common/inc/internal \
           -isystem$(SGX_SDK)/include

TESTS_INCLUDE := $(INCLUDE) -I$(TEST_PATH) -I$(TEST_PATH)/mocks \
                 -isystem$(GTEST_PATH)/include

LD_GTEST := -L$(GTEST_PATH)/lib -lgtest -lgmock_main -lgmock
LDFLAGS  := -lpthread

# Match parent Makefile conventions; omit -Wconversion because MPUefi.cpp
# has known narrowing conversions in its UEFI binary parsing.
CXX_WARNINGS := -Wall -Wextra -Winit-self -Wpointer-arith -Wreturn-type \
                -Waddress -Wsequence-point -Wformat-security \
                -Wmissing-include-dirs -Wundef -Wcast-align -Wredundant-decls

CXXFLAGS := -std=c++17 -fPIE -fPIC -Wnon-virtual-dtor -fstack-protector \
            -ffunction-sections -fcf-protection \
            -DMP_VERIFY_INTERNAL_DATA_STRUCT_WRITE=0 $(CXX_WARNINGS)

include $(MKFILE_PATH)/../../../QuoteVerification/coverage.mk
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
	$(CXX) $(TESTS_INCLUDE) $(CXXFLAGS) \
	    $(OBJS_TEST) $(OBJS_SRC) $(LD_GTEST) $(LDFLAGS) -o $@
	@echo "$@"

$(OBJ_TEST_PATH)/%.o: $(TEST_PATH)/%.cpp
	$(CXX) -c $(CXXFLAGS) $(TESTS_INCLUDE) $< -o $@
	@echo "$<"

$(OBJ_SRC_PATH)/MPUefi.o: $(SRC_MPUEFI)
	$(CXX) -c $(CXXFLAGS) $(INCLUDE) $< -o $@
	@echo "$<"

$(OBJ_SRC_PATH)/FSUefi.o: $(SRC_FSUEFI)
	$(CXX) -c $(CXXFLAGS) $(INCLUDE) $< -o $@
	@echo "$<"

$(OBJ_SRC_PATH)/uefi_logger.o: $(SRC_UEFI_LOGGER)
	$(CXX) -c $(CXXFLAGS) $(INCLUDE) $< -o $@
	@echo "$<"

$(OBJ_SRC_PATH)/logger.o: $(SRC_LOGGER)
	$(CXX) -c $(CXXFLAGS) $(INCLUDE) $< -o $@
	@echo "$<"
