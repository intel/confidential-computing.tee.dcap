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

# rapidjson is pulled in transitively through qcnl_config.h. It ships in the
# QVL submodule under QuoteVerification/.
RAPIDJSON_PATH := $(MKFILE_PATH)/../../../QuoteVerification/QVL/Src/ThirdParty/rapidjson/include/rapidjson

BUILD_PATH := $(MKFILE_PATH)/build
DEST_PATH  := $(BUILD_PATH)/release
ifeq ($(DEBUG), 1)
    DEST_PATH := $(BUILD_PATH)/debug
endif

OBJ_PATH       := $(DEST_PATH)/obj
BIN_PATH       := $(DEST_PATH)/bin
OBJ_TEST_PATH  := $(OBJ_PATH)/test
OBJ_MOCK_PATH  := $(OBJ_PATH)/mock
OBJ_SRC_PATH   := $(OBJ_PATH)/qcnl

SRC_QCNL_UTIL    := $(SRC_PATH)/qcnl_util.cpp
SRC_CERT_SERVICE := $(SRC_PATH)/certification_service.cpp
SRC_CERT_PROV    := $(SRC_PATH)/certification_provider.cpp
SRC_PCCS_RESP    := $(SRC_PATH)/pccs_response_object.cpp
SRC_TEST         := $(wildcard $(TEST_PATH)/*.cpp)
SRC_MOCK         := $(wildcard $(TEST_PATH)/mock/*.cpp)

OBJS_TEST := $(patsubst $(TEST_PATH)/%.cpp,$(OBJ_TEST_PATH)/%.o,$(SRC_TEST))
OBJS_MOCK := $(patsubst $(TEST_PATH)/mock/%.cpp,$(OBJ_MOCK_PATH)/%.o,$(SRC_MOCK))
OBJS_SRC  := $(OBJ_SRC_PATH)/qcnl_util.o \
             $(OBJ_SRC_PATH)/certification_service.o \
             $(OBJ_SRC_PATH)/certification_provider.o \
             $(OBJ_SRC_PATH)/pccs_response_object.o

# Includes needed to compile qcnl_util.cpp (pulls in qcnl_config.h + rapidjson).
INCLUDE := -I$(INC_PATH) \
           -I$(MKFILE_PATH)/../../quote_wrapper/common/inc \
           -I$(MKFILE_PATH)/../../common/inc/internal \
           -I$(MKFILE_PATH)/../../../tools/PCKCertSelection/include \
           -isystem$(SGX_SDK)/include \
           -isystem$(RAPIDJSON_PATH)

TESTS_INCLUDE := -I$(INC_PATH) -I$(TEST_PATH) -isystem$(GTEST_PATH)/include \
                 -isystem$(RAPIDJSON_PATH) \
                 -I$(MKFILE_PATH)/../../quote_wrapper/common/inc \
                 -I$(MKFILE_PATH)/../../common/inc/internal \
                 -I$(MKFILE_PATH)/../../../tools/PCKCertSelection/include \
                 -isystem$(SGX_SDK)/include

LD_GTEST := -L$(GTEST_PATH)/lib -lgtest -lgmock_main -lgmock
# libcrypto is needed for the sha256() helper in qcnl_util.cpp.
LDFLAGS  := -lpthread -ldl -lcrypto

CXX_WARNINGS := -Wall -Wextra -Winit-self -Wpointer-arith -Wreturn-type \
                -Waddress -Wsequence-point -Wformat-security \
                -Wmissing-include-dirs -Wfloat-equal -Wundef -Wshadow \
                -Wcast-align -Wredundant-decls

CXXFLAGS := -std=c++17 -fPIE -fPIC -Wnon-virtual-dtor -fstack-protector \
            -ffunction-sections -fcf-protection $(CXX_WARNINGS)

# Shared gcov/lcov branch-coverage helpers. Provides COVERAGE_CXXFLAGS,
# COVERAGE_LDFLAGS, and the `coverage` target. Toggled by `make COVERAGE=1`.
include $(MKFILE_PATH)/../../../QuoteVerification/coverage.mk
CXXFLAGS += $(COVERAGE_CXXFLAGS)
LDFLAGS  += $(COVERAGE_LDFLAGS)

.PHONY: all pre-build main-build post-build run-tests ThirdParty clean

# Skip with a warning if the QVL submodule (which ships rapidjson) is missing,
# so the top-level harness keeps going instead of failing the whole `make test`
# / `make coverage` run.
ifeq ($(wildcard $(RAPIDJSON_PATH)/rapidjson.h),)
# The root harness drives this tree via `post-build` (and `clean` + `post-build`
# for coverage), so those targets must exist even when we skip.
all post-build:
	@echo "qcnl/test: skipping (QVL submodule not initialized; rapidjson missing)"
coverage:
	@echo "qcnl/test: skipping coverage (QVL submodule not initialized)"
clean:
	@:
else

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

# Avoid parallel builds for googletest objects (matches QvE/Test convention).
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

endif  # QVL submodule guard
