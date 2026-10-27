# Copyright(c) 2026 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause

SGX_SDK     ?= /opt/intel/sgxsdk
SGX_EDGER8R ?= $(SGX_SDK)/bin/x64/sgx_edger8r

TEST_PATH     ?= .
EXTERNAL_PATH := $(ROOT_PATH)/external
GTEST_PATH    := $(EXTERNAL_PATH)/gtest/build

BUILD_PATH := ./build
GEN_PATH   := $(BUILD_PATH)/gen$(EDL_GEN_SUBDIR)
DEST_PATH  := $(BUILD_PATH)/release
ifeq ($(DEBUG), 1)
    DEST_PATH := $(BUILD_PATH)/debug
endif

OBJ_PATH        := $(DEST_PATH)/obj
BIN_PATH        := $(DEST_PATH)/bin
OBJ_TEST_PATH   := $(OBJ_PATH)/test
OBJ_MOCK_PATH   := $(OBJ_PATH)/mock
OBJ_SRC_PATH    := $(OBJ_PATH)/src
OBJ_COMMON_PATH := $(OBJ_PATH)/common
OBJ_GEN_PATH    := $(OBJ_PATH)/gen

SRC_TEST ?= $(wildcard $(TEST_PATH)/*.cpp)
# Overridable so components sharing test doubles can point at one copy.
MOCK_PATH ?= $(TEST_PATH)/mock
SRC_MOCK ?= $(wildcard $(MOCK_PATH)/*.cpp)

# Generated thunks are SDK boilerplate; they live under build/ so the lcov
# filters keep them out of the report.
EDL_MODE := $(if $(EDL_HEADER_ONLY),--header-only,)
GEN_HDR  := $(addprefix $(GEN_PATH)/,$(notdir $(EDL_FILES:.edl=_u.h)))
GEN_SRC  := $(if $(EDL_HEADER_ONLY),,$(addprefix $(GEN_PATH)/,$(notdir $(EDL_FILES:.edl=_u.c))))

OBJS_TEST   := $(patsubst $(TEST_PATH)/%.cpp,$(OBJ_TEST_PATH)/%.o,$(SRC_TEST))
OBJS_MOCK   := $(patsubst $(MOCK_PATH)/%.cpp,$(OBJ_MOCK_PATH)/%.o,$(SRC_MOCK))
OBJS_SRC    := $(patsubst $(SRC_PATH)/%.cpp,$(OBJ_SRC_PATH)/%.o,$(SRC_UNDER_TEST)) \
               $(patsubst $(SRC_PATH)/%.c,$(OBJ_SRC_PATH)/%.o,$(C_SRC_UNDER_TEST))
OBJS_COMMON := $(patsubst $(COMMON_SRC_PATH)/%.c,$(OBJ_COMMON_PATH)/%.o,$(C_SRC_COMMON))
OBJS_GEN    := $(patsubst $(GEN_PATH)/%.c,$(OBJ_GEN_PATH)/%.o,$(GEN_SRC))
# Recursive, so a test Makefile can append to EXTRA_OBJS after this include and
# still use the paths derived here.
OBJS         = $(OBJS_TEST) $(OBJS_MOCK) $(OBJS_SRC) $(OBJS_COMMON) \
               $(OBJS_GEN) $(EXTRA_OBJS)

SRC_INCLUDE  := $(INCLUDE)
TEST_INCLUDE := $(SRC_INCLUDE) -I$(TEST_PATH) -isystem$(GTEST_PATH)/include

# gmock_main provides main(); it has to precede the libraries it pulls from.
LD_GTEST := -L$(GTEST_PATH)/lib -lgmock_main -lgmock -lgtest

WARNINGS := -Wall -Wextra -Winit-self -Wpointer-arith -Wreturn-type \
            -Waddress -Wsequence-point -Wformat-security \
            -Wmissing-include-dirs -Wfloat-equal -Wundef -Wshadow \
            -Wcast-align -Wredundant-decls

# -fcf-protection needs GCC 8; buildenv.mk gates the product build the same way.
CXX ?= g++
CC  ?= gcc
CXX_VERSION_MAJOR := $(shell $(CXX) -dumpversion | cut -f1 -d.)
CET_FLAGS := $(shell [ "$(CXX_VERSION_MAJOR)" -ge 8 ] 2>/dev/null && echo -fcf-protection)

include $(ROOT_PATH)/coverage.mk

CXXFLAGS := -std=c++17 -fPIE -fPIC -Wnon-virtual-dtor -fstack-protector \
            -ffunction-sections $(CET_FLAGS) $(WARNINGS) \
            $(TEST_CXXFLAGS) $(COVERAGE_CXXFLAGS)
CFLAGS   := -Wno-attributes -fPIE -fPIC -fstack-protector \
            -ffunction-sections $(CET_FLAGS) $(WARNINGS) \
            $(TEST_CFLAGS) $(COVERAGE_CFLAGS)
LDFLAGS  := $(TEST_LDFLAGS) -lpthread -ldl $(COVERAGE_LDFLAGS)

.PHONY: all test gtest check-prereqs clean

# Two phases: the object rules need the gtest headers to exist already.
all: gtest
	+$(MAKE) $(BIN_PATH)/UnitTests

test: all
	$(BIN_PATH)/UnitTests --gtest_output=xml:$(BIN_PATH)/report.xml

gtest: check-prereqs
	+$(MAKE) -C $(EXTERNAL_PATH)

check-prereqs:
	@for f in $(PREREQ_FILES); do test -e "$$f" || { \
	    echo "prerequisite not found ($$f);"; \
	    echo "run 'git submodule update --init' in the repository root."; exit 1; }; done

clean:
	rm -rf $(BUILD_PATH)

# googletest writes into shared build dirs and races under `make -j`.
.NOTPARALLEL: $(OBJS_TEST) $(OBJS_MOCK)

# One rule per .edl: each generator run needs the search path of its own file.
define edger8r-rule
$(GEN_PATH)/$(notdir $(1:.edl=_u.c)) $(GEN_PATH)/$(notdir $(1:.edl=_u.h)): $(1)
	@mkdir -p $$(@D)
	cd $(GEN_PATH) && $(SGX_EDGER8R) --untrusted $(EDL_MODE) $(abspath $(1)) \
	    --search-path $(abspath $(dir $(1))) --search-path $(SGX_SDK)/include \
	    $(addprefix --search-path ,$(EDL_SEARCH_PATHS))
endef
$(foreach e,$(EDL_FILES),$(eval $(call edger8r-rule,$(e))))

# Prerequisites are expanded as the rule is read, when a test Makefile has not
# yet had a chance to set EXTRA_OBJS; the second expansion sees the full list.
.SECONDEXPANSION:

$(BIN_PATH)/UnitTests: $$(OBJS)
	@mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $(OBJS) $(LD_GTEST) $(LDFLAGS) -o $@

# $(@D), not a fixed dir: a source tree under test may have subdirectories.
$(OBJ_TEST_PATH)/%.o: $(TEST_PATH)/%.cpp | $(GEN_HDR)
	@mkdir -p $(@D)
	$(CXX) -c $(CXXFLAGS) $(TEST_INCLUDE) $< -o $@

$(OBJ_MOCK_PATH)/%.o: $(MOCK_PATH)/%.cpp | $(GEN_HDR)
	@mkdir -p $(@D)
	$(CXX) -c $(CXXFLAGS) $(TEST_INCLUDE) $< -o $@

$(OBJ_SRC_PATH)/%.o: $(SRC_PATH)/%.cpp | $(GEN_HDR)
	@mkdir -p $(@D)
	$(CXX) -c $(CXXFLAGS) $(SRC_INCLUDE) $< -o $@

$(OBJ_SRC_PATH)/%.o: $(SRC_PATH)/%.c | $(GEN_HDR)
	@mkdir -p $(@D)
	$(CC) -c $(CFLAGS) $(SRC_INCLUDE) $< -o $@

$(OBJ_COMMON_PATH)/%.o: $(COMMON_SRC_PATH)/%.c
	@mkdir -p $(@D)
	$(CC) -c $(CFLAGS) $(COMMON_INCLUDE) $< -o $@

$(OBJ_GEN_PATH)/%.o: $(GEN_PATH)/%.c
	@mkdir -p $(@D)
	$(CC) -c $(CFLAGS) $(SRC_INCLUDE) $< -o $@

include $(ROOT_PATH)/coverage-report.mk
