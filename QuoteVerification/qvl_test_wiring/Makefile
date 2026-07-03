# Copyright(c) 2026 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause
#
# QVL test wiring
# ===============
# QuoteVerification/QVL is a separate submodule with its own CMake-based
# unit-test suite (driven by QVL/Src/runUT). DCAP links the QVL sources into
# its shipped libraries, so QVL coverage belongs in DCAP's coverage report.
#
# This shim Makefile lets the root `make test` / `make coverage` harness drive
# QVL's existing ctest suite. No new test code is written here -- we just call
# CMake + ctest and let the global lcov capture pick up QVL's .gcda files.

CURDIR    := $(shell pwd)
TOPDIR    := $(abspath $(CURDIR)/../..)
QVL_SRC   := $(TOPDIR)/QuoteVerification/QVL/Src
BUILD_DIR := $(CURDIR)/build

CMAKE       ?= cmake
CTEST       ?= ctest

# QVL's CMakeLists.txt overwrites CMAKE_CXX_FLAGS wholesale (see Src/CMakeLists.txt),
# so -DCMAKE_CXX_FLAGS= from the command line is dropped. Instead we use QVL's own
# ENABLE_COVERAGE switch, which appends --coverage to CMAKE_CXX_FLAGS_DEBUG, so we
# also force CMAKE_BUILD_TYPE=Debug whenever COVERAGE=1.
ifeq ($(COVERAGE),1)
    CMAKE_BUILD_TYPE := Debug
    CMAKE_FLAGS      := -DBUILD_ATTESTATION_APP=OFF -DBUILD_TESTS=ON \
                        -DCMAKE_BUILD_TYPE=Debug -DENABLE_COVERAGE=ON
else
    CMAKE_FLAGS      := -DBUILD_ATTESTATION_APP=OFF -DBUILD_TESTS=ON \
                        -DCMAKE_BUILD_TYPE=Release
endif

.PHONY: all post-build clean

all: post-build

post-build:
	@if [ ! -f $(QVL_SRC)/CMakeLists.txt ]; then \
	    echo "QVL submodule not initialized at $(QVL_SRC); skipping."; \
	    exit 0; \
	fi
	@mkdir -p $(BUILD_DIR)
	cd $(BUILD_DIR) && $(CMAKE) $(QVL_SRC) $(CMAKE_FLAGS)
	+$(MAKE) -C $(BUILD_DIR)
	cd $(BUILD_DIR) && $(CTEST) --output-on-failure

clean:
	rm -rf $(BUILD_DIR)
