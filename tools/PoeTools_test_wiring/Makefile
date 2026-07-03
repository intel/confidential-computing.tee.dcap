# Copyright(c) 2026 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause
#
# PoeTools test wiring
# ====================
# tools/PoeTools is a separate submodule with its own CMake-based unit-test
# suite (poe-gen-tool/test, driven by ctest). This shim lets the root
# `make test` / `make coverage` harness drive that suite without modifying
# the submodule. Mirrors QuoteVerification/qvl_test_wiring.

CURDIR    := $(shell pwd)
TOPDIR    := $(abspath $(CURDIR)/../..)
POE_SRC   := $(TOPDIR)/tools/PoeTools/poe-gen-tool
BUILD_DIR := $(CURDIR)/build

CMAKE ?= cmake
CTEST ?= ctest

# PoeTools' CMakeLists.txt does not overwrite CMAKE_CXX_FLAGS, so we can
# inject --coverage from the command line and it will apply to project
# targets. The bundled OpenSSL ExternalProject runs its own configure and
# does not inherit these flags, which is what we want.
ifeq ($(COVERAGE),1)
    CMAKE_BUILD_TYPE := Debug
    CMAKE_FLAGS      := -DBUILD_TESTS=ON -DCMAKE_BUILD_TYPE=Debug \
                        -DCMAKE_CXX_FLAGS=--coverage \
                        -DCMAKE_EXE_LINKER_FLAGS=--coverage
else
    CMAKE_FLAGS      := -DBUILD_TESTS=ON -DCMAKE_BUILD_TYPE=Release
endif

.PHONY: all post-build clean

all: post-build

post-build:
	@if [ ! -f $(POE_SRC)/CMakeLists.txt ]; then \
	    echo "PoeTools submodule not initialized at $(POE_SRC); skipping."; \
	    exit 0; \
	fi
	@mkdir -p $(BUILD_DIR)
	cd $(BUILD_DIR) && $(CMAKE) $(POE_SRC) $(CMAKE_FLAGS)
	+$(MAKE) -C $(BUILD_DIR)
	cd $(BUILD_DIR) && $(CTEST) --output-on-failure

clean:
	rm -rf $(BUILD_DIR)
