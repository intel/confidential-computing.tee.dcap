#
# Copyright(c) 2011-2025 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

GTEST_SRC_PATH := gtest/src
GTEST_BUILD_PATH := gtest/build
GTEST_CMAKE_BUILD_PATH := gtest/cmake-build
GTEST_LIB := $(GTEST_BUILD_PATH)/lib/libgtest.a
GTEST_REV_STAMP := $(GTEST_BUILD_PATH)/.gtest_rev
GTEST_BUILD_LOCK := $(GTEST_BUILD_PATH)/.build.lock

FLOCK := $(shell command -v flock 2>/dev/null)
# Deferred (=): evaluates at recipe time; same -j probe idiom as QuoteGeneration/buildenv.mk.
LOCK = $(if $(findstring -j,$(MAKEFLAGS)),$(if $(FLOCK),flock $(GTEST_BUILD_LOCK),$(error parallel build (-j) needs 'flock'; install util-linux or build without -j)))

PREP_INSTANCES := jwt
PREP_SRC_jwt := jwt-cpp
PREP_PATCH_jwt := 0001-Add-a-macro-to-disable-time-support-in-jwt-for-SGX.patch
PREP_PROBE_jwt := $(PREP_SRC_jwt)/include/jwt-cpp/jwt.h
PREP_PATCHED_PROBE_jwt := include/jwt-cpp/jwt.h:SGX_JWT
include prepare_submodule.mk

.DEFAULT_GOAL := all

.PHONY: all clean force preparation preparation_jwt

preparation: preparation_jwt

preparation_jwt: check_stale_jwt apply_patch_jwt

# Components recurse here concurrently under -j, sharing gtest/cmake-build and
# gtest/build; $(LOCK) serializes the real build so they can't clobber it.
all:
	@mkdir -p $(GTEST_BUILD_PATH)
	@$(LOCK) $(MAKE) --no-print-directory $(GTEST_LIB)

# Delete a target whose recipe fails so an interrupted cmake/cp can never leave
# a corrupt libgtest.a behind that make would treat as up to date.
.DELETE_ON_ERROR:

# gtest/src is a submodule pinned to a fixed commit, so in a git checkout its
# build output is a pure function of that commit. Record the checked-out commit
# in a stamp and rebuild the library whenever it changes (when git metadata is
# available), so a submodule checkout to another commit is picked up automatically.
$(GTEST_REV_STAMP): force
	@mkdir -p $(GTEST_BUILD_PATH)
	@rev=`git -C $(GTEST_SRC_PATH) rev-parse HEAD 2>/dev/null || echo unknown`; \
	if [ ! -f $@ ] || [ "`cat $@`" != "$$rev" ]; then \
	    echo "$$rev" > $@.tmp && mv -f $@.tmp $@; \
	fi

# The published library is the build product. Rebuilding clears the destination
# first so stale headers/libs from a previous revision cannot linger. cmake's
# own parallelism is left to the environment (CMAKE_BUILD_PARALLEL_LEVEL) so it
# doesn't oversubscribe CPUs under an outer `make -j`.
$(GTEST_LIB): $(GTEST_REV_STAMP)
	mkdir -p $(GTEST_CMAKE_BUILD_PATH)
	cmake -S $(GTEST_SRC_PATH) -B $(GTEST_CMAKE_BUILD_PATH)
	cmake --build $(GTEST_CMAKE_BUILD_PATH)
	rm -rf $(GTEST_BUILD_PATH)/include $(GTEST_BUILD_PATH)/lib
	mkdir -p $(GTEST_BUILD_PATH)
	cp -r $(GTEST_SRC_PATH)/googletest/include $(GTEST_BUILD_PATH)
	cp -r $(GTEST_SRC_PATH)/googlemock/include/gmock $(GTEST_BUILD_PATH)/include/
	cp -r $(GTEST_CMAKE_BUILD_PATH)/lib $(GTEST_BUILD_PATH)

clean:
	rm -rf $(GTEST_CMAKE_BUILD_PATH)/
	rm -rf $(GTEST_BUILD_PATH)/
