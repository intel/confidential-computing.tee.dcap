# Copyright(c) 2026 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause

# Build output, in two levels:
#   - by default, each build step (compile, assemble, link, archive, code
#     generation, signing, configure) prints one short line from $(call SAY,...):
#     the source it compiles ("CXX  <=  sdk/tlibc/foo.cpp") or the file it
#     produces ("LINK =>  build/linux/sgx_sign"). Its command is silenced with
#     $(Q). So are housekeeping lines
#     (directories, copies, cleanup, stamps, guards, submodule preparation).
#     The CMake sub-builds print their own "[ 47%] Building ..." lines, and the
#     automake ones (libunwind, gperftools) use silent rules ("  CC  file");
#   - `make V=1` prints every command in full instead: $(Q) and SAY expand to
#     nothing, VERBOSE (CMake's switch) and V (automake's) are exported, and
#     the sub-builds that log their stderr to a file by default
#     (SUBMAKE_STDERR in sdk/Makefile.source) print it on the console.
# A bare `@` is reserved for lines that only print a message (echo, printf,
# exit). Sub-make lines ($(MAKE) -C dir) are left as they are: make reports
# entering each directory anyway.
# VERBOSE=1 is accepted as an alias of V=1. VERBOSE belongs to CMake: never
# assign it anything other than a non-empty "be verbose" value, or
# `make VERBOSE=1` stops working for those sub-builds. Any non-empty VERBOSE
# turns it on, even VERBOSE=0 or one inherited from the environment. That is
# what CMake's generated makefiles do too (`$(VERBOSE).SILENT:`), so keep the
# test below as it is rather than narrowing it to `filter 1`.
# Neither knob changes what is built, only what is printed.
#
# Without this file, $(Q) and $(call SAY,...) expand to nothing, so the build
# still works and prints every command.
#
# Included by buildenv.mk, and directly by the few makefiles that run without it.
VERBOSE_MK_ROOT := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))

ifneq ($(filter 1,$(V))$(VERBOSE),)
    Q :=
    export VERBOSE := 1
    export V := 1
else
    Q := @
endif

# $(call SAY,TAG,ARROW,FILE): announce a build step as "TAG  ARROW  FILE", with
# FILE shown relative to the repository root. TAG is CC, CXX, AS, LINK, AR, GEN
# or SIGN. ARROW is <= for the source a step reads (compiles) and => for the
# file it produces (everything else). Put it on its own line just before the
# step's $(Q)-silenced command. Expands to nothing under V=1.
SAY = $(if $(Q),@printf '%-4s %s  %s\n' '$(1)' '$(2)' '$(patsubst $(VERBOSE_MK_ROOT)%,%,$(abspath $(3)))')
