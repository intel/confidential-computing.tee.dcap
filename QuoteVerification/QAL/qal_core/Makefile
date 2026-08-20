#
# Copyright(c) 2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

# qal_core layer (WASM/OPA engine). Sources are resolved relative to this makefile
# so objects are byte-identical regardless of the caller's cwd.

QAL_CORE_DIR    := $(patsubst %/,%,$(dir $(abspath $(lastword $(MAKEFILE_LIST)))))
QAL_CORE_OUTDIR ?= .
CXX             ?= g++

QAL_CORE_SRCS   := opa_wasm.cpp opa_helper.cpp opa_builtins.cpp
QAL_CORE_OBJS   := $(addprefix $(QAL_CORE_OUTDIR)/,$(QAL_CORE_SRCS:.cpp=.o))

.PHONY: qal_core
qal_core: $(QAL_CORE_OBJS)

$(QAL_CORE_OUTDIR)/%.o: $(QAL_CORE_DIR)/%.cpp
	$(CXX) $(QAL_CORE_CXXFLAGS) -c $< -o $@
