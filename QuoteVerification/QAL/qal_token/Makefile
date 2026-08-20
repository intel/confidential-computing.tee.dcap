#
# Copyright(c) 2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

# qal_token layer (JWT/token). Sources are resolved relative to this makefile
# so objects are byte-identical regardless of the caller's cwd.

QAL_TOKEN_DIR    := $(patsubst %/,%,$(dir $(abspath $(lastword $(MAKEFILE_LIST)))))
QAL_TOKEN_OUTDIR ?= .
CXX              ?= g++

QAL_TOKEN_SRCS   := qal_json.cpp qal_auth.cpp
QAL_TOKEN_OBJS   := $(addprefix $(QAL_TOKEN_OUTDIR)/,$(QAL_TOKEN_SRCS:.cpp=.o))

.PHONY: qal_token
qal_token: $(QAL_TOKEN_OBJS)

$(QAL_TOKEN_OUTDIR)/%.o: $(QAL_TOKEN_DIR)/%.cpp
	$(CXX) $(QAL_TOKEN_CXXFLAGS) -c $< -o $@
