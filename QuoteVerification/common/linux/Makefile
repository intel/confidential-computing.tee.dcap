#
# Copyright(c) 2011-2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

# QPL / urts loading and configuration shared by the QVL and QAL wrappers.
# The dcap_quoteverify joint links these objects; `make` here alone produces
# libdcap_qv_common.a.

include ../../buildenv.mk
QV_TOP := ../..
include $(QV_TOP)/qv_component.mk

# Same source spelling as before the relayout, so __FILE__ is unchanged.
QV_COMMON_CPP_SRCS := ../sgx_dcap_pcs_com.cpp ../sgx_urts_wrapper.cpp config.cpp
QV_COMMON_C_SRCS := $(COMMON_DIR)/src/se_trace.c $(COMMON_DIR)/src/se_thread.c

QV_COMMON_CPP_OBJS := $(QV_COMMON_CPP_SRCS:.cpp=.o)
QV_COMMON_CPP_OBJS_STATIC := $(QV_COMMON_CPP_SRCS:.cpp=_s.o)
QV_COMMON_C_OBJS := $(QV_COMMON_C_SRCS:.c=.o)
QV_COMMON_LIB_NAME := libdcap_qv_common.a

.PHONY: all objs objs_static clean unittests test

all: $(QV_COMMON_LIB_NAME)

objs: $(QV_COMMON_CPP_OBJS) $(QV_COMMON_C_OBJS)

objs_static: $(QV_COMMON_CPP_OBJS_STATIC) $(QV_COMMON_C_OBJS)

$(QV_COMMON_LIB_NAME): $(QV_COMMON_CPP_OBJS) $(QV_COMMON_C_OBJS)
	@$(AR) rsD $@ $^

$(QV_COMMON_C_OBJS): %.o: %.c
	@$(CC) $(SGX_COMMON_CFLAGS) $(QV_COMMON_INC) -c $< -o $@
	@echo "CC  <=  $<"

$(QV_COMMON_CPP_OBJS): %.o: %.cpp
	@$(CXX) $(SGX_COMMON_CXXFLAGS) $(QV_COMMON_INC) -c $< -o $@
	@echo "CXX  <=  $<"

$(QV_COMMON_CPP_OBJS_STATIC): %_s.o: %.cpp
	@$(CXX) -DGEN_STATIC $(SGX_COMMON_CXXFLAGS) $(QV_COMMON_INC) -c $< -o $@
	@echo "CXX  <=  $<"

clean:
	@$(RM) $(QV_COMMON_CPP_OBJS) $(QV_COMMON_CPP_OBJS_STATIC) $(QV_COMMON_C_OBJS) $(QV_COMMON_LIB_NAME)
	+$(MAKE) -C ../test clean

unittests:
	+$(MAKE) -C ../test all

test:
	+$(MAKE) -C ../test test

# Objects land next to the sources, in the component directory above this one.
COV_CAPTURE := $(CURDIR)/..

include ../../../coverage-report.mk
