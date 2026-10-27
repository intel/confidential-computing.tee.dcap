#
# Copyright(c) 2011-2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

# QVL wrapper: dispatches verification to the QVL core (untrusted) or the QvE,
# plus the QVL core archives it links against. The dcap_quoteverify joint links
# these objects; `make` here alone produces libdcap_qvl.a and the QVL archives.

include ../../../buildenv.mk
QV_TOP := ../../..
include $(QV_TOP)/qv_component.mk

QVL_LIB_OBJS := $(QVL_LIB_FILES:.cpp=_untrusted.o)
QVL_PARSER_OBJS := $(QVL_PARSER_FILES:.cpp=_untrusted.o)

# Same source spelling as before the relayout, so __FILE__ is unchanged.
QV_QVLW_CPP_SRCS := ../sgx_dcap_quoteverify.cpp ../tee_qv_class.cpp qve_parser.cpp
QV_QVLW_C_SRCS := qve_u.c

QV_QVLW_CPP_OBJS := $(QV_QVLW_CPP_SRCS:.cpp=.o)
QV_QVLW_CPP_OBJS_STATIC := $(QV_QVLW_CPP_SRCS:.cpp=_s.o)
QV_QVLW_C_OBJS := $(QV_QVLW_C_SRCS:.c=.o)
QV_QVLW_LIB_NAME := libdcap_qvl.a

.PHONY: all objs objs_static clean unittests test

all: $(QV_QVLW_LIB_NAME) $(QVL_LIB_NAME) $(QVL_PARSER_NAME)

objs: $(QV_QVLW_CPP_OBJS) $(QV_QVLW_C_OBJS) $(QVE_ALL_OBJS) $(QVL_LIB_NAME) $(QVL_PARSER_NAME)

objs_static: $(QV_QVLW_CPP_OBJS_STATIC) $(QV_QVLW_C_OBJS) $(QVE_ALL_OBJS) $(QVL_LIB_NAME) $(QVL_PARSER_NAME)

$(QV_QVLW_LIB_NAME): $(QV_QVLW_CPP_OBJS) $(QV_QVLW_C_OBJS) $(QVE_ALL_OBJS)
	@$(AR) rsD $@ $^

qve_u.h: $(QVE_SRC_PATH)/qve/qve.edl $(SGX_EDGER8R)
	@$(SGX_EDGER8R) --untrusted $< $(addprefix --search-path ,$(QVE_SRC_PATH)/qve $(SGX_SDK)/include $(addprefix $(SGXSSL_PACKAGE_PATH)/include/,. $(if $(FIPS),,no)filefunc))
	@echo "GEN  =>  $@"

qve_u.c : qve_u.h

$(QV_QVLW_C_OBJS): %.o: %.c qve_u.c
	@$(CC) $(SGX_COMMON_CFLAGS) $(QV_QVLW_INC) -c $< -o $@
	@echo "CC  <=  $<"

$(QV_QVLW_CPP_OBJS): %.o: %.cpp qve_u.h
	@$(CXX) $(SGX_COMMON_CXXFLAGS) $(QV_QVLW_INC) -c $< -o $@
	@echo "CXX  <=  $<"

$(QV_QVLW_CPP_OBJS_STATIC): %_s.o: %.cpp qve_u.h
	@$(CXX) -DGEN_STATIC $(SGX_COMMON_CXXFLAGS) $(QV_QVLW_INC) -c $< -o $@
	@echo "CXX  <=  $<"

$(QVE_LOGIC_CPP_OBJ): $(QVE_LOGIC_CPP_SRC)
	@$(CXX) $(SGX_COMMON_CXXFLAGS) $(QV_QVLW_INC) -c $< -o $(QVE_LOGIC_CPP_OBJ)
	@echo "CXX  <=  $<"

$(QVL_CORE_CPP_OBJ): $(QVL_CORE_CPP_SRC)
	@$(CXX) $(SGX_COMMON_CXXFLAGS) $(QV_QVLW_INC) -c $< -o $(QVL_CORE_CPP_OBJ)
	@echo "CXX  <=  $<"

$(QVL_TOKEN_CPP_OBJ): $(QVL_TOKEN_CPP_SRC)
	@$(CXX) $(SGX_COMMON_CXXFLAGS) $(QV_QVLW_INC) -c $< -o $(QVL_TOKEN_CPP_OBJ)
	@echo "CXX  <=  $<"

$(QVL_UTILS_CPP_OBJ): $(QVL_UTILS_CPP_SRC)
	@$(CXX) $(SGX_COMMON_CXXFLAGS) $(QV_QVLW_INC) -c $< -o $(QVL_UTILS_CPP_OBJ)
	@echo "CXX  <=  $<"

$(QVL_TOKEN_UTILS_CPP_OBJ): $(QVL_TOKEN_UTILS_CPP_SRC)
	@$(CXX) $(SGX_COMMON_CXXFLAGS) $(QV_QVLW_INC) -c $< -o $(QVL_TOKEN_UTILS_CPP_OBJ)
	@echo "CXX  <=  $<"

$(QVL_LIB_OBJS): %_untrusted.o: %.cpp
	@$(CXX) $(SGX_COMMON_CXXFLAGS) $(QVL_LIB_INC) -c $< -o $@
	@echo "CXX  <=  $<"

$(QVL_PARSER_OBJS): %_untrusted.o: %.cpp
	@$(CXX) $(SGX_COMMON_CXXFLAGS) $(QVL_PARSER_INC) -c $< -o $@
	@echo "CXX  <=  $<"

$(QVL_LIB_NAME): $(QVL_LIB_OBJS)
	@$(AR) rsD $(QVL_LIB_NAME) $(QVL_LIB_OBJS)

$(QVL_PARSER_NAME): $(QVL_PARSER_OBJS)
	@$(AR) rsD $(QVL_PARSER_NAME) $(QVL_PARSER_OBJS)

clean:
	@$(RM) *_u.* $(QV_QVLW_CPP_OBJS) $(QV_QVLW_CPP_OBJS_STATIC) $(QV_QVLW_C_OBJS) $(QV_QVLW_LIB_NAME)
	@$(RM) $(QVL_LIB_OBJS) $(QVL_PARSER_OBJS) $(QVL_LIB_NAME) $(QVL_PARSER_NAME)
	@$(RM) $(QVE_ALL_OBJS)
	+$(MAKE) -C ../test       clean
	+$(MAKE) -C ../test/linux clean

# Unit tests for ../ (portable sources) and for ./ (the Linux back end).
unittests:
	+$(MAKE) -C ../test       all
	+$(MAKE) -C ../test/linux all

test:
	+$(MAKE) -C ../test       test
	+$(MAKE) -C ../test/linux test

# Objects land next to the sources, in the component directory above this one.
COV_CAPTURE := $(CURDIR)/..

include ../../../../coverage-report.mk
