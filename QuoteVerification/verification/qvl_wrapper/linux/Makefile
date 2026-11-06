#
# Copyright(c) 2011-2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

# QVL wrapper: dispatches verification to the QVL core (untrusted) or the QvE.
# The dcap_quoteverify joint links these objects and QVL's untrusted archives;
# `make` here alone produces libdcap_qvl.a and those archives.

include ../../../buildenv.mk
QV_TOP := ../../..
include $(QV_TOP)/qv_component.mk

# Same source spelling as before the relayout, so __FILE__ is unchanged.
QV_QVLW_CPP_SRCS := ../sgx_dcap_quoteverify.cpp ../tee_qv_class.cpp qve_parser.cpp
QV_QVLW_C_SRCS := qve_u.c

QV_QVLW_CPP_OBJS := $(QV_QVLW_CPP_SRCS:.cpp=.o)
QV_QVLW_CPP_OBJS_STATIC := $(QV_QVLW_CPP_SRCS:.cpp=_s.o)
QV_QVLW_C_OBJS := $(QV_QVLW_C_SRCS:.c=.o)
QV_QVLW_LIB_NAME := libdcap_qvl.a

.PHONY: all objs objs_static qvl_libraries FORCE clean unittests test

all: $(QV_QVLW_LIB_NAME) qvl_libraries

objs: $(QV_QVLW_CPP_OBJS) $(QV_QVLW_C_OBJS) qvl_libraries

objs_static: $(QV_QVLW_CPP_OBJS_STATIC) $(QV_QVLW_C_OBJS) qvl_libraries

# ar r only adds members: start afresh.
$(QV_QVLW_LIB_NAME): $(QV_QVLW_CPP_OBJS) $(QV_QVLW_C_OBJS)
	@$(RM) $@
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

# QVL_UNTRUSTED_LIBS via QVL's Make interface, which always runs and rebuilds only what changed.
# Paths absolute, as QVL's make runs in QVL's directory. QVL uses its own jwt-cpp and Version.h.
qvl_libraries: $(QVL_UNTRUSTED_LIBS)
$(firstword $(QVL_UNTRUSTED_LIBS)): FORCE
	+$(MAKE) -C $(QVL_ROOT_PATH) qvl_token_untrusted OUT_DIR=$(QVL_UNTRUSTED_OUT_DIR) CXX="$(CXX)" AR="$(AR)" \
		SGX_COMMON_CXXFLAGS="$(SGX_COMMON_CXXFLAGS)" \
		SGX_SDK=$(abspath $(SGX_SDK)) OPENSSL_INCLUDE_DIR=$(abspath $(PREBUILD_OPENSSL_PATH)/inc)
# FORCE makes make re-read these timestamps after the sub-make, not before it under -j.
$(wordlist 2,$(words $(QVL_UNTRUSTED_LIBS)),$(QVL_UNTRUSTED_LIBS)): $(firstword $(QVL_UNTRUSTED_LIBS)) FORCE ;

clean:
	@$(RM) *_u.* $(QV_QVLW_CPP_OBJS) $(QV_QVLW_CPP_OBJS_STATIC) $(QV_QVLW_C_OBJS) $(QV_QVLW_LIB_NAME)
	@$(RM) -r $(QVL_UNTRUSTED_OUT_DIR)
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
