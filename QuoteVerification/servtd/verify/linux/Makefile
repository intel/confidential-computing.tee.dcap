#
# Copyright(c) 2011-2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

# Verify-only layer of the Service TD attestation library: the Service TD glue
# of QvE, built as plain freestanding objects (not an enclave), plus QvlCore and
# the QVL engine from QVL's qvl_core_servtd archive. libservtd_attest.a
# (../../lib) archives what `install_objs` (the default goal) provides.
#
# Lifted from the SERVTD_ATTEST branches of ae/QvE/Makefile; compile flags are
# unchanged. Origin:
# https://github.com/intel/confidential-computing.tee.dcap/blob/c621fa448e018568232ebc5b5227a763c04acd29/ae/QvE/Makefile

SERVTD_ATTEST := 1
include ../../../buildenv.mk

SGX_COMMON_CFLAGS   := $(filter-out $(COVERAGE_CFLAGS),$(SGX_COMMON_CFLAGS))
SGX_COMMON_CXXFLAGS := $(filter-out $(COVERAGE_CXXFLAGS),$(SGX_COMMON_CXXFLAGS))

ifeq ($(DEBUG), 1)
        SGXSSL_TLIB = sgx_tsgxssld
        SGXSSL_TCRYPTO = sgx_tsgxssl_cryptod
else
        SGXSSL_TLIB = sgx_tsgxssl
        SGXSSL_TCRYPTO = sgx_tsgxssl_crypto
endif

SERVTD_DIR            := $(DCAP_QV_DIR)/servtd
SERVTD_VERIFY_DIR     := $(SERVTD_DIR)/verify
SERVTD_TDX_VERIFY_DIR := $(SERVTD_DIR)/tdx_verify
SERVTD_RUNTIME_DIR    := $(SERVTD_DIR)/runtime
QG_GHCI_INC_DIR       := $(DCAP_QG_DIR)/quote_wrapper/servtd_ghci/inc
# The QVL sources include <Version/Version.h>, which the make build resolves
# from the QvE enclave's Include directory.
QVE_AE_INC_DIR        := $(abspath $(DCAP_QV_DIR)/../ae/QvE/Include)

# Service TD glue instead of the QvE ECALL glue. servtd_utils.c is compiled
# once, by ../../lib (see `runtime` there).
QVE_FILES := $(SERVTD_VERIFY_DIR)/servtd_qve.cpp $(SERVTD_VERIFY_DIR)/servtd_qve_utils.cpp
QVE_OBJS := $(QVE_FILES:.cpp=.o)

# QvlCore and the engine come from the archive QVL's Make interface builds.
QVL_TARGETS := qvl_core_servtd
QVL_OUT_DIR := $(QVL_SERVTD_OUT_DIR)
QVL_LIBS    := $(QVL_SERVTD_LIB)

# QVL gets ENCLAVE_CXXFLAGS without these, and derives its include paths from
# SERVTD_ATTEST_LINUX_TRUNK_ROOT_PATH and SGXSSL_PACKAGE_PATH.
# QVL_INCLUDE_DIRS is kept out, so it does not override QVL's own include order.
ENCLAVE_INC_PATH := $(COMMON_INCLUDE) -I$(QVE_AE_INC_DIR) -I$(SERVTD_VERIFY_DIR)
ENCLAVE_INC_PATH += -I$(DCAP_QV_DIR)/dcap_quoteverify/inc -I$(SERVTD_TDX_VERIFY_DIR) -I$(SERVTD_RUNTIME_DIR) -I$(QG_GHCI_INC_DIR)

ifeq ($(DEBUG), 1)
    ENCLAVE_CFLAGS += -O0 -ggdb -g
endif

ENCLAVE_CFLAGS += $(ENCLAVE_INC_PATH) -fPIC -D_FORTIFY_SOURCE=$(FORTIFY_SOURCE_VAL)

ifneq ($(DEBUG), 1)
    ENCLAVE_CFLAGS += -ffunction-sections -fdata-sections
endif

ENCLAVE_CFLAGS += -fstack-protector-strong -fstack-clash-protection

ENCLAVE_CXXFLAGS += $(ENCLAVE_CFLAGS) -std=c++17 -DSGX_TRUSTED -DSGX_JWT -DPICOJSON_USE_LOCALE=0



.PHONY: all PREPARE_SGX_SSL qvl_libraries install_objs clean

all: install_objs

PREPARE_SGXSSL := $(DCAP_QV_DIR)/prepare_sgxssl.sh
SGXSSL_HEADER_CHECK := $(SGXSSL_PACKAGE_PATH)/include/openssl/opensslconf.h
PREPARE_SGX_SSL:
	@test -f $(SGXSSL_PACKAGE_PATH)/lib64/lib$(SGXSSL_TCRYPTO).a && test -f $(SGXSSL_PACKAGE_PATH)/lib64/lib$(SGXSSL_TLIB).a && test -f $(SGXSSL_HEADER_CHECK) || export MAKE_PARALLEL_JOBS=$(MAKE_PARALLEL_JOBS); $(PREPARE_SGXSSL) SERVTD_ATTEST

$(SGXSSL_HEADER_CHECK): PREPARE_SGX_SSL

######## Objects ########

$(QVE_OBJS): %.o: %.cpp $(SGXSSL_HEADER_CHECK)
	@$(CXX) $(SGX_COMMON_CXXFLAGS) $(ENCLAVE_CXXFLAGS) $(if $(FIPS),-DSGXSSL_FIPS) $(addprefix -I,$(QVL_INCLUDE_DIRS)) -c $< -o $@
	@echo "CXX  <=  $<"

# QVL_LIBS via QVL's Make interface.
qvl_libraries: $(SGXSSL_HEADER_CHECK)
	+$(MAKE) -C $(QVL_ROOT_PATH) $(QVL_TARGETS) OUT_DIR=$(QVL_OUT_DIR) CXX="$(CXX)" AR="$(AR)" \
		SGX_COMMON_CXXFLAGS="$(SGX_COMMON_CXXFLAGS)" ENCLAVE_CXXFLAGS="$(filter-out $(ENCLAVE_INC_PATH),$(ENCLAVE_CXXFLAGS))" \
		SERVTD_ATTEST_LINUX_TRUNK_ROOT_PATH=$(SERVTD_ATTEST_LINUX_TRUNK_ROOT_PATH) SGXSSL_PACKAGE_PATH=$(SGXSSL_PACKAGE_PATH) \
		JWT_CPP_INC_PATH=$(DCAP_EXTERNAL_DIR)/jwt-cpp/include

# The rm drops objects left by older builds, which compiled QvlCore here; servtd_attest's *.o glob would pick them up.
install_objs: $(QVE_OBJS) qvl_libraries
	@$(MKDIR) $(SERVTD_ATTEST_BUILD_DIR)
	@rm -f $(addprefix $(SERVTD_ATTEST_BUILD_DIR)/,qve_logic.o qvl_core.o qvl_utils.o qvl_core_servtd.o)
	$(CP) $(QVE_OBJS) $(SERVTD_ATTEST_BUILD_DIR)

print-% : ; @echo $* = $($*)

clean:
	@echo "Cleaning objects"
	@rm -f $(QVE_OBJS) *.map
	@rm -rf $(QVL_OUT_DIR)
