#
# Copyright(c) 2011-2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

# The Service TD (SERVTD_ATTEST) flavor is not an enclave and no longer lives
# here: it moved to QuoteVerification/servtd/verify. This forwarder is kept for
# one release and will then be removed.
ifdef SERVTD_ATTEST
# All goals go to one sub-make, so a parallel build cannot run two of them at once.
SERVTD_VERIFY_FWD_GOALS := $(or $(MAKECMDGOALS),all)
.PHONY: servtd_verify_forward $(SERVTD_VERIFY_FWD_GOALS)
$(SERVTD_VERIFY_FWD_GOALS): servtd_verify_forward ; @:
servtd_verify_forward:
	$(warning DEPRECATION: 'make -C ae/QvE SERVTD_ATTEST=1' is deprecated and will be removed in the next release; use 'make -C QuoteVerification/servtd/verify/linux' (the library: 'make -C QuoteVerification servtd'))
	+$(MAKE) -C ../../QuoteVerification/servtd/verify/linux $(MAKECMDGOALS)
else

include ../../QuoteVerification/buildenv.mk

# The trusted runtime ships no libgcov, and an enclave cannot write .gcda files
# anyway, so the coverage build has to leave enclave objects alone.
SGX_COMMON_CFLAGS   := $(filter-out $(COVERAGE_CFLAGS),$(SGX_COMMON_CFLAGS))
SGX_COMMON_CXXFLAGS := $(filter-out $(COVERAGE_CXXFLAGS),$(SGX_COMMON_CXXFLAGS))


ifeq ($(DEBUG), 1)
        SGXSSL_TLIB = sgx_tsgxssld
        SGXSSL_TCRYPTO = sgx_tsgxssl_cryptod
else
        SGXSSL_TLIB = sgx_tsgxssl
        SGXSSL_TCRYPTO = sgx_tsgxssl_crypto
endif

QVE_DIR := qve

######## Enclave Settings ########

ifeq ($(MODE), SIM)
	TRTS_NAME := sgx_trts_sim
	SERVICE_NAME := sgx_tservice_sim
else
	TRTS_NAME := sgx_trts
	SERVICE_NAME := sgx_tservice
endif
CRYPTO_LIB_NAME := sgx_tcrypto

QVE_FILES := $(QVE_DIR)/qve.cpp
QVE_OBJS := $(QVE_FILES:.cpp=.o)

# QvlCore, QvlToken and the engine come from the archives QVL's Make interface builds.
QVL_TARGETS := qvl_token_trusted
QVL_OUT_DIR := $(QVL_TRUSTED_OUT_DIR)
QVL_LIBS    := $(QVL_OUT_DIR)/libqvl_token_trusted.a $(QVL_OUT_DIR)/libqvl_core_trusted.a

	QVE_NAME := qve.so
SIGNED_QVE_NAME := libsgx_qve$(if $(FIPS),-fips).signed.so
QVE_CONFIG_FILE := $(QVE_DIR)/linux/config$(if $(FIPS),.fips).xml

QVE_VER:= $(shell awk '$$2 ~ /QVE_VERSION/ { print substr($$3, 2, length($$3) - 2); }' $(DCAP_QG_DIR)/common/inc/internal/se_version.h)


# Absolute, as these flags are also passed to QVL's make, which runs in QVL's directory.
# QVL_INCLUDE_DIRS is kept out, so it does not override QVL's own include order.
ENCLAVE_INC_PATH := $(COMMON_INCLUDE) -I$(CURDIR)/Include -I$(CURDIR)/$(QVE_DIR)

ifeq ($(DEBUG), 1)
    ENCLAVE_CFLAGS += -O0 -ggdb -g
endif


ENCLAVE_CFLAGS += $(ENCLAVE_INC_PATH) -fpie -fpic -D_FORTIFY_SOURCE=$(FORTIFY_SOURCE_VAL)

ifneq ($(DEBUG), 1)
    ENCLAVE_CFLAGS += -ffunction-sections -fdata-sections
endif


ENCLAVE_CFLAGS += -fstack-protector-strong -fstack-clash-protection

ENCLAVE_CXXFLAGS += $(ENCLAVE_CFLAGS) -std=c++17 -DSGX_TRUSTED -DSGX_JWT -DPICOJSON_USE_LOCALE=0


ENCLAVE_LDFLAGS := -Wl,-z,relro,-z,now,-z,noexecstack -fPIC \
				   -Wl,--no-undefined -nostdlib -nodefaultlibs -nostartfiles \
				   -L$(SGX_LIBRARY_PATH) -L$(SGXSSL_PACKAGE_PATH)/lib64 \
				   -Wl,--whole-archive -l$(TRTS_NAME) $(if $(FIPS),-lsgx_ossl_fips) -l$(SGXSSL_TLIB) -Wl,--no-whole-archive \
				   -Wl,--start-group -lsgx_tstdc -lsgx_pthread -lsgx_tcxx -l$(SGXSSL_TCRYPTO) -l$(CRYPTO_LIB_NAME) \
				   -l$(SERVICE_NAME) -Wl,--end-group \
				   -Wl,-Bstatic -Wl,-Bsymbolic -Wl,--no-undefined -Wl,--gc-sections \
				   -Wl,-pie,-eenclave_entry -Wl,--export-dynamic -Wl,-Map,qve.map \
				   -Wl,--defsym,__ImageBase=0  \
				   -Wl,--build-id		\
				   -Wl,--version-script=$(QVE_DIR)/linux/qve.lds


.PHONY: all PREPARE_SGX_SSL prepare

prepare:
	+$(MAKE) -C $(DCAP_EXTERNAL_DIR) preparation

all: qve-logic-tests PREPARE_SGX_SSL prepare
	$(MAKE) install_lib

qve-logic-tests:
	+@$(MAKE) -C Test

$(BUILD_DIR):
	@$(MKDIR) $@

PREPARE_SGXSSL := ../../QuoteVerification/prepare_sgxssl.sh
SGXSSL_HEADER_CHECK := $(SGXSSL_PACKAGE_PATH)/include/openssl/opensslconf.h
PREPARE_SGX_SSL:
	@test -f $(SGXSSL_PACKAGE_PATH)/lib64/lib$(SGXSSL_TCRYPTO).a && test -f $(SGXSSL_PACKAGE_PATH)/lib64/lib$(SGXSSL_TLIB).a && test -f $(SGXSSL_HEADER_CHECK) || export MAKE_PARALLEL_JOBS=$(MAKE_PARALLEL_JOBS); $(PREPARE_SGXSSL) $(if $(FIPS),FIPS)

$(SGXSSL_HEADER_CHECK): PREPARE_SGX_SSL

install_lib: $(SIGNED_QVE_NAME) | $(BUILD_DIR)
	 @$(CP) $(SIGNED_QVE_NAME) $(BUILD_DIR)

######## Enclave Objects ########

$(QVE_DIR)/qve_t.h: $(QVE_DIR)/qve.edl $(SGX_EDGER8R)
	$(SGX_EDGER8R) --trusted $< --trusted-dir $(dir $@) $(addprefix --search-path ,$(SGX_SDK)/include $(addprefix $(SGXSSL_PACKAGE_PATH)/include/,. $(if $(FIPS),,no)filefunc))
	@echo "GEN  =>  $@"

$(QVE_DIR)/qve_t.c: $(QVE_DIR)/qve_t.h

$(QVE_DIR)/qve_t.o: $(QVE_DIR)/qve_t.c
	@$(CC) $(SGX_COMMON_CFLAGS) $(ENCLAVE_CFLAGS) $(addprefix -I,$(QVL_INCLUDE_DIRS)) -c $< -o $@
	@echo "CC   <=  $<"

$(QVE_FILES:.cpp=.o): %.o: %.cpp $(QVE_DIR)/qve_t.h $(SGXSSL_HEADER_CHECK)
	@$(CXX) $(SGX_COMMON_CXXFLAGS) $(ENCLAVE_CXXFLAGS) $(if $(FIPS),-DSGXSSL_FIPS) $(addprefix -I,$(QVL_INCLUDE_DIRS)) -c $< -o $@
	@echo "CXX  <=  $<"


.PHONY: qvl_libraries FORCE
FORCE:
# QVL_LIBS via QVL's Make interface. The sub-make always runs; only a changed archive relinks the enclave.
qvl_libraries: $(QVL_LIBS)
$(firstword $(QVL_LIBS)): $(SGXSSL_HEADER_CHECK) FORCE
	+$(MAKE) -C $(QVL_ROOT_PATH) $(QVL_TARGETS) OUT_DIR=$(QVL_OUT_DIR) CXX="$(CXX)" AR="$(AR)" \
		SGX_COMMON_CXXFLAGS="$(SGX_COMMON_CXXFLAGS)" ENCLAVE_CXXFLAGS="$(ENCLAVE_CXXFLAGS)" QVL_EXTERNAL_INC= \
		JWT_CPP_INC_PATH=$(DCAP_EXTERNAL_DIR)/jwt-cpp/include
# FORCE makes make re-read these timestamps after the sub-make, not before it under -j.
$(wordlist 2,$(words $(QVL_LIBS)),$(QVL_LIBS)): $(firstword $(QVL_LIBS)) FORCE ;

$(QVE_NAME): $(QVE_OBJS) $(QVE_DIR)/qve_t.o $(QVL_LIBS)
	@$(CXX) $(QVE_OBJS) $(QVE_DIR)/qve_t.o -Wl,--whole-archive $(QVL_LIBS) -Wl,--no-whole-archive -o $@ $(ENCLAVE_LDFLAGS) $(ENCLAVE_CXXFLAGS) -Wl,-soname=${SIGNED_QVE_NAME}.$(call get_major_version,QVE_VERSION)
	$(STRIP) --strip-unneeded --remove-section=.comment --remove-section=.note $@
	@echo "LINK =>  $@"

$(SIGNED_QVE_NAME): $(QVE_NAME) $(QVE_CONFIG_FILE)
	@$(SGX_ENCLAVE_SIGNER) sign -key $(QVE_DIR)/../../dep/dcap_ae_test_key.pem -enclave $< -out $@ -config $(QVE_CONFIG_FILE)
	@echo "SIGN =>  $@"

print-% : ; @echo $* = $($*)

.PHONY: clean SGXSSL_clean

clean:
	@echo "Cleaning objects"
	@rm -f .config_* $(QVE_NAME) $(SIGNED_QVE_NAME) $(QVE_DIR)/str_to_time.o $(QVE_DIR)/bionic_localtime.o $(QVE_OBJS) $(QVE_DIR)/qve_t.* $(QVE_DIR)/*.d
	@rm -f *.map
	@rm -rf $(QVL_TRUSTED_OUT_DIR)
	@rm -f $(BUILD_DIR)/$(SIGNED_QVE_NAME)
	+@$(MAKE) -C Test clean

# Unit tests for qve/ - the sources this Makefile compiles.
.PHONY: unittests test

unittests:
	+$(MAKE) -C Test all

test:
	+$(MAKE) -C Test test

SGXSSL_clean:
	@echo "Cleaning sgxssl"
	@rm -rf ../sgxssl/

# Last, not first: its `coverage` target would otherwise become the default
# goal ahead of `all`.
include ../../coverage-report.mk

endif # SERVTD_ATTEST
