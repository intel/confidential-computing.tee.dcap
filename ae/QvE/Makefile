#
# Copyright(c) 2011-2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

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

QVL_LIB_OBJS := $(QVL_LIB_FILES:.cpp=.o)
QVL_PARSER_OBJS := $(QVL_PARSER_FILES:.cpp=.o)
QVE_DIR := qve
ifndef SERVTD_ATTEST
# Follow-up: the regular QvE still compiles QvlCore, QvlToken (with ec_key.cpp) and the engine from QVL's
# sources. It moves to QVL's qvl_core_trusted and qvl_token_trusted archives in a separate PR, as the Service TD has.
QVL_CORE_DIR := $(QVL_ROOT_PATH)/qvl_core
QVL_TOKEN_DIR := $(QVL_ROOT_PATH)/qvl_token
QVL_LIB_COMMON_OBJS := $(QVL_TOKEN_DIR)/ec_key.o
endif

######## Enclave Settings ########

ifeq ($(MODE), SIM)
	TRTS_NAME := sgx_trts_sim
	SERVICE_NAME := sgx_tservice_sim
else
ifndef SERVTD_ATTEST
	TRTS_NAME := sgx_trts
	SERVICE_NAME := sgx_tservice
endif
endif
CRYPTO_LIB_NAME := sgx_tcrypto

ifdef SERVTD_ATTEST
	# Service TD glue instead of the QvE ECALL glue; QvlCore comes from QVL's qvl_core_servtd archive.
	QVE_FILES := $(QVE_DIR)/servtd_qve.cpp $(QVE_DIR)/servtd_qve_utils.cpp
	QVE_C_FILES := $(DCAP_QG_DIR)/quote_wrapper/servtd_attest/servtd_utils.c

QVE_OBJS := $(QVE_FILES:.cpp=.o) $(QVE_C_FILES:.c=.o)
else
QVE_FILES := $(QVL_CORE_DIR)/qve_logic.cpp $(QVL_CORE_DIR)/qvl_core.cpp $(QVL_CORE_DIR)/qvl_utils.cpp
QVE_FILES += $(QVE_DIR)/qve.cpp $(QVL_TOKEN_DIR)/qvl_token.cpp $(QVL_TOKEN_DIR)/qvl_token_utils.cpp
QVE_OBJS := $(QVE_FILES:.cpp=.o)
endif

ifdef SERVTD_ATTEST
	QVE_NAME := libqve.so
	QVE_STATIC_NAME := libqve.a
else
	QVE_NAME := qve.so
endif
SIGNED_QVE_NAME := libsgx_qve$(if $(FIPS),-fips).signed.so
QVE_CONFIG_FILE := $(QVE_DIR)/linux/config$(if $(FIPS),.fips).xml

QVE_VER:= $(shell awk '$$2 ~ /QVE_VERSION/ { print substr($$3, 2, length($$3) - 2); }' $(DCAP_QG_DIR)/common/inc/internal/se_version.h)


# Absolute, as the Service TD build also passes these flags to QVL's make, which runs in QVL's directory.
ENCLAVE_INC_PATH := $(COMMON_INCLUDE) -I$(CURDIR)/Include -I$(CURDIR)/$(QVE_DIR)

ifdef SERVTD_ATTEST
	ENCLAVE_INC_PATH += $(addprefix -I,$(QVL_INCLUDE_DIRS))
	ENCLAVE_INC_PATH += -I$(DCAP_QV_DIR)/dcap_quoteverify/inc -I$(DCAP_QG_DIR)/quote_wrapper/tdx_verify -I$(DCAP_QG_DIR)/quote_wrapper/servtd_attest/inc
else
	ENCLAVE_INC_PATH += -I$(QVL_CORE_DIR) -I$(QVL_CORE_DIR)/include -I$(QVL_TOKEN_DIR)
endif
ifeq ($(DEBUG), 1)
    ENCLAVE_CFLAGS += -O0 -ggdb -g
endif


ifdef SERVTD_ATTEST
ENCLAVE_CFLAGS += $(ENCLAVE_INC_PATH) -fPIC -D_FORTIFY_SOURCE=$(FORTIFY_SOURCE_VAL)
else
ENCLAVE_CFLAGS += $(ENCLAVE_INC_PATH) -fpie -fpic -D_FORTIFY_SOURCE=$(FORTIFY_SOURCE_VAL)
endif

ifneq ($(DEBUG), 1)
    ENCLAVE_CFLAGS += -ffunction-sections -fdata-sections
endif


ENCLAVE_CFLAGS += -fstack-protector-strong -fstack-clash-protection

ENCLAVE_CXXFLAGS += $(ENCLAVE_CFLAGS) -std=c++17 -DSGX_TRUSTED -DSGX_JWT -DPICOJSON_USE_LOCALE=0


ifdef SERVTD_ATTEST
ENCLAVE_LDFLAGS := -Wl,-z,relro,-z,now,-z,noexecstack -shared \
				   -Wl,--no-undefined -nostdlib -nodefaultlibs -nostartfiles \
				   -L$(SERVTD_ATTEST_STD_LIB_PATH) -L$(SGXSSL_PACKAGE_PATH)/lib64 \
				   -Wl,--whole-archive -l$(SGXSSL_TLIB) -Wl,--no-whole-archive \
				   -Wl,--start-group -lsgx_tstdc -lsgx_tcxx -l$(SGXSSL_TCRYPTO) -l$(CRYPTO_LIB_NAME) -Wl,--end-group \
				   -Wl,-Bstatic -Wl,-Bsymbolic -Wl,--no-undefined -Wl,--gc-sections \
				   -Wl,--export-dynamic -Wl,-Map,qve.map \
				   -Wl,--defsym,__ImageBase=0  \
				   -Wl,--build-id		\
				   -Wl,-Bdynamic -L$(SERVTD_ATTEST_BUILD_DIR) -ltdx_verify \
				   -Wl,-L/lib/x86_64-linux-gnu/ -lc \
				   -Wl,--version-script=$(QVE_DIR)/linux/qve_migration.lds
else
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
endif


.PHONY: all PREPARE_SGX_SSL prepare

prepare:
	+$(MAKE) -C $(DCAP_EXTERNAL_DIR) preparation

ifdef SERVTD_ATTEST
all: $(QVE_NAME) PREPARE_SGX_SSL
else
all: qve-logic-tests PREPARE_SGX_SSL prepare
	$(MAKE) install_lib
endif

qve-logic-tests:
	+@$(MAKE) -C Test

$(BUILD_DIR):
	@$(MKDIR) $@

PREPARE_SGXSSL := ../../QuoteVerification/prepare_sgxssl.sh
SGXSSL_HEADER_CHECK := $(SGXSSL_PACKAGE_PATH)/include/openssl/opensslconf.h
PREPARE_SGX_SSL:
ifdef SERVTD_ATTEST
	@test -f $(SGXSSL_PACKAGE_PATH)/lib64/lib$(SGXSSL_TCRYPTO).a && test -f $(SGXSSL_PACKAGE_PATH)/lib64/lib$(SGXSSL_TLIB).a && test -f $(SGXSSL_HEADER_CHECK) || export MAKE_PARALLEL_JOBS=$(MAKE_PARALLEL_JOBS); $(PREPARE_SGXSSL) SERVTD_ATTEST
else
	@test -f $(SGXSSL_PACKAGE_PATH)/lib64/lib$(SGXSSL_TCRYPTO).a && test -f $(SGXSSL_PACKAGE_PATH)/lib64/lib$(SGXSSL_TLIB).a && test -f $(SGXSSL_HEADER_CHECK) || export MAKE_PARALLEL_JOBS=$(MAKE_PARALLEL_JOBS); $(PREPARE_SGXSSL) $(if $(FIPS),FIPS)
endif

$(SGXSSL_HEADER_CHECK): PREPARE_SGX_SSL

install_lib: $(SIGNED_QVE_NAME) | $(BUILD_DIR)
	 @$(CP) $(SIGNED_QVE_NAME) $(BUILD_DIR)

######## Enclave Objects ########

ifndef SERVTD_ATTEST
$(QVL_TOKEN_DIR)/ec_key.o: $(QVL_TOKEN_DIR)/ec_key.cpp
	@$(CXX) $(ENCLAVE_CXXFLAGS) $(QVL_LIB_INC) -c $< -o $@
	@echo "CXX  <=  $<"
endif

$(QVL_LIB_OBJS): %.o: %.cpp $(SGXSSL_HEADER_CHECK)
	@$(CXX) $(SGX_COMMON_CXXFLAGS) $(ENCLAVE_CXXFLAGS) $(QVL_LIB_INC) -c $< -o $@
	@echo "CXX  <=  $<"

$(QVL_PARSER_OBJS): %.o: %.cpp $(SGXSSL_HEADER_CHECK)
	@$(CXX) $(SGX_COMMON_CXXFLAGS) $(ENCLAVE_CXXFLAGS) $(QVL_PARSER_INC) -c $< -o $@
	@echo "CXX  <=  $<"

ifndef SERVTD_ATTEST
$(QVE_DIR)/qve_t.h: $(QVE_DIR)/qve.edl $(SGX_EDGER8R)
	$(SGX_EDGER8R) --trusted $< --trusted-dir $(dir $@) $(addprefix --search-path ,$(SGX_SDK)/include $(addprefix $(SGXSSL_PACKAGE_PATH)/include/,. $(if $(FIPS),,no)filefunc))
	@echo "GEN  =>  $@"

$(QVE_DIR)/qve_t.c: $(QVE_DIR)/qve_t.h

$(QVE_DIR)/qve_t.o: $(QVE_DIR)/qve_t.c
	@$(CC) $(SGX_COMMON_CFLAGS) $(ENCLAVE_CFLAGS) -c $< -o $@
	@echo "CC   <=  $<"
endif

ifdef SERVTD_ATTEST
$(QVE_FILES:.cpp=.o): %.o: %.cpp $(SGXSSL_HEADER_CHECK)
else
$(QVE_FILES:.cpp=.o): %.o: %.cpp $(QVE_DIR)/qve_t.h $(SGXSSL_HEADER_CHECK)
endif
	@$(CXX) $(SGX_COMMON_CXXFLAGS) $(ENCLAVE_CXXFLAGS) $(if $(FIPS),-DSGXSSL_FIPS) $(if $(SERVTD_ATTEST),,$(QVL_LIB_INC) -I$(QVL_SRC_PATH)) -c $< -o $@
	@echo "CXX  <=  $<"

ifdef SERVTD_ATTEST
$(QVE_C_FILES:.c=.o):$(QVE_C_FILES)
	$(CC) $(SGX_COMMON_CFLAGS) $(ENCLAVE_CFLAGS) -c $< -o $@
endif

ifdef SERVTD_ATTEST
.PHONY: qvl_core_servtd install_objs
qvl_core_servtd: $(SGXSSL_HEADER_CHECK)
	+$(MAKE) -C $(QVL_ROOT_PATH) qvl_core_servtd OUT_DIR=$(QVL_SERVTD_OUT_DIR) CXX="$(CXX)" AR="$(AR)" \
		SGX_COMMON_CXXFLAGS="$(SGX_COMMON_CXXFLAGS)" ENCLAVE_CXXFLAGS="$(ENCLAVE_CXXFLAGS)" QVL_EXTERNAL_INC= \
		JWT_CPP_INC_PATH=$(DCAP_EXTERNAL_DIR)/jwt-cpp/include

# The rm drops objects left by older builds, which compiled QvlCore here; servtd_attest's *.o glob would pick them up.
install_objs: $(QVE_OBJS) qvl_core_servtd
	if [ ! -d "$(SERVTD_ATTEST_BUILD_DIR)" ]; then mkdir -p '$(SERVTD_ATTEST_BUILD_DIRs)';fi
	@rm -f $(addprefix $(SERVTD_ATTEST_BUILD_DIR)/,qve_logic.o qvl_core.o qvl_utils.o qvl_core_servtd.o)
	$(CP) $(QVE_OBJS) $(SERVTD_ATTEST_BUILD_DIR)
endif

ifdef SERVTD_ATTEST
$(QVE_NAME): $(QVE_OBJS) qvl_core_servtd
	if [ ! -d "$(SERVTD_ATTEST_BUILD_DIR)" ]; then mkdir -p '$(SERVTD_ATTEST_BUILD_DIR)';fi
	@$(CXX) $(QVE_OBJS) -Wl,--whole-archive $(QVL_SERVTD_LIB) -Wl,--no-whole-archive -shared -o $(SERVTD_ATTEST_BUILD_DIR)/$@ $(ENCLAVE_LDFLAGS) $(ENCLAVE_CXXFLAGS)
else
$(QVE_NAME): $(QVE_OBJS) $(QVE_DIR)/qve_t.o $(QVL_PARSER_OBJS) $(QVL_LIB_OBJS) $(QVL_LIB_COMMON_OBJS)
	@$(CXX) $^ -o $@ $(ENCLAVE_LDFLAGS) $(ENCLAVE_CXXFLAGS) -Wl,-soname=${SIGNED_QVE_NAME}.$(call get_major_version,QVE_VERSION)
	$(STRIP) --strip-unneeded --remove-section=.comment --remove-section=.note $@
endif
	@echo "LINK =>  $@"

$(SIGNED_QVE_NAME): $(QVE_NAME) $(QVE_CONFIG_FILE)
	@$(SGX_ENCLAVE_SIGNER) sign -key $(QVE_DIR)/../../dep/dcap_ae_test_key.pem -enclave $< -out $@ -config $(QVE_CONFIG_FILE)
	@echo "SIGN =>  $@"

print-% : ; @echo $* = $($*)

.PHONY: clean SGXSSL_clean

clean:
	@echo "Cleaning objects"
	@rm -rf $(QVL_PARSER_OBJS) $(QVL_LIB_OBJS) $(QVL_LIB_COMMON_OBJS)
	@rm -f .config_* $(QVE_NAME) $(SIGNED_QVE_NAME) $(QVE_DIR)/str_to_time.o $(QVE_DIR)/bionic_localtime.o $(QVE_OBJS) $(QVE_DIR)/qve_t.* $(QVE_DIR)/*.d
	@rm -f *.map
	@rm -f $(SERVTD_ATTEST_BUILD_DIR)/$(QVE_NAME)
	@rm -rf $(QVL_SERVTD_OUT_DIR)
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
