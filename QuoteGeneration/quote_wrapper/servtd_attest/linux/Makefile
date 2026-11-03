#
# Copyright(c) 2011-2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

######## Basic Settings ########
include ../../../../QuoteVerification/buildenv.mk
QG_ATTEST_DIR = $(DCAP_QG_DIR)/quote_wrapper/tdx_attest
QG_VERIFICATION_DIR = $(DCAP_QG_DIR)/quote_wrapper/tdx_verify
QV_QVE_DIR = $(DCAP_QV_DIR)/../ae/QvE
QV_QVE_INC_DIR = $(QV_QVE_DIR)/Include

######## SERVTD_ATTEST Settings ########
ifeq ($(DEBUG), 1)
        SGXSSL_TLIB = sgx_tsgxssld
        SGXSSL_TCRYPTO = sgx_tsgxssl_cryptod
else
        SGXSSL_TLIB = sgx_tsgxssl
        SGXSSL_TCRYPTO = sgx_tsgxssl_crypto
endif

RDRAND_DIR = $(SERVTD_ATTEST_LINUX_TRUNK_ROOT_PATH)/external/rdrand
RDRAND_LIB_DIR = $(RDRAND_DIR)/src
RDRAND_MAKEFILE := $(RDRAND_LIB_DIR)/Makefile

Servtd_Attest_Include := -I$(SERVTD_ATTEST_STD_INC_PATH) \
						-I$(SERVTD_ATTEST_STD_INC_PATH)/tlibc \
						-I$(SERVTD_ATTEST_STD_INC_PATH)/../../sdk/tlibcxx/include \
						-I$(SERVTD_ATTEST_STD_INC_PATH)/internal \
						-I$(RDRAND_DIR) \
						-I$(DCAP_QG_DIR)/quote_wrapper/common/inc \
						-I$(QV_QVE_INC_DIR)

CPP_Files := ../servtd_attest_wrapper.cpp $(SERVTD_ATTEST_STD_INC_PATH)/../src/sgx_read_rand.cpp
CPP_Objects := $(CPP_Files:.cpp=.o)

ServTd_Attest_Static_Lib_Name := libservtd_attest.a

.PHONY: all
all: install_lib

install_lib: $(ServTd_Attest_Static_Lib_Name) | $(SERVTD_ATTEST_BUILD_DIR)
	@$(CP) $(ServTd_Attest_Static_Lib_Name) $|

$(SERVTD_ATTEST_BUILD_DIR):
	@$(MKDIR) $@ 

$(CPP_Objects): %.o: %.cpp
	$(CXX) $(Servtd_Attest_Include) $(SERVTD_ATTEST_CXXFLAGS) -Werror -c $< -o $@
	@echo "CXX  <=  $<"

submodule:
	+$(MAKE) -C $(QG_ATTEST_DIR)/linux -f Makefile.servtd_attest
	+$(MAKE) -C $(QG_VERIFICATION_DIR)/linux
	+$(MAKE) -C $(QV_QVE_DIR) SERVTD_ATTEST=1 install_objs

$(RDRAND_MAKEFILE):
	@cd $(RDRAND_LIB_DIR) && ./configure CFLAGS=-fPIC && cd -

RDRAND: $(RDRAND_MAKEFILE)
	+$(MAKE) -C $(RDRAND_LIB_DIR)

QGS_MSG_LIB:
	+$(MAKE) -C ../../qgs_msg_lib/linux

# The QVL archive goes in with an MRI addlib: it keeps both JsonParser.o members, which `ar x` would not.
$(ServTd_Attest_Static_Lib_Name): $(CPP_Objects) submodule RDRAND QGS_MSG_LIB
	@$(MKDIR) $(SERVTD_ATTEST_BUILD_DIR)/.libqgs_msg/ $(SERVTD_ATTEST_BUILD_DIR)/.librdrand/ $(SERVTD_ATTEST_BUILD_DIR)/.tsgxssl $(SERVTD_ATTEST_BUILD_DIR)/.tsgxssl_crypto
	@$(RM) -f $(SERVTD_ATTEST_BUILD_DIR)/.libqgs_msg/* && cd $(SERVTD_ATTEST_BUILD_DIR)/.libqgs_msg && $(AR) x ../../../../quote_wrapper/qgs_msg_lib/linux/libqgs_msg.a && cd -
	@$(RM) -f $(SERVTD_ATTEST_BUILD_DIR)/.librdrand/* && cd $(SERVTD_ATTEST_BUILD_DIR)/.librdrand && $(AR) x $(RDRAND_LIB_DIR)/librdrand.a && cd -
	@$(RM) -f $(SERVTD_ATTEST_BUILD_DIR)/.tsgxssl/* && cd $(SERVTD_ATTEST_BUILD_DIR)/.tsgxssl && $(AR) x $(SGXSSL_PACKAGE_PATH)/lib64/lib$(SGXSSL_TLIB).a && cd -
	@$(RM) -f $(SERVTD_ATTEST_BUILD_DIR)/.tsgxssl_crypto/* && cd $(SERVTD_ATTEST_BUILD_DIR)/.tsgxssl_crypto && $(AR) x $(SGXSSL_PACKAGE_PATH)/lib64/lib$(SGXSSL_TCRYPTO).a && cd -

	@$(RM) -f $@
	$(CP) $(SERVTD_ATTEST_STD_LIB_PATH)/libsgx_tstdc.a $@
	$(AR) qD $@ \
	$(SERVTD_ATTEST_STD_LIB_PATH)/.tlibthread/*.o \
	$(SERVTD_ATTEST_STD_LIB_PATH)/.tsafecrt/*.o \
	$(SERVTD_ATTEST_STD_LIB_PATH)/.tsetjmp/*.o \
	$(SERVTD_ATTEST_STD_LIB_PATH)/.tmm_rsrv/*.o \
	$(SERVTD_ATTEST_STD_LIB_PATH)/.tlibcxx/*.o \
	$(SERVTD_ATTEST_STD_LIB_PATH)/.cpprt/*.o \
	$(SERVTD_ATTEST_BUILD_DIR)/.libqgs_msg/*.o \
	$(SERVTD_ATTEST_BUILD_DIR)/.librdrand/*.o \
	$(CPP_Objects) \
	$(SERVTD_ATTEST_BUILD_DIR)/*.o \
	$(SERVTD_ATTEST_BUILD_DIR)/.tsgxssl/*.o \
	$(SERVTD_ATTEST_BUILD_DIR)/.tsgxssl_crypto/*.o
	printf 'open $@\naddlib $(QVL_SERVTD_LIB)\nsave\nend\n' | $(AR) -M


.PHONY: clean
clean:
	+$(MAKE) -C $(QG_ATTEST_DIR)/linux -f Makefile.servtd_attest clean
	+$(MAKE) -C $(QG_VERIFICATION_DIR)/linux clean
	+$(MAKE) -C $(QV_QVE_DIR) SERVTD_ATTEST=1 clean
	if [ -e "$(RDRAND_LIB_DIR)/Makefile" ]; then $(MAKE) -C $(RDRAND_LIB_DIR) clean; fi
	@rm -rf $(CPP_Objects)
	@rm -rf $(ServTd_Attest_Static_Lib_Name)
	@rm -rf $(SERVTD_ATTEST_BUILD_DIR)

# For Test
#
# NOTE: the test binaries below are built with "-z norelro".
# Commit 5026b5303 in the SGX repository placed the tlibc heap anchor
# (heap_base) in .data.rel.ro for the SERVTD_ATTEST build, where it had
# previously been a plain writable global. The anchor is set at runtime
# via set_heap_base()/init_heap() with a caller-supplied heap. The
# intended consumer is a freestanding TD payload with no loader, so the
# anchor's page stays writable when that runtime write happens. A hosted
# ELF test, by contrast, has ld.so freeze RELRO read-only at load,
# before .preinit_array runs init_heap -- so the init-time write to
# heap_base would fault (SIGSEGV). Disabling RELRO restores that "init
# before freeze" ordering. This affects only the test shared library
# (libservtd_attest.so, used by test_app) and test_app_static; libservtd_attest.a is unchanged.
ServTd_Attest_Lib_Name := libservtd_attest.so

Servtd_Attest_External_Lib := -lqgs_msg -lsgx_tstdc -lsgx_tcxx -lrdrand -l$(SGXSSL_TCRYPTO)

Servtd_Attest_LDFLAGS := $(SERVTD_ATTEST_LDFLAGS) \
	-L$(SERVTD_ATTEST_STD_LIB_PATH) \
	-L$(SERVTD_ATTEST_LINUX_TRUNK_ROOT_PATH)/external/rdrand/lib/linux/x64 \
	-L$(SGXSSL_PACKAGE_PATH)/lib64/ \
	-L../../qgs_msg_lib/linux \
	-L$(RDRAND_LIB_DIR) \
	-Wl,-z,norelro,-z,now,-z,noexecstack -fPIC \
	-Wl,--gc-sections \
	-Wl,--whole-archive -l$(SGXSSL_TLIB) \
	-Wl,--no-whole-archive \
	-Wl,--start-group $(Servtd_Attest_External_Lib) -Wl,--end-group \
	-Wl,-Map,servtd_attest.map \
	-Wl,--defsym,__ImageBase=0  \
	-Wl,--build-id		\
	-Wl,--version-script=servtd_attest_wrapper.lds -Wl,-rpath,'$$ORIGIN'

$(ServTd_Attest_Lib_Name): $(CPP_Objects) submodule
	$(CXX) $(CPP_Objects) $(SERVTD_ATTEST_BUILD_DIR)/*.o -Wl,--whole-archive $(QVL_SERVTD_LIB) -Wl,--no-whole-archive $(Servtd_Attest_LDFLAGS) -shared -o $@

test_app_static: $(ServTd_Attest_Static_Lib_Name)
	$(CXX) -fpie -pie -I../inc -I../../common/inc -I$(SERVTD_ATTEST_LINUX_TRUNK_ROOT_PATH)/common/inc -I$(QV_QVE_INC_DIR) ../test_servtd_attest.cpp -L. -Wl,-Bstatic -lservtd_attest -Wl,-Bdynamic \
	-Wl,-z,norelro \
	-Wl,--defsym,__ImageBase=0 -Wl,--gc-sections -g -O0 -ggdb -o $@

test_app: $(ServTd_Attest_Lib_Name)
	$(CXX) -fpie -pie -I../inc -I../../common/inc -I$(SERVTD_ATTEST_LINUX_TRUNK_ROOT_PATH)/common/inc -I$(QV_QVE_INC_DIR) ../test_servtd_attest.cpp -L. -lservtd_attest -Wl,-rpath,'$$ORIGIN' -g -O0 -ggdb -fpermissive -o $@

test_clean:
	@rm -rf $(ServTd_Attest_Lib_Name) *.map
	@rm test_app_static test_app
