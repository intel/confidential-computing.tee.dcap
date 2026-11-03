#
# Copyright(c) 2011-2025 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

CUR_MKFILE:= $(lastword $(MAKEFILE_LIST))
include version.mk

.PHONY: all dcap opt_check_failed clean rebuild pce_logic tdx_logic tdx_qgs tdx_attest qe3_logic qcnl_wrapper qpl_wrapper qve_wrapper

all: dcap

#--------------------------------------------------------------------------------------
# Function: get_distr_info
# Arguments: 1: the grep keyword to be searched from /etc/os-release
# Returns: Return the value for the Linux distribution info corresponding to the keyword
#---------------------------------------------------------------------------------------
get_distr_info = $(patsubst "%",%,$(shell grep $(1) /etc/os-release 2> /dev/null | awk -F'=' '{print $$2}'))

DISTR_ID := $(call get_distr_info, '^ID=')
DISTR_VER := $(call get_distr_info, '^VERSION_ID=')

# DCAP requires prebuilt enclaves.
CHECK_OPT :=
ifeq ("$(wildcard psw/ae/data/prebuilt/*.signed.so)", "")
CHECK_OPT := opt_check_failed
endif

dcap: tdx_logic tdx_qgs tdx_attest $(CHECK_OPT) pce_logic qe3_logic qcnl_wrapper qpl_wrapper qve_wrapper

opt_check_failed:
	@echo "Please run download_prebuilt.sh before compiling"
	@echo "Exiting......"
	@exit 3

pce_logic:
	+$(MAKE) -C pce_wrapper/linux

qe3_logic: pce_logic
	+$(MAKE) -C quote_wrapper/ql/linux

qcnl_wrapper:
	+$(MAKE) -C qcnl/linux

qpl_wrapper: qcnl_wrapper
	+$(MAKE) -C qpl/linux

qve_wrapper:
	+$(MAKE) -C ../QuoteVerification

# Deprecated: the Service TD attestation library moved to
# QuoteVerification/servtd. These forwarders, and the copy of the archive to its
# old location (which MigTD and linux-sgx `make servtd_attest` link from), are
# kept for one release and will then be removed.
SERVTD_ATTEST_OLD_LIB_DIR := quote_wrapper/servtd_attest/linux
SERVTD_ATTEST_NEW_LIB_DIR := ../QuoteVerification/servtd/lib/linux

servtd_attest:
	$(warning DEPRECATION: 'make -C QuoteGeneration servtd_attest' will be removed in the next release.)
	$(warning DEPRECATION:   build with:  make -C QuoteVerification servtd)
	$(warning DEPRECATION:   link from:   QuoteVerification/servtd/lib/linux/libservtd_attest.a)
	$(warning DEPRECATION:   headers:     QuoteVerification/servtd/lib/inc (servtd_attest.h))
	$(warning DEPRECATION:   QuoteGeneration/$(SERVTD_ATTEST_OLD_LIB_DIR)/libservtd_attest.a is a copy that goes away with this target.)
	+$(MAKE) -C ../QuoteVerification servtd
	@mkdir -p $(SERVTD_ATTEST_OLD_LIB_DIR)
	cp -f $(SERVTD_ATTEST_NEW_LIB_DIR)/libservtd_attest.a $(SERVTD_ATTEST_OLD_LIB_DIR)/

.PHONY: servtd_attest_test_app
servtd_attest_test_app: servtd_attest
	$(warning DEPRECATION: 'make -C QuoteGeneration servtd_attest_test_app' will be removed in the next release; use 'make -C QuoteVerification servtd_test_app' (test apps are built in QuoteVerification/servtd/lib/linux).)
	+$(MAKE) -C ../QuoteVerification servtd_test_app

.PHONY: deb_sgx_dcap_ql_pkg
deb_sgx_dcap_ql_pkg: $(CHECK_OPT) pce_logic qe3_logic
	./installer/linux/deb/libsgx-dcap-ql/build.sh

.PHONY: deb_sgx_dcap_quote_verify_pkg
deb_sgx_dcap_quote_verify_pkg: $(CHECK_OPT) qve_wrapper
	./installer/linux/deb/libsgx-dcap-quote-verify/build.sh

.PHONY: deb_sgx_dcap_default_qpl_pkg
deb_sgx_dcap_default_qpl_pkg: qcnl_wrapper qpl_wrapper
	./installer/linux/deb/libsgx-dcap-default-qpl/build.sh

.PHONY: deb_sgx_dcap_pccs_pkg
deb_sgx_dcap_pccs_pkg:
	+$(MAKE) -C pccs deb_sgx_dcap_pccs_pkg PCCS_VERSION=$(DCAP_VER)

.PHONY: deb_pccs_admin_tool_pkg
deb_pccs_admin_tool_pkg:
	+$(MAKE) -C pccs deb_pccs_admin_tool_pkg PCCS_ADMIN_TOOL_VERSION=$(DCAP_VER)

.PHONY: deb_sgx_ae_qe3_pkg
deb_sgx_ae_qe3_pkg: $(CHECK_OPT)
	./installer/linux/deb/libsgx-ae-qe3/build.sh

.PHONY: deb_sgx_ae_id_enclave_pkg
deb_sgx_ae_id_enclave_pkg: $(CHECK_OPT)
	./installer/linux/deb/libsgx-ae-id-enclave/build.sh

.PHONY: deb_sgx_ae_qve_pkg
deb_sgx_ae_qve_pkg: $(CHECK_OPT)
	./installer/linux/deb/libsgx-ae-qve/build.sh

.PHONY: deb_sgx_ae_tdqe_pkg deb_sgx_tdx_logic_pkg deb_sgx_tdx_qgs_pkg deb_sgx_tdx_attest_pkg
ifeq ($(DISTR_ID)$(DISTR_VER),ubuntu18.04)
deb_sgx_ae_tdqe_pkg:
	echo "Skip tdqe in ubuntu 18.04"
tdx_logic deb_sgx_tdx_logic_pkg:
	echo "Skip tdx_logic in ubuntu 18.04"
tdx_qgs deb_sgx_tdx_qgs_pkg:
	echo "Skip tdx_qgs in ubuntu 18.04"
tdx_attest deb_sgx_tdx_attest_pkg:
	echo "Skip tdx_attest in ubuntu 18.04"
else
qgs_msg_lib:
	+$(MAKE) -C quote_wrapper/qgs_msg_lib/linux
tdx_logic: pce_logic
	+$(MAKE) -C quote_wrapper/tdx_quote/linux
tdx_qgs: tdx_logic qgs_msg_lib
	+$(MAKE) -C quote_wrapper/qgs
tdx_attest: qgs_msg_lib
	+$(MAKE) -C quote_wrapper/tdx_attest/linux
deb_sgx_ae_tdqe_pkg: $(CHECK_OPT)
	./installer/linux/deb/libsgx-ae-tdqe/build.sh
deb_sgx_tdx_logic_pkg: tdx_logic
	./installer/linux/deb/libsgx-tdx-logic/build.sh
deb_sgx_tdx_qgs_pkg: tdx_qgs
	./installer/linux/deb/tdx-qgs/build.sh
deb_sgx_tdx_attest_pkg: tdx_attest
	./installer/linux/deb/libtdx-attest/build.sh
endif

.PHONY: deb_sgx_qe3_logic_pkg
deb_sgx_qe3_logic_pkg: qe3_logic
	./installer/linux/deb/libsgx-qe3-logic/build.sh

.PHONY: deb_sgx_pce_logic_pkg
deb_sgx_pce_logic_pkg: pce_logic
	./installer/linux/deb/libsgx-pce-logic/build.sh

.PHONY: deb_sgx_pck_id_retrieval_tool_pkg
deb_sgx_pck_id_retrieval_tool_pkg:
	+$(MAKE) -C ../tools/PCKRetrievalTool/
	../tools/PCKRetrievalTool/installer/deb/sgx-pck-id-retrieval-tool/build.sh

.PHONY: deb_sgx_ra_service_pkg
deb_sgx_ra_service_pkg:
	+$(MAKE) -C ../tools/SGXPlatformRegistration/ deb_pkg

.PHONY: deb_tee_appraisal_tool_pkg
deb_tee_appraisal_tool_pkg:
	+$(MAKE) -C ../QuoteVerification tee_appraisal_tool
	./installer/linux/deb/tee-appraisal-tool/build.sh

.PHONY: deb_sgx_ae_qae_pkg
deb_sgx_ae_qae_pkg: $(CHECK_OPT)
	./installer/linux/deb/libsgx-ae-qae/build.sh

.PHONY: deb_pkg
deb_pkg: deb_sgx_pce_logic_pkg deb_sgx_qe3_logic_pkg deb_sgx_dcap_ql_pkg deb_sgx_dcap_quote_verify_pkg \
         deb_sgx_dcap_default_qpl_pkg deb_sgx_dcap_pccs_pkg deb_sgx_ae_qe3_pkg deb_sgx_ae_tdqe_pkg deb_sgx_ae_id_enclave_pkg \
         deb_sgx_ae_qve_pkg deb_sgx_tdx_logic_pkg deb_sgx_tdx_qgs_pkg deb_sgx_tdx_attest_pkg \
         deb_sgx_pck_id_retrieval_tool_pkg deb_sgx_ra_service_pkg deb_tee_appraisal_tool_pkg \
         deb_pccs_admin_tool_pkg deb_sgx_ae_qae_pkg
	@$(RM) ./installer/linux/deb/*.deb ./installer/linux/deb/*.ddeb
	cp `find ./installer/linux/deb/ -name "*.deb" -o -name "*.ddeb"` ./installer/linux/deb/
	cp `find ../tools/PCKRetrievalTool/installer/deb/ -name "*.deb" -o -name "*.ddeb"` ./installer/linux/deb/
	cp `find ../tools/SGXPlatformRegistration/build/release/installer/ -name "*.deb" -o -name "*.ddeb"` ./installer/linux/deb/
	cp `find ./pccs/build_infrastructure/installer/linux/deb/ -name "*.deb" -o -name "*.ddeb"` ./installer/linux/deb/

.PHONY: rpm_sgx_dcap_ql_pkg
rpm_sgx_dcap_ql_pkg: $(CHECK_OPT) pce_logic qe3_logic qve_wrapper
	./installer/linux/rpm/libsgx-dcap-ql/build.sh

.PHONY: rpm_sgx_dcap_default_qpl_pkg
rpm_sgx_dcap_default_qpl_pkg: qcnl_wrapper qpl_wrapper
	./installer/linux/rpm/libsgx-dcap-default-qpl/build.sh

.PHONY: rpm_sgx_dcap_pccs_pkg
rpm_sgx_dcap_pccs_pkg:
	+$(MAKE) -C pccs rpm_sgx_dcap_pccs_pkg PCCS_VERSION=$(DCAP_VER)

.PHONY: rpm_pccs_admin_tool_pkg
rpm_pccs_admin_tool_pkg:
	+$(MAKE) -C pccs rpm_pccs_admin_tool_pkg PCCS_ADMIN_TOOL_VERSION=$(DCAP_VER)

.PHONY: rpm_sgx_ae_qe3_pkg
rpm_sgx_ae_qe3_pkg: $(CHECK_OPT)
	./installer/linux/rpm/libsgx-ae-qe3/build.sh

.PHONY: rpm_sgx_ae_tdqe_pkg
rpm_sgx_ae_tdqe_pkg: $(CHECK_OPT)
	./installer/linux/rpm/libsgx-ae-tdqe/build.sh

.PHONY: rpm_sgx_ae_id_enclave_pkg
rpm_sgx_ae_id_enclave_pkg: $(CHECK_OPT)
	./installer/linux/rpm/libsgx-ae-id-enclave/build.sh

.PHONY: rpm_sgx_ae_qve_pkg
rpm_sgx_ae_qve_pkg: $(CHECK_OPT)
	./installer/linux/rpm/libsgx-ae-qve/build.sh

.PHONY: rpm_sgx_tdx_logic_pkg
rpm_sgx_tdx_logic_pkg: tdx_logic
	./installer/linux/rpm/libsgx-tdx-logic/build.sh

.PHONY: rpm_sgx_tdx_qgs_pkg
rpm_sgx_tdx_qgs_pkg: tdx_qgs
	./installer/linux/rpm/tdx-qgs/build.sh

.PHONY: rpm_sgx_tdx_attest_pkg
rpm_sgx_tdx_attest_pkg: tdx_attest
	./installer/linux/rpm/libtdx-attest/build.sh

.PHONY: rpm_sgx_dcap_quote_verify_pkg
rpm_sgx_dcap_quote_verify_pkg: qve_wrapper
	./installer/linux/rpm/libsgx-dcap-quote-verify/build.sh

.PHONY: rpm_sgx_qe3_logic_pkg
rpm_sgx_qe3_logic_pkg: qe3_logic
	./installer/linux/rpm/libsgx-qe3-logic/build.sh

.PHONY: rpm_sgx_pce_logic_pkg
rpm_sgx_pce_logic_pkg: pce_logic
	./installer/linux/rpm/libsgx-pce-logic/build.sh

.PHONY: rpm_sgx_pck_id_retrieval_tool_pkg
rpm_sgx_pck_id_retrieval_tool_pkg:
	+$(MAKE) -C ../tools/PCKRetrievalTool/
	../tools/PCKRetrievalTool/installer/rpm/sgx-pck-id-retrieval-tool/build.sh

.PHONY: rpm_sgx_ra_service_pkg
rpm_sgx_ra_service_pkg:
	+$(MAKE) -C ../tools/SGXPlatformRegistration/ rpm_pkg

.PHONY: rpm_tee_appraisal_tool_pkg
rpm_tee_appraisal_tool_pkg:
	+$(MAKE) -C ../QuoteVerification tee_appraisal_tool
	./installer/linux/rpm/tee-appraisal-tool/build.sh

.PHONY: rpm_sgx_ae_qae_pkg
rpm_sgx_ae_qae_pkg: $(CHECK_OPT)
	./installer/linux/rpm/libsgx-ae-qae/build.sh

.PHONY: rpm_pkg
rpm_pkg: rpm_sgx_dcap_ql_pkg rpm_sgx_dcap_default_qpl_pkg rpm_sgx_dcap_pccs_pkg rpm_sgx_ae_qe3_pkg rpm_sgx_ae_tdqe_pkg \
         rpm_sgx_ae_id_enclave_pkg rpm_sgx_ae_qve_pkg rpm_sgx_tdx_logic_pkg rpm_sgx_tdx_qgs_pkg rpm_sgx_tdx_attest_pkg \
         rpm_sgx_dcap_quote_verify_pkg rpm_sgx_pce_logic_pkg rpm_sgx_qe3_logic_pkg rpm_sgx_pck_id_retrieval_tool_pkg \
         rpm_sgx_ra_service_pkg rpm_tee_appraisal_tool_pkg rpm_pccs_admin_tool_pkg rpm_sgx_ae_qae_pkg
	@$(RM) ./installer/linux/rpm/*.rpm
	cp `find ./installer/linux/rpm/ -name "*.rpm"` ./installer/linux/rpm/
	cp `find ../tools/PCKRetrievalTool/installer/rpm/ -name "*.rpm"` ./installer/linux/rpm/
	cp `find ../tools/SGXPlatformRegistration/build/release/installer/ -name "*.rpm"`  ./installer/linux/rpm/
	cp `find ./pccs/build_infrastructure/installer/linux/rpm/ -name "*.rpm"`  ./installer/linux/rpm/

clean:
	+$(MAKE) -C pce_wrapper/linux clean
	+$(MAKE) -C quote_wrapper/ql/linux clean
	+$(MAKE) -C quote_wrapper/qgs clean
	+$(MAKE) -C quote_wrapper/tdx_quote/linux clean
	+$(MAKE) -C quote_wrapper/tdx_attest/linux clean
	+$(MAKE) -C ../QuoteVerification servtd_clean
	@$(RM) -r $(SERVTD_ATTEST_OLD_LIB_DIR)
	+$(MAKE) -C qcnl/linux clean
	+$(MAKE) -C qpl/linux clean
	+$(MAKE) -C ../QuoteVerification clean
	+$(MAKE) -C ../tools/PCKRetrievalTool clean
	+$(MAKE) -C ../tools/SGXPlatformRegistration clean
	+$(MAKE) -C pccs clean
	@$(RM) -r ./build/
	@$(RM) ./installer/linux/deb/*.deb
	@$(RM) ./installer/linux/deb/*.ddeb
	@$(RM) ./installer/linux/rpm/*.rpm
	./installer/linux/deb/libsgx-dcap-ql/clean.sh
	./installer/linux/deb/libsgx-dcap-quote-verify/clean.sh
	./installer/linux/deb/libsgx-ae-qe3/clean.sh
	./installer/linux/deb/libsgx-ae-tdqe/clean.sh
	./installer/linux/deb/libsgx-ae-id-enclave/clean.sh
	./installer/linux/deb/libsgx-ae-qve/clean.sh
	./installer/linux/deb/libsgx-pce-logic/clean.sh
	./installer/linux/deb/libsgx-qe3-logic/clean.sh
	./installer/linux/deb/libsgx-tdx-logic/clean.sh
	./installer/linux/deb/tdx-qgs/clean.sh
	./installer/linux/deb/libtdx-attest/clean.sh
	./installer/linux/deb/libsgx-dcap-default-qpl/clean.sh
	../tools/PCKRetrievalTool/installer/deb/sgx-pck-id-retrieval-tool/clean.sh
	./installer/linux/deb/tee-appraisal-tool/clean.sh
	./installer/linux/deb/libsgx-ae-qae/clean.sh
	./installer/linux/rpm/libsgx-dcap-ql/clean.sh
	./installer/linux/rpm/libsgx-ae-qe3/clean.sh
	./installer/linux/rpm/libsgx-ae-tdqe/clean.sh
	./installer/linux/rpm/libsgx-ae-id-enclave/clean.sh
	./installer/linux/rpm/libsgx-ae-qve/clean.sh
	./installer/linux/rpm/libsgx-dcap-quote-verify/clean.sh
	./installer/linux/rpm/libsgx-pce-logic/clean.sh
	./installer/linux/rpm/libsgx-qe3-logic/clean.sh
	./installer/linux/rpm/libsgx-tdx-logic/clean.sh
	./installer/linux/rpm/tdx-qgs/clean.sh
	./installer/linux/rpm/libtdx-attest/clean.sh
	./installer/linux/rpm/libsgx-dcap-default-qpl/clean.sh
	../tools/PCKRetrievalTool/installer/rpm/sgx-pck-id-retrieval-tool/clean.sh
	./installer/linux/rpm/tee-appraisal-tool/clean.sh
	./installer/linux/rpm/libsgx-ae-qae/clean.sh

rebuild:
	+$(MAKE) -f $(CUR_MKFILE) clean
	+$(MAKE) -f $(CUR_MKFILE)

# Unit tests are owned by the component that compiles the sources under test;
# this only fans out to them. QuoteVerification is driven from the top-level
# Makefile, so it is deliberately absent here. Recipe lines run one at a time,
# which keeps the shared external/gtest build from racing under `make -j`.
.PHONY: unittests test

unittests:
	+$(MAKE) -C pce_wrapper/linux               unittests
	+$(MAKE) -C quote_wrapper/quote/linux       unittests
	+$(MAKE) -C quote_wrapper/ql/linux          unittests
	+$(MAKE) -C quote_wrapper/tdx_quote/linux   unittests
	+$(MAKE) -C quote_wrapper/qgs_msg_lib/linux unittests
	+$(MAKE) -C qcnl/linux                      unittests
	+$(MAKE) -C qpl/linux                       unittests

test:
	+$(MAKE) -C pce_wrapper/linux               test
	+$(MAKE) -C quote_wrapper/quote/linux       test
	+$(MAKE) -C quote_wrapper/ql/linux          test
	+$(MAKE) -C quote_wrapper/tdx_quote/linux   test
	+$(MAKE) -C quote_wrapper/qgs_msg_lib/linux test
	+$(MAKE) -C qcnl/linux                      test
	+$(MAKE) -C qpl/linux                       test
