#
# Copyright(c) 2011-2025 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

CUR_MKFILE:= $(lastword $(MAKEFILE_LIST))
TOPDIR := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))

include $(TOPDIR)/QuoteGeneration/version.mk

ifeq ($(BUILD_SAMPLECODE), 1)
# Avoid parallel build for SGXPlatformRegistration to avoid build conflicts when ThirdParty target (from other Makefile(s))
.NOTPARALLEL: SGXPlatformRegistration PckClientTool SampleCode
.PHONY: all clean rebuild QuoteGeneration QuoteVerification PCKCertSelection PCKRetrievalTool SGXPlatformRegistration PckClientTool WinPle WinPleIntel SampleCode PoeTools
all: QuoteGeneration QuoteVerification PCKCertSelection PCKRetrievalTool SGXPlatformRegistration PckClientTool WinPle WinPleIntel ThirdParty SampleCode PoeTools
else
# Avoid parallel build for SGXPlatformRegistration to avoid build conflicts when ThirdParty target (from other Makefile(s))
.NOTPARALLEL: SGXPlatformRegistration PckClientTool
.PHONY: all clean rebuild QuoteGeneration QuoteVerification PCKCertSelection PCKRetrievalTool SGXPlatformRegistration PckClientTool WinPle WinPleIntel PoeTools
all: QuoteGeneration QuoteVerification PCKCertSelection PCKRetrievalTool SGXPlatformRegistration PckClientTool WinPle WinPleIntel ThirdParty PoeTools
endif

ThirdParty:
	+$(MAKE) -C external

QuoteGeneration: QuoteVerification
	+$(MAKE) -C QuoteGeneration

QuoteVerification:
	+$(MAKE) -C QuoteVerification

PCKCertSelection:
	+$(MAKE) -C tools/PCKCertSelection

PCKRetrievalTool: QuoteGeneration
	+$(MAKE) -C tools/PCKRetrievalTool

SGXPlatformRegistration: ThirdParty
	+$(MAKE) -C tools/SGXPlatformRegistration

PckClientTool:
	+$(MAKE) -C tools/PcsClientTool

PoeTools:
	+$(MAKE) -C tools/PoeTools POE_VERSION=$(DCAP_VER)

.PHONY: PoeTools_deb PoeTools_rpm
PoeTools_deb:
	+$(MAKE) -C tools/PoeTools deb POE_VERSION=$(DCAP_VER)

PoeTools_rpm:
	+$(MAKE) -C tools/PoeTools rpm POE_VERSION=$(DCAP_VER)

WinPle:
	+$(MAKE) -C driver/win/PLE

WinPleIntel:
	+$(MAKE) -C driver/win/PLE INTEL_SIGNED=1

SampleCode: QuoteGeneration
	export DCAP_LINUX_BUILD_DIR=$(TOPDIR)/QuoteGeneration/build/linux/ && $(MAKE) -C SampleCode/QuoteGenerationSample/
	export DCAP_LINUX_BUILD_DIR=$(TOPDIR)/QuoteGeneration/build/linux/ && $(MAKE) -C SampleCode/QuoteVerificationSample/

clean:
	+$(MAKE) -C external clean
	+$(MAKE) -C QuoteGeneration clean
	+$(MAKE) -C QuoteVerification clean
	+$(MAKE) -C tools/PCKCertSelection clean
	+$(MAKE) -C tools/PCKRetrievalTool clean
	+$(MAKE) -C tools/SGXPlatformRegistration clean
	+$(MAKE) -C tools/PcsClientTool clean
	+$(MAKE) -C tools/PoeTools clean
	+$(MAKE) -C driver/win/PLE clean
	+$(MAKE) -C driver/win/PLE INTEL_SIGNED=1 clean

rebuild:
	+$(MAKE) -f $(CUR_MKFILE) clean
	+$(MAKE) -f $(CUR_MKFILE) all


UT_DIRS := \
    ae/QvE/Test \
    QuoteVerification/dcap_quoteverify/linux/test \
    QuoteVerification/dcap_quoteverify/test \
    QuoteVerification/appraisal/common/test \
    QuoteVerification/qvl_test_wiring \
    QuoteGeneration/qcnl/test \
    QuoteGeneration/qpl/test \
    QuoteGeneration/quote_wrapper/qgs_msg_lib/test \
    QuoteGeneration/quote_wrapper/quote/test \
    QuoteGeneration/quote_wrapper/tdx_quote/test \
    QuoteGeneration/quote_wrapper/ql/test \
    QuoteGeneration/pce_wrapper/test \
    QuoteVerification/appraisal/qal/test \
    tools/SGXPlatformRegistration/test \
    tools/PoeTools_test_wiring

GLOBAL_COV_PATH       := $(TOPDIR)/build/coverage
GLOBAL_COV_INFO       := $(GLOBAL_COV_PATH)/coverage.info
GLOBAL_COV_FILTERED   := $(GLOBAL_COV_PATH)/coverage.filtered.info

LCOV     ?= lcov
GENHTML  ?= genhtml
LCOV_RC  ?= --rc branch_coverage=1
LCOV_IGN ?= --ignore-errors unused,empty,format,inconsistent,mismatch,negative,source

.PHONY: test coverage $(addprefix _ut-test-,$(UT_DIRS)) $(addprefix _ut-cov-,$(UT_DIRS))

# Serialize per-tree UT builds: each one re-enters external/gtest, which
# writes into shared build dirs and races under `make -j`.
.NOTPARALLEL: test coverage \
              $(addprefix _ut-test-,$(UT_DIRS)) \
              $(addprefix _ut-cov-,$(UT_DIRS))

test: $(addprefix _ut-test-,$(UT_DIRS))
	+$(MAKE) -C tools/PcsClientTool test

$(addprefix _ut-test-,$(UT_DIRS)): _ut-test-%:
	+$(MAKE) -C $* post-build

coverage: $(addprefix _ut-cov-,$(UT_DIRS))
	@command -v $(LCOV)    >/dev/null || { echo "lcov not found; install lcov"; exit 1; }
	@command -v $(GENHTML) >/dev/null || { echo "genhtml not found; install lcov"; exit 1; }
	@mkdir -p $(GLOBAL_COV_PATH)
	$(LCOV) $(LCOV_RC) $(LCOV_IGN) --capture --directory $(TOPDIR) \
	    --no-external --output-file $(GLOBAL_COV_INFO)
	$(LCOV) $(LCOV_RC) $(LCOV_IGN) --remove $(GLOBAL_COV_INFO) \
	    '*/Test/*' '*/test/*' '*/tests/*' '*/sgxssl/*' \
	    '*/QVL/Src/ThirdParty/*' '*/gtest/*' '*/gmock/*' '/usr/*' \
	    '*_u.c' '*_t.c' '*_u.h' '*_t.h' \
	    --output-file $(GLOBAL_COV_FILTERED)
	$(GENHTML) $(LCOV_RC) $(LCOV_IGN) --synthesize-missing --branch-coverage \
	    --legend --demangle-cpp \
	    --output-directory $(GLOBAL_COV_PATH)/html $(GLOBAL_COV_FILTERED)
	@echo
	@echo "Global branch coverage summary:"
	@$(LCOV) $(LCOV_RC) $(LCOV_IGN) --summary $(GLOBAL_COV_FILTERED)
	@echo "HTML report: $(GLOBAL_COV_PATH)/html/index.html"

$(addprefix _ut-cov-,$(UT_DIRS)): _ut-cov-%:
	+$(MAKE) -C $* clean
	+$(MAKE) -C $* COVERAGE=1 post-build
