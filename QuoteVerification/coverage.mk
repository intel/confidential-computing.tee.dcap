# Copyright(c) 2026 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause
#
# Reusable gcov/lcov branch-coverage helpers for unit-test Makefiles.
#
# Usage from a Test/Makefile:
#   include <path-to>/QuoteVerification/coverage.mk     # after OBJ_PATH/DEST_PATH defined
#   CXXFLAGS += $(COVERAGE_CXXFLAGS)
#   LDFLAGS  += $(COVERAGE_LDFLAGS)
# The including Makefile must already provide:
#   - $(OBJ_SRC_PATH) : dir holding instrumented production .gcda files
#   - $(DEST_PATH)    : base output dir (used to derive $(COV_PATH))
#   - `clean` and `post-build` phony targets
#
# Then:
#   make COVERAGE=1            # instrumented build only
#   make coverage              # clean + instrumented build + tests + HTML report

ifeq ($(COVERAGE),1)
    # -O0 and the no-inline flags keep branch counters attached to source
    # lines as written; otherwise gcov collapses/duplicates branches and
    # the branch-coverage numbers become misleading.
    COVERAGE_CXXFLAGS := -O0 -g --coverage -fprofile-arcs -ftest-coverage \
                         -fno-inline -fno-inline-small-functions \
                         -fno-default-inline
    COVERAGE_LDFLAGS  := --coverage -lgcov
endif

COV_PATH     ?= $(DEST_PATH)/coverage
COV_INFO     := $(COV_PATH)/coverage.info
COV_FILTERED := $(COV_PATH)/coverage.filtered.info

LCOV     ?= lcov
GENHTML  ?= genhtml
# `branch_coverage` is the lcov 2.x name; `lcov_branch_coverage` from lcov 1.x
# is still accepted (with a deprecation warning). `--ignore-errors unused`
# lets lcov 2.x tolerate broad `--remove` patterns that match no files in a
# narrow capture.
LCOV_RC  ?= --rc branch_coverage=1
LCOV_IGN ?= --ignore-errors unused,empty,format,inconsistent,mismatch,negative,source

.PHONY: coverage
coverage:
	@command -v $(LCOV)    >/dev/null || { echo "lcov not found; install lcov"; exit 1; }
	@command -v $(GENHTML) >/dev/null || { echo "genhtml not found; install lcov"; exit 1; }
	$(MAKE) clean
	$(MAKE) COVERAGE=1 post-build
	@mkdir -p $(COV_PATH)
	$(LCOV) $(LCOV_RC) $(LCOV_IGN) --capture --directory $(OBJ_SRC_PATH) \
	    --output-file $(COV_INFO)
	$(LCOV) $(LCOV_RC) $(LCOV_IGN) --remove $(COV_INFO) \
	    '*/Test/*' '*/test/*' '*/tests/*' \
	    '*/external/*' '/usr/*' '*/gtest/*' '*/gmock/*' \
	    --output-file $(COV_FILTERED)
	$(GENHTML) $(LCOV_IGN) --branch-coverage --legend --demangle-cpp \
	    --output-directory $(COV_PATH)/html $(COV_FILTERED)
	@echo
	@echo "Branch coverage summary:"
	@$(LCOV) $(LCOV_RC) $(LCOV_IGN) --summary $(COV_FILTERED)
	@echo "HTML report: $(COV_PATH)/html/index.html"
