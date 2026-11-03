#
# Copyright (C) 2011-2021 Intel Corporation. All rights reserved.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions
# are met:
#
#   * Redistributions of source code must retain the above copyright
#     notice, this list of conditions and the following disclaimer.
#   * Redistributions in binary form must reproduce the above copyright
#     notice, this list of conditions and the following disclaimer in
#     the documentation and/or other materials provided with the
#     distribution.
#   * Neither the name of Intel Corporation nor the names of its
#     contributors may be used to endorse or promote products derived
#     from this software without specific prior written permission.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
# "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
# LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
# A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
# OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
# SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
# LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
# DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
# THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
# (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
# OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
#
#

CUR_MKFILE:= $(lastword $(MAKEFILE_LIST))

QVE_DIR := ../ae/QvE

.PHONY: all clean $(QVE_DIR) dcap_quoteverify tee_appraisal_tool common verification appraisal servtd servtd_test_app servtd_clean

all: $(QVE_DIR) dcap_quoteverify

$(QVE_DIR):
	+$(MAKE) -C $(QVE_DIR)

dcap_quoteverify: $(QVE_DIR)
	+$(MAKE) -C dcap_quoteverify/linux

tee_appraisal_tool:
	+$(MAKE) -C appraisal/tee_appraisal_tool

# Standalone component builds (static archives). `dcap_quoteverify` links them
# all into libsgx_dcap_quoteverify; these only exist to build one part alone.
common:
	+$(MAKE) -C common/linux

verification:
	+$(MAKE) -C verification/qvl_wrapper/linux

appraisal:
	+$(MAKE) -C appraisal/qal_wrapper libdcap_qal.a

# Service TD attestation library (libservtd_attest.a, e.g. for MigTD). A separate
# freestanding flavor built against the SGX SDK sources; not part of `all`.
servtd:
	+$(MAKE) -C servtd/lib/linux SERVTD_ATTEST=1

servtd_test_app: servtd
	+$(MAKE) -C servtd/lib/linux SERVTD_ATTEST=1 test_app_static test_app

# Not part of `clean`: the Service TD build also compiles tdx_attest objects in
# QuoteGeneration, so its clean is driven from there.
servtd_clean:
	+$(MAKE) -C servtd/lib/linux clean

clean:
	+$(MAKE) -C dcap_quoteverify/linux clean
	+$(MAKE) -C $(QVE_DIR) clean
	+$(MAKE) -C appraisal/tee_appraisal_tool clean
	+$(MAKE) -C appraisal/tee_appraisal_tool/test clean

# Unit tests are owned by the component that compiles the sources under test;
# this only fans out to them. Recipe lines run one at a time, which keeps the
# shared external/gtest build from racing under `make -j`.
.PHONY: unittests test

unittests:
	+$(MAKE) -C $(QVE_DIR)                       unittests
	+$(MAKE) -C common/linux                     unittests
	+$(MAKE) -C verification/qvl_wrapper/linux   unittests
	+$(MAKE) -C dcap_quoteverify/linux           unittests
	+$(MAKE) -C appraisal/qal_wrapper            unittests
	+$(MAKE) -C appraisal/tee_appraisal_tool/test all

test:
	+$(MAKE) -C $(QVE_DIR)                       test
	+$(MAKE) -C common/linux                     test
	+$(MAKE) -C verification/qvl_wrapper/linux   test
	+$(MAKE) -C dcap_quoteverify/linux           test
	+$(MAKE) -C appraisal/qal_wrapper            test
	+$(MAKE) -C appraisal/tee_appraisal_tool/test test

rebuild:
	+$(MAKE) -f $(CUR_MKFILE) clean
	+$(MAKE) -f $(CUR_MKFILE) all
