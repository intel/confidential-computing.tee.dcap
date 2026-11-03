#
# Copyright(c) 2011-2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

######## Basic Settings ########
include ../../../buildenv.mk
QG_QUOTE_WRAPPER_DIR = $(DCAP_QG_DIR)/quote_wrapper

######## Tdx_Verify Settings ########
INCLUDE :=  -I. \
			-I$(SERVTD_ATTEST_STD_INC_PATH) \
			-I$(SERVTD_ATTEST_STD_INC_PATH)/tlibc \
			-I$(QG_QUOTE_WRAPPER_DIR)/servtd_ghci/inc \
			-I$(QG_QUOTE_WRAPPER_DIR)/common/inc \
			-I$(DCAP_QV_DIR)/dcap_quoteverify/inc \
			-I$(QG_QUOTE_WRAPPER_DIR)/qgs_msg_lib/inc \

Tdx_Verify_CFLAGS := $(INCLUDE) $(SERVTD_ATTEST_CFLAGS)
Tdx_Verify_CFLAGS += -Werror

# servtd_utils.c is compiled once, by ../../lib (see `runtime` there).
Tdx_Verify_C_Files := ../tdx_verify.c
Tdx_Verify_Objects := $(Tdx_Verify_C_Files:.c=.o)


$(SERVTD_ATTEST_BUILD_DIR):
	@$(MKDIR) $@ 

$(Tdx_Verify_Objects): %.o: %.c
	$(CC) $(Tdx_Verify_CFLAGS) -c $< -o $@

.PHONY: all install_objs

all: install_objs

install_objs: $(Tdx_Verify_Objects) | $(SERVTD_ATTEST_BUILD_DIR)
	$(CP) $^ $(SERVTD_ATTEST_BUILD_DIR)

.PHONY: clean
clean:
	@rm -rf $(Tdx_Verify_Objects)
