# Copyright(c) 2026 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause

# Unit tests for the header-only ../../inc/sgx_dcap_root_key_id.h.

ROOT_PATH := ../../../..
SRC_PATH  := .
INC_PATH  := ../../inc

INCLUDE := -I$(INC_PATH)

include $(ROOT_PATH)/unittest.mk

# unittest.mk tracks no header dependencies; the tests inline the header too.
$(OBJS_TEST): $(INC_PATH)/sgx_dcap_root_key_id.h

# The C shim is built like enclave code (freestanding, SDK tlibc), so the tests
# also cover the header as an enclave compiles it.
TRUSTED_OBJ := $(OBJ_PATH)/trusted/root_key_id_trusted.o
EXTRA_OBJS  += $(TRUSTED_OBJ)

$(TRUSTED_OBJ): root_key_id_trusted.c $(INC_PATH)/sgx_dcap_root_key_id.h
	@mkdir -p $(@D)
	$(CC) -c -std=c11 -nostdinc -ffreestanding -isystem $(SGX_SDK)/include/tlibc \
	    -fPIC $(WARNINGS) -Wconversion -Werror $(INCLUDE) $< -o $@
