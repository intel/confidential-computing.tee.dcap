# Copyright(c) 2026 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause

ROOT_PATH := ../../..
include $(ROOT_PATH)/QuoteVerification/buildenv.mk

SRC_PATH := ..
INC_PATH := $(SRC_PATH)/inc

# rapidjson is pulled in transitively through qcnl_config.h. It ships in the
# QVL submodule under QuoteVerification/verification/.
RAPIDJSON_PATH := $(ROOT_PATH)/QuoteVerification/verification/QVL/Src/ThirdParty/rapidjson/include/rapidjson

SRC_UNDER_TEST := $(SRC_PATH)/qcnl_util.cpp \
                  $(SRC_PATH)/certification_service.cpp \
                  $(SRC_PATH)/certification_provider.cpp \
                  $(SRC_PATH)/pccs_response_object.cpp

INCLUDE := -I$(INC_PATH) \
           -I$(ROOT_PATH)/QuoteGeneration/quote_wrapper/common/inc \
           -I$(ROOT_PATH)/QuoteGeneration/common/inc/internal \
           -I$(ROOT_PATH)/tools/PCKCertSelection/include \
           -isystem$(SGX_SDK)/include \
           -isystem$(RAPIDJSON_PATH)

# libcrypto is needed for the sha256() helper in qcnl_util.cpp.
TEST_LDFLAGS := -lpthread -ldl -lcrypto

# Skip with a warning if the QVL submodule (which ships rapidjson) is missing,
# so the repo-wide harness keeps going instead of failing the whole run.
ifeq ($(wildcard $(RAPIDJSON_PATH)/rapidjson.h),)
.PHONY: all test coverage clean
all test:
	@echo "qcnl/test: skipping (QVL submodule not initialized; rapidjson missing)"
coverage:
	@echo "qcnl/test: skipping coverage (QVL submodule not initialized)"
clean:
	@:
else
include $(ROOT_PATH)/unittest.mk
endif
