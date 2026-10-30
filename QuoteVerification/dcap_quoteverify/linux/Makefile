#
# Copyright(c) 2011-2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

# The dcap_quoteverify joint: links libsgx_dcap_quoteverify from the components
# (common/, verification/qvl_wrapper/, appraisal/qal_wrapper/). Compiling lives
# in the components; this file only orders the link, exports and installs.

include ../../buildenv.mk
QV_TOP := ../..
include $(QV_TOP)/qv_component.mk

INSTALL_PATH 		?= /usr/lib/x86_64-linux-gnu

LDUFLAGS	:= -pthread -ldl -L$(QV_QVLW_DIR)/linux -l$(QVL_LIB) -l$(QVL_PARSER) $(COMMON_LDFLAGS) -L$(PREBUILD_OPENSSL_PATH)/lib/linux64 -lcrypto
LDUFLAGS	+= -Wl,--version-script=sgx_dcap_quoteverify.lds -Wl,--gc-sections

# Link order is kept exactly as it was before the components were split out.
QVL_VERIFY_CPP_OBJS := $(QV_COMMON_DIR)/sgx_dcap_pcs_com.o \
                       $(QV_QVLW_DIR)/sgx_dcap_quoteverify.o \
                       $(QV_COMMON_DIR)/sgx_urts_wrapper.o \
                       $(QV_QVLW_DIR)/tee_qv_class.o \
                       $(QV_COMMON_DIR)/linux/config.o \
                       $(QV_QVLW_DIR)/linux/qve_parser.o
QVL_VERIFY_CPP_OBJS_STATIC := $(QVL_VERIFY_CPP_OBJS:.o=_s.o)
QVL_VERIFY_C_OBJS := $(COMMON_DIR)/src/se_trace.o $(COMMON_DIR)/src/se_thread.o \
                     $(QV_QVLW_DIR)/linux/qve_u.o
QVL_LIB_COMMON_OBJS := ec_key.o qal_trace.o

QVL_VERIFY_LIB_NAME := libsgx_dcap_quoteverify
QVL_VERIFY_LIB_NAME_Dynamic := $(QVL_VERIFY_LIB_NAME).so
QVL_VERIFY_LIB_NAME_Dynamic_Full := $(QVL_VERIFY_LIB_NAME_Dynamic).$(SGX_VER)
QVL_VERIFY_LIB_NAME_Dynamic_Major := $(QVL_VERIFY_LIB_NAME_Dynamic).$(SGX_MAJOR_VER)
QVL_VERIFY_LIB_NAME_Static := $(QVL_VERIFY_LIB_NAME).a

QAL_APPRAISAL_DIR := $(DCAP_QV_DIR)/appraisal/qal_wrapper
QAL_APPRAISAL_CPP_SRCS :=$(wildcard $(QAL_APPRAISAL_DIR)/*.cpp)
# Engine objects are emitted here by the appraisal/qal_wrapper sub-make, so they are not globbable above.
QAL_ENGINE_OBJS := opa_wasm.o opa_helper.o opa_builtins.o qal_engine.o qal_json.o qal_auth.o
QAL_CPP_OBJS := $(QAL_APPRAISAL_CPP_SRCS:.cpp=.o) $(addprefix $(QAL_APPRAISAL_DIR)/,$(QAL_ENGINE_OBJS))
QAL_C_OBJS := $(QAL_APPRAISAL_DIR)/qae_u.o
QAL_OBJS := $(sort $(QAL_CPP_OBJS) $(QAL_C_OBJS))
QAL_Static_Lib_Name := libdcap_qal.a
WARM_Lib_Path := $(DCAP_EXTERNAL_DIR)/wasm-micro-runtime/product-mini/platforms/linux/build/
LDUFLAGS += -L$(WARM_Lib_Path) -liwasm
ifeq ($(DEBUG), 1)
	LDUFLAGS += -fsanitize=undefined -O0 -ggdb -g
endif

.PHONY: all run


all: install_lib

$(BUILD_DIR):
	@$(MKDIR) $@

install_lib: $(QVL_VERIFY_LIB_NAME_Dynamic) | $(BUILD_DIR)
	@$(CP) $(QVL_VERIFY_LIB_NAME_Dynamic) $|/$(QVL_VERIFY_LIB_NAME_Dynamic_Full)
	@$(LN) $(QVL_VERIFY_LIB_NAME_Dynamic_Full) $|/$(QVL_VERIFY_LIB_NAME_Dynamic_Major)
	@$(LN) $(QVL_VERIFY_LIB_NAME_Dynamic_Major) $|/$(QVL_VERIFY_LIB_NAME_Dynamic)

ifeq ($(GEN_STATIC),1)
	+@$(MAKE) $(QVL_VERIFY_LIB_NAME_Static)
	@$(CP) $(QVL_VERIFY_LIB_NAME_Static) $|
endif


run: all

######## Component objects ########

.PHONY: components components_static qal
components:
	+$(MAKE) -C $(QV_COMMON_DIR)/linux objs
	+$(MAKE) -C $(QV_QVLW_DIR)/linux objs

components_static:
	+$(MAKE) -C $(QV_COMMON_DIR)/linux objs_static
	+$(MAKE) -C $(QV_QVLW_DIR)/linux objs_static

qal:
	+$(MAKE) -C $(QAL_APPRAISAL_DIR) $(QAL_Static_Lib_Name)

# Full ec_key: this untrusted lib links qal_auth/qal_json, which call convert_jwk_to_pem_str (absent from the slim QvE copy).
ec_key.o: $(QAL_DIR)/common/ec_key.cpp
	@$(CXX) $(SGX_COMMON_CXXFLAGS) $(QV_QAL_COMMON_INC) -c $< -o $@
	@echo "CXX  <=  $<"

qal_trace.o: $(QAL_DIR)/common/qal_trace.cpp
	@$(CXX) $(SGX_COMMON_CXXFLAGS) $(QV_QAL_COMMON_INC) -c $< -o $@
	@echo "CXX  <=  $<"

$(QVL_VERIFY_LIB_NAME_Dynamic): components $(QVL_LIB_COMMON_OBJS) qal
	$(CXX) $(SGX_COMMON_CXXFLAGS) $(QVL_VERIFY_CPP_OBJS) $(QVL_VERIFY_C_OBJS) $(QVE_ALL_OBJS) $(QAL_OBJS) $(QVL_LIB_COMMON_OBJS) -L$(SGXSSL_PACKAGE_PATH)/lib64 -l$(SGXSSL_ULIB) -shared -Wl,-soname=$@.$(SGX_MAJOR_VER) $(LDUFLAGS) -o $@
	@ln -sf $(QVL_VERIFY_LIB_NAME_Dynamic) $(QVL_VERIFY_LIB_NAME_Dynamic).1

$(QVL_VERIFY_LIB_NAME_Static): components_static $(QVL_LIB_COMMON_OBJS)
	@$(AR) rsD $(QVL_VERIFY_LIB_NAME_Static) $(QVL_VERIFY_CPP_OBJS_STATIC) $(QVL_VERIFY_C_OBJS) $(QVE_ALL_OBJS) $(QVL_LIB_COMMON_OBJS)

force_look:
	true

install: $(QVL_VERIFY_LIB_NAME_Dynamic)
	$(CP) $(QVL_VERIFY_LIB_NAME_Dynamic) $(INSTALL_PATH)
	ln -sf $(INSTALL_PATH)/$(QVL_VERIFY_LIB_NAME_Dynamic) $(INSTALL_PATH)/$(QVL_VERIFY_LIB_NAME_Dynamic).1

uninstall:
	rm -f $(INSTALL_PATH)/$(QVL_VERIFY_LIB_NAME_Dynamic) $(INSTALL_PATH)/$(QVL_VERIFY_LIB_NAME_Dynamic).1

.PHONY: clean

clean:
	@$(RM) $(QVL_VERIFY_LIB_NAME_Dynamic) $(QVL_VERIFY_LIB_NAME_Static) $(QVL_LIB_COMMON_OBJS)
	@$(RM) $(addprefix $(BUILD_DIR)/,$(QVL_VERIFY_LIB_NAME_Dynamic) $(QVL_VERIFY_LIB_NAME_Dynamic_Full) $(QVL_VERIFY_LIB_NAME_Dynamic_Major))
	@$(RM) *.1
	+@$(MAKE) -C $(QV_COMMON_DIR)/linux clean
	+@$(MAKE) -C $(QV_QVLW_DIR)/linux clean
	+@$(MAKE) -C $(QAL_APPRAISAL_DIR) clean
	+$(MAKE) -C ../test/root_key_id clean

# Unit tests here cover only the public header ../inc/sgx_dcap_root_key_id.h;
# each component owns (and runs) the tests for the sources it compiles.
.PHONY: unittests test

unittests:
	+$(MAKE) -C ../test/root_key_id all

test:
	+$(MAKE) -C ../test/root_key_id test

# Objects land next to the sources, in the component directory above this one.
COV_CAPTURE := $(CURDIR)/..

# Last, not first: its `coverage` target would otherwise become the default
# goal ahead of `all`.
include ../../../coverage-report.mk
