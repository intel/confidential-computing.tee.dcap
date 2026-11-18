#
# Copyright(c) 2011-2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

include ../../buildenv.mk

PREBUILD_OPENSSL_PATH := ../../../prebuilt/openssl
QAL_DIR := $(QAL_ROOT_PATH)
QAL_OUTDIR := $(CURDIR)/qal-build
QAL_UNTRUSTED_LIB := $(QAL_OUTDIR)/libqal_untrusted.a
QAL_WAMR_UNTRUSTED_LIB := $(QAL_OUTDIR)/libiwasm.a

QAL_Include_Path := -I. \
                -I$(SGX_SDK)/include \
                -I$(PREBUILD_OPENSSL_PATH)/inc \
                -I$(DCAP_QG_DIR)/common/inc/internal/linux \
                -I$(COMMON_DIR)/inc/internal \
                -I../../dcap_quoteverify/inc \
                -I../../common/inc \
                -I$(QAL_DIR)/include

QAL_Cpp_Flags := $(CXXFLAGS) -g -fPIC $(QAL_Include_Path)
QAL_C_Flags := $(CFLAGS) -g -fPIC $(QAL_Include_Path)
# DCAP's host flags for the QAL engine; QAL adds its own defines, includes and -fPIC.
QAL_Engine_Flags := $(CXXFLAGS) -g

QAL_Link_Flags := $(COMMON_LDFLAGS) -L$(QAL_OUTDIR) -liwasm  -ldl -lm -lpthread \
                -L$(PREBUILD_OPENSSL_PATH)/lib/linux64 -lcrypto \
                -Wl,--gc-sections -Wl,--version-script=sgx_dcap_qal.lds

# Host side of the SGXSSL OCALLs in qae.edl.
ifeq ($(DEBUG), 1)
    SGXSSL_ULIB := sgx_usgxssld
else
    SGXSSL_ULIB := sgx_usgxssl
endif
QAL_Link_Flags += -L$(SGXSSL_PACKAGE_PATH)/lib64 -l$(SGXSSL_ULIB)

ifeq ($(DEBUG), 1)
	QAL_Cpp_Flags += -fsanitize=undefined
    QAL_C_Flags += -fsanitize=undefined
    QAL_Engine_Flags += -fsanitize=undefined
    QAL_Link_Flags += -fsanitize=undefined
endif

ifeq ($(USE_LOCAL_WASM), 1)
    QAL_Cpp_Flags += -DUSE_LOCAL_WASM
endif

QAL_Cpp_Files := $(wildcard *.cpp)
QAL_CXX_Obj_Files := $(QAL_Cpp_Files:.cpp=.o)

QAL_C_Common_Objs := se_thread.o se_trace.o
QAL_C_Obj_Files := $(QAL_C_Common_Objs) qae_u.o
ifdef QAL_BUILD
QAL_Obj_Files := $(sort $(QAL_CXX_Obj_Files) $(QAL_C_Obj_Files))
else
QVL_Cpp_Obj_Files := sgx_dcap_pcs_com.o config.o sgx_urts_wrapper.o
QAL_Obj_Files := $(sort $(QAL_CXX_Obj_Files) $(QAL_C_Obj_Files))
endif
Target_Lib_Name := libsgx_dcap_qal.so

Target_Static_Lib_Name := libdcap_qal.a

Enclave_Edl_Search_Path := --search-path $(SGX_SDK)/include \
                           --search-path $(SGXSSL_PACKAGE_PATH)/include \
                           --search-path $(SGXSSL_PACKAGE_PATH)/include/nofilefunc

# qae.edl imports sgx_tsgxssl.edl, which comes with the prepared SGXSSL package.
SGXSSL_EDL := $(SGXSSL_PACKAGE_PATH)/include/sgx_tsgxssl.edl

.PHONY: all clean rebuild qal_untrusted

all: $(Target_Lib_Name) $(Target_Static_Lib_Name) | $(BUILD_DIR)
	$(CP) $(Target_Lib_Name) $|

$(BUILD_DIR):
	@$(MKDIR) $@

# The QAL engine and its WAMR library, built by QAL's own Makefile with DCAP's compiler,
# host flags and the OpenSSL headers matching the prebuilt libcrypto linked into this library.
qal_untrusted:
	+$(MAKE) -f $(QAL_DIR)/Makefile untrusted OUTDIR='$(QAL_OUTDIR)' SGX_SDK='$(SGX_SDK)' \
		CXX='$(CXX)' QAL_CXXFLAGS='$(QAL_Engine_Flags)' \
		OPENSSL_INCLUDE_DIR='$(abspath $(PREBUILD_OPENSSL_PATH))/inc'

# The no-op recipe makes make re-stat the archives after the sub-make, so the
# libraries below are relinked in the same invocation when the engine changes.
$(QAL_UNTRUSTED_LIB) $(QAL_WAMR_UNTRUSTED_LIB): qal_untrusted
	@:

# --whole-archive: every engine object is linked, as when DCAP compiled them itself.
$(Target_Lib_Name): $(QAL_Obj_Files) $(QAL_UNTRUSTED_LIB) $(QAL_WAMR_UNTRUSTED_LIB) $(QVL_Cpp_Obj_Files)
	$(CXX) $(CXXFLAGS) $(QAL_Obj_Files) -Wl,--whole-archive $(QAL_UNTRUSTED_LIB) -Wl,--no-whole-archive $(QVL_Cpp_Obj_Files) -shared -Wl,-soname=$@.$(SGX_MAJOR_VER) $(QAL_Link_Flags) -o $@
	ln -sf $(Target_Lib_Name) $(Target_Lib_Name).$(SGX_MAJOR_VER)

# One archive from QAL's two archives plus our objects. The ar command line cannot add
# the members of another archive; its MRI script mode (addlib) can, in GNU and LLVM ar.
# MRI 'create' replaces any existing archive.
$(Target_Static_Lib_Name): $(QAL_Obj_Files) $(QAL_UNTRUSTED_LIB) $(QAL_WAMR_UNTRUSTED_LIB)
	printf 'create $@\naddlib $(QAL_WAMR_UNTRUSTED_LIB)\naddlib $(QAL_UNTRUSTED_LIB)\naddmod $(QAL_Obj_Files)\nsave\nend\n' | $(AR) -M

sgx_dcap_pcs_com.o: %.o:../../common/%.cpp
	$(CXX) $(QAL_Cpp_Flags) -c $< -o $@
config.o: %.o:../../common/linux/%.cpp
	$(CXX) $(QAL_Cpp_Flags) -c $< -o $@
sgx_urts_wrapper.o: %.o:../../common/sgx_urts_wrapper.cpp
	$(CXX) $(QAL_Cpp_Flags) -c $< -o $@

$(SGXSSL_EDL):
	$(DCAP_QV_DIR)/prepare_sgxssl.sh

qae_u.h: $(SGX_EDGER8R) ../../../ae/qae/qae.edl | $(SGXSSL_EDL)
	$(SGX_EDGER8R) --untrusted ../../../ae/qae/qae.edl $(Enclave_Edl_Search_Path)
	@echo "GEN  =>  $@"

qae_u.c: qae_u.h
qae_u.o: qae_u.c
	$(CC) $(QAL_C_Flags) -c $< -o $@

# qae_u.h (generated bridge header) is #included only by the glue TUs
# (qae_wrapper.cpp, qae_ocalls.cpp), so only the glue objects depend on it.
$(QAL_CXX_Obj_Files): %.o: %.cpp qae_u.h
	$(CXX) $(QAL_Cpp_Flags) -c $< -o $@

$(QAL_C_Common_Objs): %.o:$(COMMON_DIR)/src/%.c
	$(CC) $(QAL_C_Flags) -c $< -o $@

clean:
	$(RM) $(QAL_Obj_Files) $(Target_Lib_Name) $(Target_Lib_Name).$(SGX_MAJOR_VER) $(Target_Static_Lib_Name) $(BUILD_DIR)/$(Target_Lib_Name) $(QVL_Cpp_Obj_Files)
	$(RM) -r $(QAL_OUTDIR) qae_u.*
	+$(MAKE) -C test        clean
	+$(MAKE) -f $(QAL_DIR)/Makefile clean OUTDIR='$(QAL_OUTDIR)'

rebuild:
	$(MAKE)  clean
	$(MAKE)  all

# Unit tests for ./ and for the QAL engine common layer.
.PHONY: unittests test

unittests:
	+$(MAKE) -C test        all
	+$(MAKE) -C $(QAL_DIR)/common/test all

test:
	+$(MAKE) -C test        test
	+$(MAKE) -f $(QAL_DIR)/Makefile test

# Last, not first: its `coverage` target would otherwise become the default
# goal ahead of `all`.
include ../../../coverage-report.mk
