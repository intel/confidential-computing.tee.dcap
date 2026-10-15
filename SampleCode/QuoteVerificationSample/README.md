Intel(R) Software Guard Extensions Data Center Attestation Primitives (Intel(R) SGX DCAP) Quote Verification SampleCode
================================================

## Linux
See [Supported Linux operating systems](../README.md#supported-linux-operating-systems).

## Requirements:
* make
* gcc
* g++
* bash shell

## Prerequisite:
* Linux kernel v5.11 and above
* Intel(R) SGX SDK
* Intel(R) SGX DCAP Development Packages

`libsgx-enclave-common-dev`, ` libsgx-dcap-quote-verify-dev` and `libsgx-dcap-default-qpl-dev`. Or `libsgx-enclave-common-devel`, ` libsgx-dcap-quote-verify-devel` and `libsgx-dcap-default-qpl-devel`
* Intel(R) SGX DCAP PCCS (Provisioning Certificate Caching Service)

*Please refer to [SGX DCAP Linux installation guide](https://download.01.org/intel-sgx/latest/dcap-latest/linux/docs/Intel_SGX_SW_Installation_Guide_for_Linux.pdf) to install above dependencies*
## Prepare quote file `quote.dat`
You need to follow [QuoteGenerationSample](../QuoteGenerationSample) to generate an ECDSA quote with certification data of type 5.
## Build QuoteVerificationSample

Release build:
```
$ make #You need to sign ISV enclave with your own key in this mode
```
Or Debug build:

Prepare Enclave test key(two options):
1. Install openssl first, then the project will generate a test key `Enclave_private_sample.pem` automatically when you build the project.
2. Rename your test key(3072-bit RSA private key) to `Enclave_private_sample.pem` and put it under the `Enclave` folder.
```
$ make SGX_DEBUG=1
```
SGX_QPL_LOGGING will be set to 1 by default, enabling error level logging for for QCNL&QPL. SGX_QPL_LOGGING can be set to 2 for info log level, 0 for no QCNL&QPL log.
## Run QuoteVerificationSample to verify a given SGX or TDX quote
```
$ ./app -quote </path/to/quote.dat> [default=../QuoteGenerationSample/quote.dat]
        -env <LIV|SBX|VAL> [default=LIV]
        -tcb_level_type <TCB_ONLY|SGX|DICE> [default=TCB_ONLY]
```
## Build and run QuoteVerificationSample with QVL only
```
$ make QVL_ONLY=1 SGX_DEBUG=1
$ ./app -quote </path/to/quote.dat> [default=../QuoteGenerationSample/quote.dat]
        -env <LIV|SBX|VAL> [default=LIV]
        -tcb_level_type <TCB_ONLY|SGX|DICE> [default=TCB_ONLY]
```

**Note**: To use `-env` parameter to specify sandbox or validation PCS environment for quote verification, please set environment variable `TEE_ATT_ENV`.

SGX_QPL_LOGGING will be set to 1 by default, enabling error level logging for QCNL&QPL. SGX_QPL_LOGGING can be set to 2 for info log level, 0 for no QCNL&QPL log.

**Note**: Our libdcap_quoteprov.so is not built with Intel(R) Control Flow Enforcement Technology(CET) feature. If the sample is built with CET feature(it can be enabled by the compiler's default setting) and it is running on a CET enabled platform, you may encounter such an error message(or something similar): "Couldn't find the platform library. rebuild shared object with SHSTK support enabled". It means the system glibc enforces that a CET-enabled application can't load a non-CET shared library. You need to rebuild the sample by adding `-fcf-protection=none` option explicitly to disable CET.

## Root key id check
The sample checks that the quote chained up to the expected Intel root CA, with the header-only `sgx_dcap_root_key_id.h` from the quote verification development package:
* QVL verification: in the app, for the `-env` environment.
* QvE verification: in the enclave (`Enclave/Enclave.cpp`), after `sgx_tvl_verify_qve_report_and_identity()`, for LIV. Redundant there, since a genuine QvE always uses the LIV root; it shows how to check the root key id in an enclave without QvE and TVL.

The header needs only `stddef.h`, `stdint.h` and `stdbool.h`: from the host C library in an app, from the SDK's `tlibc` in an enclave. An enclave build must not search the host `/usr/include`, so the Makefile uses the header from this DCAP tree, or else a copy of the installed one (`DCAP_QV_HEADER`, default `/usr/include/sgx_dcap_root_key_id.h`).

## Windows
See [Supported Windows operating systems](../README.md#supported-windows-operating-systems).

## Requirements:
* Microsoft Visual Studio 2019 or newer.

## Prerequisite:
* Intel(R) SGX DCAP Driver
* Intel(R) SGX SDK
* Intel(R) SGX DCAP Packages
* Intel(R) SGX DCAP PCCS (Provisioning Certificate Caching Service)

*Please refer to [SGX DCAP Windows installation guide](https://software.intel.com/en-us/sgx/sdk) to install above dependencies*<br/>
*Note that you need to sign in IDZ first, then download & extract product "Intel(R) Software Guard Extensions Data Center Attestation Primitives"*
*Note that if you don’t have your own Quote Provider library and would like to use the default Quote Provider library provided by Intel, you need copy dcap_quoteprov.dll and sgx_default_qcnl_wrapper.dll to Windows system directory*

## Prepare quote file `quote.dat`
You need to follow [QuoteGenerationSample](../QuoteGenerationSample) to generate an ECDSA quote with certification data of type 5.

## Build and run QuoteVerificationSample to verify a given quote
1. Open VS solution QuoteVerificationSample.sln, butil with `Debug/Release | x64` configuration. Note that Release mode need to sign ISV enclave with your own key.
If you are using the default Quote Provider library provided by Intel, you can enable logging by setting
The SGX_QPL_LOGGING in `App`->`Configuration Properties` -> `C/C++` -> `Preprocessor` will be set to 1 by default, enabling error level logging for for QCNL&QPL. SGX_QPL_LOGGING can be set to 2 for info log level, 0 for no QCNL&QPL log.
2. Run App.exe
```
> App.exe -quote </path/to/quote.dat [default=..\..\..\QuoteGenerationSample\x64\Debug\quote.dat]>
          -env <LIV|SBX|VAL> [default=LIV]
          -tcb_level_type <TCB_ONLY|SGX|DICE> [default=TCB_ONLY]
```

**Note**: To use `-env` parameter to specify sandbox or validation PCS environment for quote verification, please set `TEE_ATT_ENV` in the C/C++ Preprocessor in the `App.vcxproj`.
