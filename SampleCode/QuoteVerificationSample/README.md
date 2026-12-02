# Intel® Software Guard Extensions Data Center Attestation Primitives (Intel® SGX DCAP) Quote Verification Sample

## Linux
 
See [Supported Linux operating systems](../README.md#supported-linux-operating-systems).

### Requirements

* make
* gcc
* g++
* bash shell

### Prerequisites

* Linux kernel v5.11 and above
* Intel® SGX SDK
* Intel® SGX DCAP Development Packages
    - `libsgx-enclave-common-dev`, `libsgx-dcap-ql-dev` and `libsgx-dcap-default-qpl-dev`. <br>
      or
    - `libsgx-enclave-common-devel`, `libsgx-dcap-ql-devel` and `libsgx-dcap-default-qpl-devel`.
* Intel® SGX DCAP PCCS (Provisioning Certificate Caching Service)

*Please refer to [SGX DCAP Linux installation guide](https://cc-enabling.trustedservices.intel.com/intel-sgx-sw-installation-guide-linux/01/introduction/) to install above dependencies*

### Prepare quote file `quote.dat`

You need to follow [QuoteGenerationSample](../QuoteGenerationSample) to generate an ECDSA quote with certification data of type 5.

### Build QuoteVerificationSample

Release build:

```bash
make # You need to sign ISV enclave with your own key in this mode
```

Or Debug build:

Prepare Enclave test key(two options):

1. Install openssl first, then the project will generate a test key `Enclave_private_sample.pem` automatically when you build the project.
2. Rename your test key(3072-bit RSA private key) to `Enclave_private_sample.pem` and put it under the `Enclave` folder.

```bash
make SGX_DEBUG=1
```

SGX_QPL_LOGGING will be set to 1 by default, enabling error level logging for QCNL&QPL. 
SGX_QPL_LOGGING can be set to 2 for info log level, 0 for no QCNL&QPL log.

### Run QuoteVerificationSample to verify a given SGX or TDX quote

```bash
./app -quote </path/to/quote.dat [default=../QuoteGenerationSample/quote.dat]>
```

### Build and run QuoteVerificationSample with QVL only

```bash
make QVL_ONLY=1 SGX_DEBUG=1
./app -quote </path/to/quote.dat [default=../QuoteGenerationSample/quote.dat]>
```

SGX_QPL_LOGGING will be set to 1 by default, enabling error level logging for QCNL&QPL. 
SGX_QPL_LOGGING can be set to 2 for info log level, 0 for no QCNL&QPL log.

> **_NOTE:_** Our libdcap_quoteprov.so is not built with Intel® Control Flow Enforcement Technology(CET) feature. 
> If the sample is built with CET feature(it can be enabled by the compiler's default setting) and it is running on a CET enabled platform, 
> you may encounter such an error message (or something similar): "Couldn't find the platform library. rebuild shared object with SHSTK support enabled". 
> It means the system glibc enforces that a CET-enabled application can't load a non-CET shared library. 
> You need to rebuild the sample by adding `-fcf-protection=none` option explicitly to disable CET.

## Windows

See [Supported Windows operating systems](../README.md#supported-windows-operating-systems).

### Requirements

* Microsoft Visual Studio 2019 or newer.

### Prerequisites

* Intel® SGX DCAP Driver
* Intel® SGX SDK
* Intel® SGX DCAP Packages
* Intel® SGX DCAP PCCS (Provisioning Certificate Caching Service)

*Please refer to [SGX DCAP Windows installation guide](https://software.intel.com/en-us/sgx/sdk) to install above dependencies*<br/>
*Note that you need to sign in IDZ first, then download & extract product "Intel® Software Guard Extensions Data Center Attestation Primitives"*
*Note that If you don’t have your own Quote Provider library and would like to use the default Quote Provider library provided by Intel, you need copy dcap_quoteprov.dll and sgx_default_qcnl_wrapper.dll to Windows system directory

### Prepare quote file `quote.dat`

You need to follow [QuoteGenerationSample](../QuoteGenerationSample) to generate an ECDSA quote with certification data of type 5.

### Build and run QuoteVerificationSample to verify a given quote

1. Open VS solution QuoteVerificationSample.sln, build with `Debug/Release | x64` configuration. 
2. Note that Release mode need to sign ISV enclave with your own key.
   If you are using the default Quote Provider library provided by Intel, you can enable logging by setting
   The SGX_QPL_LOGGING in `App`->`Configuration Properties` -> `C/C++` -> `Preprocessor` will be set to 1 by default, enabling error level logging for for QCNL&QPL. SGX_QPL_LOGGING can be set to 2 for info log level, 0 for no QCNL&QPL log.
3. Run App.exe

    ```bash
    > App.exe -quote </path/to/quote.dat [default=..\..\..\QuoteGenerationSample\x64\Debug\quote.dat]>
    ```
