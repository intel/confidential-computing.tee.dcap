# Intel® Software Guard Extensions Data Center Attestation Primitives (Intel® SGX DCAP) Rust SGX Quote Generation Sample

## Linux

See [Supported Linux operating systems](../README.md#supported-linux-operating-systems).

## Requirements

* make
* gcc
* g++
* bash shell
* clang
* Rust and Cargo

## Prerequisites

* Linux kernel v5.11 and above
* Intel® SGX SDK
* Intel® SGX DCAP Development Packages
  - `libsgx-enclave-common-dev`, `libsgx-dcap-ql-dev` and `libsgx-dcap-default-qpl-dev`. <br>
  or 
  - `libsgx-enclave-common-devel`, `libsgx-dcap-ql-devel` and `libsgx-dcap-default-qpl-devel`.
* Intel® SGX DCAP PCCS (Provisioning Certificate Caching Service)
* If you want to use "out-of-process" quote generation, you need to install `libsgx-quote-ex-dev` or `libsgx-quote-ex-devel` package in Intel® SGX PSW Packages

*Please refer to [SGX DCAP Linux installation guide](https://cc-enabling.trustedservices.intel.com/intel-sgx-sw-installation-guide-linux/01/introduction/) to install above dependencies*

## Apps with "in-process" quote

If your app uses Intel® SGX AESM service for "out-of-process" quote generation (quote generated in AESM process using Intel® signed PCE and QE), then the AESM installer will do the configuration described here, and you can ignore this section.

If your app is doing so-called "in-process" quote generation, i.e., it loads provisioning/quoting enclaves by itself including Intel® signed PCE, QE, then the app needs to be run with an uid in `sgx_prv` group.

Use below command to add the user running the process to `sgx_prv` group, then run app again:

```bash
sudo usermod -a -G sgx_prv <user name>
```

> **_NOTE:_** You need to open another terminal to make above command take effect.

> **_NOTE:_** Without proper access, the app will fail on loading the provisioning enclaves with error. e.g. `SGX_ERROR_SERVICE_INVALID_PRIVILEGE(0x4004)` from enclave loader.

## Build and run RustSGXQuoteGenerationSample to generate SGX ECDSA quote

An enclave is required to create a report that will be converted to quote. 
In this sample, we use [QuoteGenerationSample](../QuoteGenerationSample) to create the report. 
Users can use a 3rd party Rust SGX SDK to develop an enclave and create the report.

### In-process quote generation

Build and run *RustSGXQuoteGenerationSample* to "in-process" generate a TD quote:

```bash
cargo build
sudo ./target/debug/app target-info
pushd ../QuoteGenerationSample
make
sudo ./app
popd
sudo ./target/debug/app quote ../QuoteGenerationSample/report.dat
```

### Out-of-process quote generation

Build and run *RustSGXQuoteGenerationSample* to "out-of-process" generate a TD quote:

```bash
cargo build
export SGX_AESM_ADDR=1
sudo ./target/debug/app target-info
pushd ../QuoteGenerationSample
make
sudo ./app
popd
sudo ./target/debug/app quote ../QuoteGenerationSample/report.dat
```
