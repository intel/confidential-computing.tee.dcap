# Intel® Software Guard Extensions Data Center Attestation Primitives (Intel® SGX DCAP) Rust Quote Verification Sample

## Linux

See [Supported Linux operating systems](../README.md#supported-linux-operating-systems).

## Requirements

* make
* gcc
* g++
* bash shell
* clang
* Rust and Cargo

## Prerequisite

* Linux kernel v5.11 and above
* Intel® SGX SDK
* Intel® SGX DCAP Packages
* Intel® SGX DCAP PCCS (Provisioning Certificate Caching Service)

> **_NOTE:_** Please refer to SGX DCAP [Linux installation guide](https://cc-enabling.trustedservices.intel.com/intel-sgx-sw-installation-guide-linux/01/introduction/) to install above dependencies

> **_NOTE:_** You need to install **libsgx-dcap-quote-verify-dev** for this package.

### Prepare a quote for verification

1. Generate an ECDSA quote with certification data of type 5 using `QuoteGenerationSample`
    ```bash
    cd ../QuoteGenerationSample/
    make
    sudo ./app
    ```

2. Build and run `RustQuoteVerificationSample` to verify a given quote

   Trusted quote verification is processed inside the Intel® QvE. In this sample, we borrowed enclave from [QuoteVerificationSample](../QuoteVerificationSample) to perform quote verification.

   - Go to `QuoteVerificationSample` and build `enclave.signed.so`. 
      ```bash
      cd ../QuoteVerificationSample/
      make SGX_DEBUG=1
      ```

   - Go back to `RustQuoteVerificationSample` and build static library for `Enclave_u.o`.
      ```bash
      cd ../RustQuoteVerificationSample/
      ar rs libenclave_untrusted.a ../QuoteVerificationSample/App/Enclave_u.o
      ```

## Build and run

1. Build sample:
    ```bash
    cargo build
    ```

2. Run with **default quote path** (`../QuoteGenerationSample/quote.dat`):
    ```bash
    sudo ./target/debug/app
    ```

   Or run with **specified quote path**:

    ```bash
    sudo ./target/debug/app --quote </path/to/quote.dat [default=../QuoteGenerationSample/quote.dat]>
    ```

## Run in TD VM

Build and run `RustQuoteVerificationSample` in TD VM:

```bash
cargo run --features TD_ENV
```
