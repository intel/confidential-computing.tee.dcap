# Intel® Software Guard Extensions Data Center Attestation Primitives (Intel® SGX DCAP) Rust TDQuote Generation Sample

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

* Intel® SGX SDK
* Running TD VM

> **_NOTE:_** You need to install **libtdx-attest-dev** for this package.

> **_WARNING:_** This sample works only inside TD VM.

## Build and run

Build and run `RustTDQuoteGenerationSample` to generate a TD quote:

1. Build sample app:
    ```bash
    cargo build
    ```
   
2. Copy the generated `target/debug/app` to TD VM and run it inside TD VM:
    ```bash
    ./app
    ```
