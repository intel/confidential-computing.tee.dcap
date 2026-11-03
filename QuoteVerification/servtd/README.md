# Attestation Library For Service TD
## Overview
This is Attestation Library for Intel(R) Trust Domain Extensions (Intel(R) TDX)'s Service TD, implemented in C/C++ for reference.   

This README file contains "Attestation Library for Service TD" build instructions.

## How to build
### Prerequisites

* Ensure that you have the following required operation systems: 
  * Red Hat Enterprise Linux Server release 9.4 64bits
  * Red Hat Enterprise Linux Server release 10.0 64bits
  * CentOS Stream 9 64bits
  * CentOS Stream 10 64bits
  * Ubuntu* 22.04 LTS Server 64bits
  * Ubuntu* 24.04 Server 64bits
* Use the following commands to install the required tools:
  *  On Red Hat Enterprise Linux 9.4 and 10.0
  ```
    $ sudo yum groupinstall 'Development Tools'
    $ sudo yum install ocaml ocaml-ocamlbuild wget rpm-build pkgconf libtool
  ```
  *  On CentOS Stream 9 and 10
  ```
    $ sudo dnf group install 'Development Tools'
    $ sudo dnf install ocaml ocaml-ocamlbuild wget rpm-build pkgconf perl-FindBin libtool
  ```
  * On Ubuntu 22.04 and Ubuntu 24.04
  ```
    $ sudo apt-get install build-essential ocaml ocamlbuild wget pkgconf
  ```
 
### Build the Attestation Library for Service TD
* Download the source code of [linux-sgx](https://github.com/intel/linux-sgx) and prepare the submodule [dcap-source](https://github.com/intel/SGXDataCenterAttestationPrimitives) by:
  ```
   $ git clone https://github.com/intel/linux-sgx.git
   $ cd linux-sgx && make servtd_attest_preparation
  ```
* To build the Intel(R) Attestation library for Service TD with default configuration, and enter the following command:
  ```
    $ make servtd_attest
  ```
  You can find the generated Intel(R) Attestation library for Service TD - `libservtd_attest.a` located under `external/dcap_source/QuoteVerification/servtd/lib/linux`.
  A copy is also placed under `external/dcap_source/QuoteGeneration/quote_wrapper/servtd_attest/linux` for one more release (see [MIGRATION.md](MIGRATION.md)).
* Inside this repository, the library can also be built directly with `make -C QuoteVerification servtd` (test apps: `make -C QuoteVerification servtd_test_app`).
* To build the Intel(R) Attestation library for Service TD with debug information, enter the following command:
  ```
    $ make servtd_attest DEBUG=1
  ```
* To clean the files, enter the following command:
  ```
    $ make clean
  ```

## Layout

| Directory | Role |
| --- | --- |
| [`verify/`](verify) | Verify-only layer: the QvE verification logic (QVL `qvl_core` plus the QVL library and parsers) built as plain freestanding objects. It is not an enclave; the SGX enclave QvE stays in [`ae/QvE`](../../ae/QvE). |
| [`tdx_verify/`](tdx_verify) | Fetches verification collateral from the host QGS over the GHCI `TDVMCALL.GET_QUOTE` channel. |
| [`runtime/`](runtime) | Freestanding runtime glue (abort/errno, heap base, stack guard, OCALL and EPC stubs) for SGX SDK libraries used outside an enclave. |
| [`lib/`](lib) | Assembles `libservtd_attest.a`: `init_heap()`, `verify_quote_integrity[_ex]()` and the deprecated `get_quote()`. |

Dependencies outside this directory: the SGX SDK sources built with the `servtd_attest` flavor, SgxSSL, the QVL submodule, `QuoteGeneration/quote_wrapper/qgs_msg_lib` (QGS messages), `QuoteGeneration/quote_wrapper/servtd_ghci` (GHCI framing headers, see its [README](../../QuoteGeneration/quote_wrapper/servtd_ghci/README.md)) and, only for `get_quote()`, the Service TD flavor of `tdx_attest` (`tdx_att_get_quote_by_report()`).
`get_quote()` is the only quote-generation entry point here; once it is removed, the library no longer links `tdx_attest`.
