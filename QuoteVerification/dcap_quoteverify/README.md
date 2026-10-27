`libsgx_dcap_quoteverify` is the library applications link against: public headers (`inc/`), export lists (`linux/*.lds`, `win/*.def`), packaging and the Rust crates.
It links the components (see [`../README.md`](../README.md#layout)) and holds no verification or appraisal logic itself.

`inc/sgx_dcap_quoteverify.h` is the public quote verification API.

`inc/sgx_dcap_qal.h` is the public quote appraisal API (Linux only).

## Build the Intel(R) SGX Quote Verification Library
- To set the environment variables, enter the following command:
```
  $ source ${SGX_PACKAGES_PATH}/sgxsdk/environment
```
- To build the Intel(R) SGX Quote Verification Library, enter the following command:
```
   $ cd linux
   $ make [Optional: DCAP_DIR=<DCAP_ROOT_DIR>
```
The target library named ``libdcap_quoteverify.so`` will be generated.

- To build debug library, enter the following command:
```
  $ make DEBUG=1
```
