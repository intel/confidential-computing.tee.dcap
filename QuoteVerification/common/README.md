## common

Plumbing shared by the verification and appraisal wrappers: loading the Quote Provider Library (QPL) and fetching collateral through it (`sgx_dcap_pcs_com`), loading the SGX uRTS (`sgx_urts_wrapper`), and per-OS configuration and loader lifetime (`linux/config.cpp`, `win/dllmain.cpp`).

Nothing here is specific to QVL or QAL; code that is belongs in [`../verification/qvl_wrapper`](../verification/qvl_wrapper) or [`../appraisal/qal_wrapper`](../appraisal/qal_wrapper).

Build alone: `make -C QuoteVerification common` (Linux, `libdcap_qv_common.a`) or the `qv_common` project in `SGX_DCAP.sln` (Windows).
Unit tests: `test/`.
