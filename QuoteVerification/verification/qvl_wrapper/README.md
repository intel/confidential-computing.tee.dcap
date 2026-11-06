## qvl_wrapper

Implements the quote verification APIs exported by `libsgx_dcap_quoteverify` (public header: [`../../dcap_quoteverify/inc`](../../dcap_quoteverify/inc)).
Orchestration only: it selects the untrusted QVL core or the QvE, and fetches collateral through [`../../common`](../../common).
Verification logic itself lives in the QVL submodule.

Build alone: `make -C QuoteVerification verification` (Linux, `libdcap_qvl.a` plus QVL's untrusted archives) or the `qvl_wrapper` project in `SGX_DCAP.sln` (Windows).
Unit tests: `test/`.
