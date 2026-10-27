## qal_wrapper

Implements the appraisal APIs exported by `libsgx_dcap_quoteverify` (documented in [`../README.md`](../README.md)).
Orchestration only: it selects the untrusted QAL core or the Quote Appraisal Enclave (QAE).
Appraisal logic itself lives in the QAL submodule.

Build alone: `make -C QuoteVerification appraisal` (Linux, `libdcap_qal.a`).
Unit tests: `test/`.
