## verification

Quote verification.

- `QVL/` - the Quote Verification Library core (submodule).
- `qvl_wrapper/` - orchestration on top of it: dispatches verification to the untrusted QVL core or to the Quote Verification Enclave (QvE).
  When the caller passes no collateral, it fetches it through the Quote Provider Library (QPL), loaded by [`../common`](../common).

`Directory.Build.props` points the QVL Windows projects at the DCAP root; the submodule's own default assumes it sits one level higher.
