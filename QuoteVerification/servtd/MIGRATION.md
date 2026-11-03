# Migration: Service TD attestation library moved

This library used to live in `QuoteGeneration/quote_wrapper/servtd_attest`, with `tdx_verify` next to it and the Service TD glue of QvE under `ae/QvE`.
For one release the old build entry points and the library copy at the old path keep working and print a deprecation warning.
The old header directory is gone; add the new ones to the include path:

| Old | New |
| --- | --- |
| `make -C QuoteGeneration servtd_attest` | `make -C QuoteVerification servtd` |
| `make -C QuoteGeneration servtd_attest_test_app` | `make -C QuoteVerification servtd_test_app` |
| `QuoteGeneration/quote_wrapper/servtd_attest/linux/libservtd_attest.a` | `QuoteVerification/servtd/lib/linux/libservtd_attest.a` |
| `-I QuoteGeneration/quote_wrapper/servtd_attest/inc` (removed) | `-I QuoteVerification/servtd/lib/inc` (`servtd_attest.h`), `-I QuoteGeneration/quote_wrapper/servtd_ghci/inc` (`servtd_com.h`, `servtd_external.h`) |
| `make -C ae/QvE SERVTD_ATTEST=1 ...` | `make -C QuoteVerification/servtd/verify/linux ...` |

`get_quote()` is deprecated: call `tdx_att_get_quote_by_report()`, which this library also exports.
It returns the full `tdx_attest_error_t`, including `TDX_ATTEST_ERROR_BUSY`.

This file goes away together with the compatibility entry points.
