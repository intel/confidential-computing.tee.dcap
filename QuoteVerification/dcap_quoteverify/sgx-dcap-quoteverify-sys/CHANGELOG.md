# Changelog

All notable changes to `intel-tee-quote-verification-sys` are documented here.

## [0.3.2] - DCAP 1.28

### Added
- Bindings generated against DCAP 1.28 headers expose
  `tee_verify_quote_env`/`tee_verify_quote_qvt_env` and
  `tee_attestation_env_t`, allowing callers to select the live, sandbox, or
  validation trust anchor for non-QvE verification.
- Added raw FFI for `tee_evaluate_tcb` and its platform TCB/model types.
- `sgx_ql_qv_supplemental_t` now includes supplemental data v3 minor version 6
  fields for TD Migration state, TDQE SVN, and `tee_report_type`.

### Changed
- Updated native compatibility to DCAP 1.28 and SGX SDK 2.31 headers.

## [0.3.1] - DCAP 1.27

### Fixed
- docs.rs builds no longer fail when the C headers are absent: a prebuilt-bindings
  fallback (regenerated at publish time via `DCAP_QV_UPDATE_DOCSRS_BINDINGS=1 cargo
  build`) is used in their place, and a self-policing publish guard rejects a
  missing or stale fallback.

### Added
- `DCAP_BINDINGS_PROVENANCE` const marking where the FFI bindings came from. For
  an ordinary build it is always `"local system headers"`; a concrete DCAP dev
  package version is recorded only for the prebuilt bindings shown on docs.rs.

## [0.3.0] - DCAP 1.27

### Changed
- Updated metadata (description, documentation links, homepage).

### Fixed
- Removed redundant `use bindgen;` import (clippy::single_component_path_imports).
- Suppressed `clippy::missing_safety_doc` for bindgen-generated unsafe helpers.

## [0.2.1] - DCAP 1.17

### Fixed
- Build succeeds when `SGX_SDK` environment variable is unset (headers located
  via default system paths as fallback).
- Bumped `bindgen` dependency to 0.65.

## [0.2.0] - DCAP 1.16

### Added
- Updated FFI bindings to match DCAP 1.16 native library.

## [0.1.0] - DCAP 1.14

### Added
- Initial release: raw FFI bindings for `libsgx_dcap_quoteverify` generated via
  `bindgen` from `sgx_dcap_quoteverify.h`.
- `links = "sgx_dcap_quoteverify"` to enforce single-crate ownership of the
  native library at link time.
