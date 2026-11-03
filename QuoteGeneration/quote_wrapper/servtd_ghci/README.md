# Service TD GetQuote framing (GHCI)

A Service TD (for example MigTD) reaches the host's Quote Generation Service (QGS) through the TDX `TDG.VP.VMCALL<GetQuote>` hypercall, defined in the Intel TDX *Guest-Hypervisor Communication Interface* (GHCI) specification.
The VMM forwards the request buffer to QGS and writes the reply back into it.

Specification: [Guest-Hypervisor Communication Interface (GHCI) for Intel TDX 1.5](https://cdrdv2.intel.com/v1/dl/getContent/858626), Ref. 348552-007US (draft, September 2026), section 3.3 `TDG.VP.VMCALL<GetQuote>`.
The last baselined version is [348552-004US](https://cdrdv2.intel.com/v1/dl/getContent/726792) (March 2023).
Both are listed on Intel's [TDX documentation page](https://www.intel.com/content/www/us/en/developer/tools/trust-domain-extensions/documentation.html).

These headers describe that channel.
Two Service TD components share them: the Service TD flavor of [`tdx_attest`](../tdx_attest), which requests quotes, and [`QuoteVerification/servtd/tdx_verify`](../../../QuoteVerification/servtd/tdx_verify), which requests verification collateral.
Both carry [`qgs_msg_lib`](../qgs_msg_lib) messages.

| Header | Contents |
| --- | --- |
| `servtd_com.h` | The GetQuote shared-buffer header (`servtd_tdx_quote_hdr`, GHCI Table 3-10) and its status codes (`GET_QUOTE_*`, Table 3-11). |
| `servtd_external.h` | `servtd_get_quote()`, which the Service TD implements to issue the hypercall. |
| `wrapped_sgx_quote_5.h` | Includes the SDK's `sgx_quote_5.h` as a system header, so C callers build with `-Werror`. |

The data area carries a QGS message, prefixed by its 4-byte big-endian length, rather than a bare `TDREPORT_STRUCT`.
QGS defines that format, and it is what lets the same channel carry collateral requests as well as quote requests.

There is no hypercall code here by design.
`libservtd_attest.a` is freestanding and cannot set up what the hypercall needs: memory shared with the VMM, and an interrupt or polling loop to wait for the reply.
Those belong to the Service TD, which links the library and provides `servtd_get_quote()`.
MigTD, for example, implements it ([`servtd_get_quote`](https://github.com/intel/MigTD/blob/4696e432cb0d73dbb7abe1ff662978ecf521489d/src/attestation/src/ghci.rs#L29)) with td-shim's [`tdvmcall_get_quote`](https://github.com/confidential-containers/td-shim/blob/fb220373cc281429364fdefde616838c4c34e136/tdx-tdcall/src/tdx.rs#L486).

`tdx_attest` never issues the hypercall itself in either flavor.
In a regular Linux TD it runs in ring 3, where TDCALL is not allowed, so it asks the guest kernel, which issues the same `TDG.VP.VMCALL<GetQuote>`, or it talks to QGS directly over vsock.
The kernel interfaces are [configfs-tsm](https://github.com/torvalds/linux/blob/v7.3/Documentation/ABI/testing/configfs-tsm-report), implemented for TDX by the upstream [tdx-guest driver](https://github.com/torvalds/linux/blob/v7.3/drivers/virt/coco/tdx-guest/tdx-guest.c#L268), and, on older pre-upstream TDX guest kernels, the `TDX_CMD_GET_QUOTE` ioctl on `/dev/tdx_guest` (defined locally in [`tdx_attest.c`](../tdx_attest/tdx_attest.c#L42); upstream [`/dev/tdx_guest`](https://github.com/torvalds/linux/blob/v7.3/Documentation/virt/coco/tdx-guest.rst) only provides the TD report).
A Service TD has no such kernel, so the hypercall goes through the `servtd_get_quote()` hook above.
The regular Linux flavor does not use these headers.
