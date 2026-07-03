/* Minimal stand-in for wasm-micro-runtime's wasm_export.h. opa_wasm.h only
 * needs the two opaque handle typedefs; pulling in the real WAMR is out of
 * scope for the host-side unit tests. */
#ifndef WASM_EXPORT_STUB_H
#define WASM_EXPORT_STUB_H

typedef void* wasm_module_inst_t;
typedef void* wasm_exec_env_t;

#endif
