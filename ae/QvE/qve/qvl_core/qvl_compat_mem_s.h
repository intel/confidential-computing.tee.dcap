/*
 * Copyright(c) 2011-2026 Intel Corporation
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/*
 * memset_s()/memcpy_s() for QvlCore, QvlToken and the SERVTD glue. Active
 * whenever SGX_TRUSTED && !SERVTD_ATTEST does not hold -- the real SGX
 * enclave gets the tlibc-provided mbusafecrt versions instead (see below).
 * Where the underlying libc already declares a real, bounds-checked pair
 * (e.g. MSVC's UCRT in an untrusted build), this shim deliberately shadows
 * it, so callers get the same semantics on every flavour.
 */

#ifndef QVL_COMPAT_MEM_S_H
#define QVL_COMPAT_MEM_S_H

#if defined(SGX_TRUSTED) && !defined(SERVTD_ATTEST)

#include <mbusafecrt.h>

#else

// Included (and its include guard tripped) before the #define below, so the
// macro rewrites call sites only -- never a real memcpy_s/memset_s that
// <cstring>/<string.h> may itself declare (e.g. MSVC's UCRT).
#include <cstring>
#include <cstddef>
#include <cstdint>

// The untrusted/SERVTD_ATTEST builds have no C11 Annex K memset_s; plain
// memset() never fails, so the "s" form degenerates to an argument reorder.
// Unlike memcpy_s below, this does not validate destsz against count -- every
// call site here passes destsz == count, so there is nothing for it to catch.
#define memset_s(a,b,c,d) memset(a,c,d)

// Copies count bytes -- never the destination capacity -- and, matching C11
// Annex K, returns non-zero and zero-fills the destination on a constraint
// violation (null dest, null src, count exceeding destsz, or overlapping
// ranges). Routed through a function (not a bare macro) so each argument is
// evaluated exactly once.
static inline int qvl_compat_memcpy_s(void *dest, size_t destsz, const void *src, size_t count)
{
    if (dest == NULL)
        return 1;
    // Annex K treats a null src as a violation regardless of count; a caller
    // meaning "copy nothing" should pass count 0 with a valid (even if empty)
    // src, not a null one.
    if (src == NULL || count > destsz) {
        memset(dest, 0, destsz);
        return 1;
    }
    if (count > 0) {
        // Matching C11 Annex K, treat overlapping src/dest ranges as a
        // constraint violation instead of invoking memcpy() on overlap (UB).
        // uintptr_t avoids comparing pointers into unrelated objects, which
        // relational operators on pointers themselves don't guarantee.
        uintptr_t d = (uintptr_t)dest;
        uintptr_t s = (uintptr_t)src;
        if (d < s + count && s < d + count) {
            memset(dest, 0, destsz);
            return 1;
        }
        memcpy(dest, src, count);
    }
    return 0;
}

// memcpy_s shim: routed through qvl_compat_memcpy_s() so each argument is
// evaluated exactly once.
#define memcpy_s(a,b,c,d) qvl_compat_memcpy_s((a),(b),(c),(d))

#endif //defined(SGX_TRUSTED) && !defined(SERVTD_ATTEST)

#endif //QVL_COMPAT_MEM_S_H
