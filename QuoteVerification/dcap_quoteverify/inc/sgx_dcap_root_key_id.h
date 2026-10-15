/*
 * Copyright (C) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */
/**
 * File: sgx_dcap_root_key_id.h
 *
 * Description: Intel SGX root key ids, and inline checks of the root key id
 * reported by quote verification. Needs no other header and no library, so it
 * works without linking sgx_dcap_quoteverify, and in an enclave.
 */

#ifndef _SGX_DCAP_ROOT_KEY_ID_H_
#define _SGX_DCAP_ROOT_KEY_ID_H_

#include <stddef.h>
#include <stdint.h>
#ifndef __cplusplus
#include <stdbool.h>
#endif

//SHA-384 of the Intel SGX Root CA public key (65-byte uncompressed point) per
//attestation environment, as uppercase hex in reading order - the order
//sha384sum prints, and the byte order of sgx_ql_qv_supplemental_t::root_key_id.
//
//To reproduce a value (the DER public key ends with the point):
//  LIV: https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.cer
//  SBX: https://sbx-certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.cer
//  VAL: https://validation-certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.cer
//  curl -fsSL <URL> | openssl x509 -inform DER -noout -pubkey |
//    openssl pkey -pubin -outform DER | tail -c 65 | openssl dgst -sha384
#define INTEL_ROOT_KEY_ID_LIV "46E403BD34F05A3F2817AB9BADCAACC7FFC98E0F261008CD30DAE936CACE18D5DCF58EEF31463613DE1570D516200993"
#define INTEL_ROOT_KEY_ID_SBX "22632837CFBF74AD2192EEE3016C318DFB44FF5C825DA8CA6DC778AA8B42A9DD45AC607AF9CC0A84D71F7AE723F76C66"
#define INTEL_ROOT_KEY_ID_VAL "81C5BDE4D33895EB8250822A52C60EE1E8CBB663291919FC5566BC8CC489DEF867A118637EC2229AC6A7DE99C8219D04"

/* Internal: upper-cases a hex letter, leaves any other char as is. */
static __inline char tee_qv_internal_hex_upper(char c)
{
    return (c >= 'a' && c <= 'f') ? (char)(c - 'a' + 'A') : c;
}

/**
 * Check sgx_ql_qv_supplemental_t::root_key_id against an expected id.
 *
 * Inline so the check is compiled into the caller - in an enclave, into its
 * measured code.
 *
 *     if (!tee_qv_root_key_id_matches(p_supp->root_key_id,
 *                                     sizeof(p_supp->root_key_id),
 *                                     INTEL_ROOT_KEY_ID_LIV))
 *         reject the quote;
 *
 * @param[in] p_root_key_id    The root key id.
 * @param[in] root_key_id_size Size of p_root_key_id; anything but 48 does not
 *                             match.
 * @param[in] p_ref            Expected id as hex, e.g. INTEL_ROOT_KEY_ID_LIV.
 *                             NUL-terminated; read up to the NUL, at most 97
 *                             chars.
 *
 * @return true on a match. Hex digits compare case-insensitively; a p_ref that
 *         is not exactly 96 hex digits never matches. Reads at most
 *         root_key_id_size bytes of p_root_key_id.
 */
static __inline bool tee_qv_root_key_id_matches(const uint8_t *p_root_key_id, size_t root_key_id_size, const char *p_ref)
{
    const size_t n = sizeof(INTEL_ROOT_KEY_ID_LIV) - 1;
    size_t i;
    if (!p_root_key_id || root_key_id_size != n / 2 || !p_ref)
    {
        return false;
    }
    /* Hex-encodes p_root_key_id on the fly while comparing. Stops at p_ref's
     * NUL, which never equals a digit. */
    for (i = 0; i < n; i++)
    {
        const uint8_t byte = p_root_key_id[i / 2];
        if (tee_qv_internal_hex_upper(p_ref[i]) != "0123456789ABCDEF"[(i & 1) ? byte & 0xF : byte >> 4])
        {
            return false;
        }
    }
    return p_ref[n] == '\0';
}

/**
 * Check the "root_key_id" claim of a QVT/JWT result token
 * (tee_verify_quote_qvt()) against an expected id.
 *
 * The claim is the same digest with its byte order reversed; this accounts for
 * that, so p_ref is the same INTEL_ROOT_KEY_ID_* value as for supplemental data.
 *
 *     if (!tee_qv_token_root_key_id_matches(claim, claim_size, INTEL_ROOT_KEY_ID_LIV))
 *         reject the token;
 *
 * @param[in] p_token_root_key_id    The claim's value, without quotes; need not
 *                                   be NUL-terminated.
 * @param[in] token_root_key_id_size Size of p_token_root_key_id in chars;
 *                                   anything but 96 does not match.
 * @param[in] p_ref                  Expected id as hex, e.g.
 *                                   INTEL_ROOT_KEY_ID_LIV. NUL-terminated; read
 *                                   up to the NUL, at most 97 chars.
 *
 * @return true on a match. Hex digits compare case-insensitively; a p_ref that
 *         is not exactly 96 hex digits never matches. Reads at most
 *         token_root_key_id_size chars of p_token_root_key_id.
 */
static __inline bool tee_qv_token_root_key_id_matches(const char *p_token_root_key_id, size_t token_root_key_id_size, const char *p_ref)
{
    const size_t n = sizeof(INTEL_ROOT_KEY_ID_LIV) - 1;
    size_t i;
    if (!p_token_root_key_id || token_root_key_id_size != n || !p_ref)
    {
        return false;
    }
    /* Validate p_ref in order (stopping at its NUL) before reading it out of
     * order below. */
    for (i = 0; i < n; i++)
    {
        const char c = tee_qv_internal_hex_upper(p_ref[i]);
        if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')))
        {
            return false;
        }
    }
    if (p_ref[n])
    {
        return false;
    }
    for (i = 0; i < n; i++)
    {
        if (tee_qv_internal_hex_upper(p_token_root_key_id[i]) !=
            tee_qv_internal_hex_upper(p_ref[n - 2 - (i & ~(size_t)1) + (i & 1)]))
        {
            return false;
        }
    }
    return true;
}

#endif /* !_SGX_DCAP_ROOT_KEY_ID_H_ */
