/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

#include "sgx_dcap_root_key_id.h"

#include "gtest/gtest.h"

/* The same comparators, compiled as C for trusted land (root_key_id_trusted.c). */
extern "C" bool trusted_root_key_id_matches(const uint8_t *p_root_key_id, size_t root_key_id_size, const char *p_ref);
extern "C" bool trusted_token_root_key_id_matches(const char *p_token_root_key_id, size_t token_root_key_id_size, const char *p_ref);

namespace {

constexpr size_t ROOT_KEY_ID_BYTES = 48;
constexpr size_t ROOT_KEY_ID_CHARS = 2 * ROOT_KEY_ID_BYTES;

static_assert(sizeof(INTEL_ROOT_KEY_ID_LIV) == ROOT_KEY_ID_CHARS + 1, "LIV id length");
static_assert(sizeof(INTEL_ROOT_KEY_ID_SBX) == ROOT_KEY_ID_CHARS + 1, "SBX id length");
static_assert(sizeof(INTEL_ROOT_KEY_ID_VAL) == ROOT_KEY_ID_CHARS + 1, "VAL id length");

/* Expected values derived independently of the header: SHA-384 computed over
 * the raw root CA public keys, and the token form produced the way QvE emits
 * it (bytes reversed, then uppercase hex). */
const uint8_t kLivId[ROOT_KEY_ID_BYTES] = {
    0x46, 0xE4, 0x03, 0xBD, 0x34, 0xF0, 0x5A, 0x3F, 0x28, 0x17, 0xAB, 0x9B,
    0xAD, 0xCA, 0xAC, 0xC7, 0xFF, 0xC9, 0x8E, 0x0F, 0x26, 0x10, 0x08, 0xCD,
    0x30, 0xDA, 0xE9, 0x36, 0xCA, 0xCE, 0x18, 0xD5, 0xDC, 0xF5, 0x8E, 0xEF,
    0x31, 0x46, 0x36, 0x13, 0xDE, 0x15, 0x70, 0xD5, 0x16, 0x20, 0x09, 0x93 };
const char kLivToken[] = "93092016D57015DE13364631EF8EF5DCD518CECA36E9DA30CD0810260F8EC9FFC7ACCAAD9BAB17283F5AF034BD03E446";
const uint8_t kSbxId[ROOT_KEY_ID_BYTES] = {
    0x22, 0x63, 0x28, 0x37, 0xCF, 0xBF, 0x74, 0xAD, 0x21, 0x92, 0xEE, 0xE3,
    0x01, 0x6C, 0x31, 0x8D, 0xFB, 0x44, 0xFF, 0x5C, 0x82, 0x5D, 0xA8, 0xCA,
    0x6D, 0xC7, 0x78, 0xAA, 0x8B, 0x42, 0xA9, 0xDD, 0x45, 0xAC, 0x60, 0x7A,
    0xF9, 0xCC, 0x0A, 0x84, 0xD7, 0x1F, 0x7A, 0xE7, 0x23, 0xF7, 0x6C, 0x66 };
const char kSbxToken[] = "666CF723E77A1FD7840ACCF97A60AC45DDA9428BAA78C76DCAA85D825CFF44FB8D316C01E3EE9221AD74BFCF37286322";
const uint8_t kValId[ROOT_KEY_ID_BYTES] = {
    0x81, 0xC5, 0xBD, 0xE4, 0xD3, 0x38, 0x95, 0xEB, 0x82, 0x50, 0x82, 0x2A,
    0x52, 0xC6, 0x0E, 0xE1, 0xE8, 0xCB, 0xB6, 0x63, 0x29, 0x19, 0x19, 0xFC,
    0x55, 0x66, 0xBC, 0x8C, 0xC4, 0x89, 0xDE, 0xF8, 0x67, 0xA1, 0x18, 0x63,
    0x7E, 0xC2, 0x22, 0x9A, 0xC6, 0xA7, 0xDE, 0x99, 0xC8, 0x21, 0x9D, 0x04 };
const char kValToken[] = "049D21C899DEA7C69A22C27E6318A167F8DE89C48CBC6655FC19192963B6CBE8E10EC6522A825082EB9538D3E4BDC581";

struct Env {
    const char *name;
    const char *ref;
    const uint8_t *id;
    const char *token;
};

const Env kEnvs[] = {
    { "LIV", INTEL_ROOT_KEY_ID_LIV, kLivId, kLivToken },
    { "SBX", INTEL_ROOT_KEY_ID_SBX, kSbxId, kSbxToken },
    { "VAL", INTEL_ROOT_KEY_ID_VAL, kValId, kValToken },
};

/* Upper-cases hex letters only, like the header. */
std::string to_upper_hex(std::string s)
{
    for (char &c : s)
        if (c >= 'a' && c <= 'f')
            c = static_cast<char>(c - 'a' + 'A');
    return s;
}

std::string to_lower(std::string s)
{
    for (char &c : s)
        if (c >= 'A' && c <= 'F')
            c = static_cast<char>(c - 'A' + 'a');
    return s;
}

/* Test helper: puts `len` bytes right before an inaccessible (PROT_NONE) page,
 * so reading even one byte past them crashes the test - no sanitizer needed.
 * The NeverReadsPastItsInputs tests use it to check the documented read
 * bounds. */
class GuardedBuffer
{
public:
    GuardedBuffer(const void *src, size_t len)
    {
        m_page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
        if (len > m_page)
            throw std::invalid_argument("GuardedBuffer: len exceeds a page");
        void *base = mmap(nullptr, 2 * m_page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (base == MAP_FAILED)
            throw std::runtime_error("GuardedBuffer: mmap failed");
        m_base = static_cast<uint8_t *>(base);
        if (mprotect(m_base + m_page, m_page, PROT_NONE) != 0) {
            munmap(m_base, 2 * m_page);
            throw std::runtime_error("GuardedBuffer: mprotect failed");
        }
        m_data = m_base + m_page - len;
        if (len)
            memcpy(m_data, src, len);
    }
    ~GuardedBuffer() { munmap(m_base, 2 * m_page); }
    GuardedBuffer(const GuardedBuffer &) = delete;
    GuardedBuffer &operator=(const GuardedBuffer &) = delete;

    const uint8_t *bytes() const { return m_data; }
    const char *chars() const { return reinterpret_cast<const char *>(m_data); }

private:
    size_t m_page = 0;
    uint8_t *m_base = nullptr;
    uint8_t *m_data = nullptr;
};

/* Straightforward reference semantics, for the randomized test. */
size_t bounded_strlen(const char *s, size_t max)
{
    size_t i = 0;
    while (i < max && s[i])
        i++;
    return i;
}

bool model_id_matches(const uint8_t *id, size_t root_key_id_size, const char *ref)
{
    if (root_key_id_size != ROOT_KEY_ID_BYTES || bounded_strlen(ref, ROOT_KEY_ID_CHARS + 1) != ROOT_KEY_ID_CHARS)
        return false;
    char hex[ROOT_KEY_ID_CHARS + 1];
    for (size_t i = 0; i < ROOT_KEY_ID_BYTES; i++)
        snprintf(hex + 2 * i, 3, "%02X", id[i]);
    return to_upper_hex(std::string(ref, ROOT_KEY_ID_CHARS)) == hex;
}

bool model_token_matches(const char *token, size_t token_root_key_id_size, const char *ref)
{
    if (token_root_key_id_size != ROOT_KEY_ID_CHARS || bounded_strlen(ref, ROOT_KEY_ID_CHARS + 1) != ROOT_KEY_ID_CHARS)
        return false;
    const std::string up_ref = to_upper_hex(std::string(ref, ROOT_KEY_ID_CHARS));
    const std::string up_tok = to_upper_hex(std::string(token, ROOT_KEY_ID_CHARS));
    for (size_t i = 0; i < ROOT_KEY_ID_CHARS; i++)
        if (!strchr("0123456789ABCDEF", up_ref[i]) || up_ref[i] == '\0')
            return false;
    for (size_t b = 0; b < ROOT_KEY_ID_BYTES; b++) {
        const size_t r = ROOT_KEY_ID_BYTES - 1 - b;
        if (up_tok[2 * b] != up_ref[2 * r] || up_tok[2 * b + 1] != up_ref[2 * r + 1])
            return false;
    }
    return true;
}

} // namespace

/* ---- The published constants ------------------------------------------- */

TEST(RootKeyIdConstants, AreUppercaseHexOfTheIndependentlyDerivedDigests)
{
    for (const Env &e : kEnvs) {
        SCOPED_TRACE(e.name);
        ASSERT_EQ(strlen(e.ref), ROOT_KEY_ID_CHARS);
        std::string expected;
        char byte[3];
        for (size_t i = 0; i < ROOT_KEY_ID_BYTES; i++) {
            snprintf(byte, sizeof(byte), "%02X", e.id[i]);
            expected += byte;
        }
        EXPECT_EQ(std::string(e.ref), expected);
    }
}

TEST(RootKeyIdConstants, AreDistinct)
{
    EXPECT_STRNE(INTEL_ROOT_KEY_ID_LIV, INTEL_ROOT_KEY_ID_SBX);
    EXPECT_STRNE(INTEL_ROOT_KEY_ID_LIV, INTEL_ROOT_KEY_ID_VAL);
    EXPECT_STRNE(INTEL_ROOT_KEY_ID_SBX, INTEL_ROOT_KEY_ID_VAL);
}

/* ---- tee_qv_root_key_id_matches (supplemental data) ------------------- */

TEST(RootKeyIdMatches, MatchesOnlyItsOwnEnvironment)
{
    for (const Env &id : kEnvs)
        for (const Env &ref : kEnvs) {
            SCOPED_TRACE(std::string(id.name) + " id vs " + ref.name + " ref");
            const bool same = (&id == &ref);
            EXPECT_EQ(tee_qv_root_key_id_matches(id.id, ROOT_KEY_ID_BYTES, ref.ref), same);
            EXPECT_EQ(trusted_root_key_id_matches(id.id, ROOT_KEY_ID_BYTES, ref.ref), same);
        }
}

TEST(RootKeyIdMatches, RejectsNullArguments)
{
    EXPECT_FALSE(tee_qv_root_key_id_matches(nullptr, ROOT_KEY_ID_BYTES, INTEL_ROOT_KEY_ID_LIV));
    EXPECT_FALSE(tee_qv_root_key_id_matches(kLivId, ROOT_KEY_ID_BYTES, nullptr));
    EXPECT_FALSE(tee_qv_root_key_id_matches(nullptr, 0, nullptr));
}

TEST(RootKeyIdMatches, RejectsAnySizeButTheExactOne)
{
    for (size_t size : { size_t(0), size_t(1), ROOT_KEY_ID_BYTES - 1, ROOT_KEY_ID_BYTES + 1,
                         ROOT_KEY_ID_CHARS, SIZE_MAX }) {
        SCOPED_TRACE(size);
        EXPECT_FALSE(tee_qv_root_key_id_matches(kLivId, size, INTEL_ROOT_KEY_ID_LIV));
    }
}

TEST(RootKeyIdMatches, RejectsEverySingleBitFlip)
{
    for (size_t i = 0; i < ROOT_KEY_ID_BYTES; i++)
        for (unsigned bit = 0; bit < 8; bit++) {
            uint8_t id[ROOT_KEY_ID_BYTES];
            memcpy(id, kLivId, sizeof(id));
            id[i] = static_cast<uint8_t>(id[i] ^ (1u << bit));
            EXPECT_FALSE(tee_qv_root_key_id_matches(id, sizeof(id), INTEL_ROOT_KEY_ID_LIV))
                << "byte " << i << " bit " << bit;
        }
}

TEST(RootKeyIdMatches, IsCaseInsensitive)
{
    const std::string lower = to_lower(INTEL_ROOT_KEY_ID_LIV);
    EXPECT_TRUE(tee_qv_root_key_id_matches(kLivId, ROOT_KEY_ID_BYTES, lower.c_str()));
    EXPECT_TRUE(trusted_root_key_id_matches(kLivId, ROOT_KEY_ID_BYTES, lower.c_str()));
    for (size_t i = 0; i < ROOT_KEY_ID_CHARS; i++) {
        std::string ref = INTEL_ROOT_KEY_ID_LIV;
        ref[i] = lower[i];
        EXPECT_TRUE(tee_qv_root_key_id_matches(kLivId, ROOT_KEY_ID_BYTES, ref.c_str())) << "char " << i;
    }
    /* Case folding must not let a lowercase reference of another root through. */
    EXPECT_FALSE(tee_qv_root_key_id_matches(kLivId, ROOT_KEY_ID_BYTES, to_lower(INTEL_ROOT_KEY_ID_SBX).c_str()));
}

TEST(RootKeyIdMatches, RejectsMalformedReference)
{
    const std::string good = INTEL_ROOT_KEY_ID_LIV;
    for (size_t len = 0; len < ROOT_KEY_ID_CHARS; len++)
        EXPECT_FALSE(tee_qv_root_key_id_matches(kLivId, ROOT_KEY_ID_BYTES, good.substr(0, len).c_str()))
            << "prefix " << len;
    EXPECT_FALSE(tee_qv_root_key_id_matches(kLivId, ROOT_KEY_ID_BYTES, (good + "0").c_str()));
    for (size_t i = 0; i < ROOT_KEY_ID_CHARS; i++) {
        std::string ref = good;
        ref[i] = 'G';
        EXPECT_FALSE(tee_qv_root_key_id_matches(kLivId, ROOT_KEY_ID_BYTES, ref.c_str())) << "non-hex at " << i;
        ref[i] = ' ';
        EXPECT_FALSE(tee_qv_root_key_id_matches(kLivId, ROOT_KEY_ID_BYTES, ref.c_str())) << "space at " << i;
    }
}

TEST(RootKeyIdMatches, NeverReadsPastItsInputs)
{
    /* Each input ends flush against an inaccessible page. */
    GuardedBuffer id(kLivId, ROOT_KEY_ID_BYTES);
    GuardedBuffer ref(INTEL_ROOT_KEY_ID_LIV, ROOT_KEY_ID_CHARS + 1);
    EXPECT_TRUE(tee_qv_root_key_id_matches(id.bytes(), ROOT_KEY_ID_BYTES, ref.chars()));

    /* A short id buffer is rejected by its size, before any read. */
    GuardedBuffer short_id(kLivId, ROOT_KEY_ID_BYTES - 1);
    EXPECT_FALSE(tee_qv_root_key_id_matches(short_id.bytes(), ROOT_KEY_ID_BYTES - 1, ref.chars()));

    /* A reference without a terminator is read at most 97 chars. */
    GuardedBuffer unterminated(INTEL_ROOT_KEY_ID_LIV "0", ROOT_KEY_ID_CHARS + 1);
    EXPECT_FALSE(tee_qv_root_key_id_matches(id.bytes(), ROOT_KEY_ID_BYTES, unterminated.chars()));

    /* A short reference is read only up to its NUL. */
    for (size_t len = 0; len < ROOT_KEY_ID_CHARS; len++) {
        std::string s = std::string(INTEL_ROOT_KEY_ID_LIV).substr(0, len);
        GuardedBuffer short_ref(s.c_str(), len + 1);
        EXPECT_FALSE(tee_qv_root_key_id_matches(id.bytes(), ROOT_KEY_ID_BYTES, short_ref.chars())) << len;
    }
}

/* ---- tee_qv_token_root_key_id_matches (QVT/JWT claim) ----------------- */

TEST(TokenRootKeyIdMatches, MatchesOnlyItsOwnEnvironment)
{
    for (const Env &tok : kEnvs)
        for (const Env &ref : kEnvs) {
            SCOPED_TRACE(std::string(tok.name) + " token vs " + ref.name + " ref");
            const bool same = (&tok == &ref);
            EXPECT_EQ(tee_qv_token_root_key_id_matches(tok.token, ROOT_KEY_ID_CHARS, ref.ref), same);
            EXPECT_EQ(trusted_token_root_key_id_matches(tok.token, ROOT_KEY_ID_CHARS, ref.ref), same);
        }
}

TEST(TokenRootKeyIdMatches, ExpectsTheReversedByteOrder)
{
    /* Same digest, but in supplemental-data byte order: not what the token carries. */
    EXPECT_FALSE(tee_qv_token_root_key_id_matches(INTEL_ROOT_KEY_ID_LIV, ROOT_KEY_ID_CHARS, INTEL_ROOT_KEY_ID_LIV));
    /* Character-wise reversal swaps the nibbles of every byte: also wrong. */
    std::string chars_reversed(INTEL_ROOT_KEY_ID_LIV);
    std::reverse(chars_reversed.begin(), chars_reversed.end());
    EXPECT_FALSE(tee_qv_token_root_key_id_matches(chars_reversed.c_str(), ROOT_KEY_ID_CHARS, INTEL_ROOT_KEY_ID_LIV));
}

TEST(TokenRootKeyIdMatches, NeedsNoTerminator)
{
    /* E.g. a slice straight out of the JSON payload. */
    const std::string json = std::string("{\"root_key_id\":\"") + kLivToken + "\",\"x\":1}";
    const char *claim = json.c_str() + strlen("{\"root_key_id\":\"");
    EXPECT_TRUE(tee_qv_token_root_key_id_matches(claim, ROOT_KEY_ID_CHARS, INTEL_ROOT_KEY_ID_LIV));
}

TEST(TokenRootKeyIdMatches, RejectsNullArguments)
{
    EXPECT_FALSE(tee_qv_token_root_key_id_matches(nullptr, ROOT_KEY_ID_CHARS, INTEL_ROOT_KEY_ID_LIV));
    EXPECT_FALSE(tee_qv_token_root_key_id_matches(kLivToken, ROOT_KEY_ID_CHARS, nullptr));
    EXPECT_FALSE(tee_qv_token_root_key_id_matches(nullptr, 0, nullptr));
}

TEST(TokenRootKeyIdMatches, RejectsAnyLengthButTheExactOne)
{
    for (size_t len : { size_t(0), size_t(1), ROOT_KEY_ID_BYTES, ROOT_KEY_ID_CHARS - 1,
                        ROOT_KEY_ID_CHARS + 1, SIZE_MAX }) {
        SCOPED_TRACE(len);
        EXPECT_FALSE(tee_qv_token_root_key_id_matches(kLivToken, len, INTEL_ROOT_KEY_ID_LIV));
    }
    /* The surrounding JSON quotes are not part of the claim value. */
    const std::string quoted = std::string("\"") + kLivToken + "\"";
    EXPECT_FALSE(tee_qv_token_root_key_id_matches(quoted.c_str(), quoted.size(), INTEL_ROOT_KEY_ID_LIV));
}

TEST(TokenRootKeyIdMatches, RejectsEverySingleCharChange)
{
    for (size_t i = 0; i < ROOT_KEY_ID_CHARS; i++) {
        std::string tok = kLivToken;
        tok[i] = (tok[i] == '0') ? '1' : '0';
        EXPECT_FALSE(tee_qv_token_root_key_id_matches(tok.data(), ROOT_KEY_ID_CHARS, INTEL_ROOT_KEY_ID_LIV))
            << "digit changed at " << i;
        tok[i] = '\0';
        EXPECT_FALSE(tee_qv_token_root_key_id_matches(tok.data(), ROOT_KEY_ID_CHARS, INTEL_ROOT_KEY_ID_LIV))
            << "NUL at " << i;
    }
}

TEST(TokenRootKeyIdMatches, IsCaseInsensitive)
{
    const std::string lower_tok = to_lower(kLivToken);
    const std::string lower_ref = to_lower(INTEL_ROOT_KEY_ID_LIV);
    EXPECT_TRUE(tee_qv_token_root_key_id_matches(lower_tok.data(), ROOT_KEY_ID_CHARS, INTEL_ROOT_KEY_ID_LIV));
    EXPECT_TRUE(tee_qv_token_root_key_id_matches(kLivToken, ROOT_KEY_ID_CHARS, lower_ref.c_str()));
    EXPECT_TRUE(tee_qv_token_root_key_id_matches(lower_tok.data(), ROOT_KEY_ID_CHARS, lower_ref.c_str()));
    EXPECT_TRUE(trusted_token_root_key_id_matches(lower_tok.data(), ROOT_KEY_ID_CHARS, lower_ref.c_str()));
    for (size_t i = 0; i < ROOT_KEY_ID_CHARS; i++) {
        std::string tok = kLivToken;
        tok[i] = lower_tok[i];
        EXPECT_TRUE(tee_qv_token_root_key_id_matches(tok.data(), ROOT_KEY_ID_CHARS, INTEL_ROOT_KEY_ID_LIV))
            << "char " << i;
    }
    EXPECT_FALSE(tee_qv_token_root_key_id_matches(lower_tok.data(), ROOT_KEY_ID_CHARS, to_lower(INTEL_ROOT_KEY_ID_SBX).c_str()));
}

TEST(TokenRootKeyIdMatches, RejectsMalformedReference)
{
    const std::string good = INTEL_ROOT_KEY_ID_LIV;
    for (size_t len = 0; len < ROOT_KEY_ID_CHARS; len++)
        EXPECT_FALSE(tee_qv_token_root_key_id_matches(kLivToken, ROOT_KEY_ID_CHARS, good.substr(0, len).c_str()))
            << "prefix " << len;
    EXPECT_FALSE(tee_qv_token_root_key_id_matches(kLivToken, ROOT_KEY_ID_CHARS, (good + "0").c_str()));

    /* A malformed reference never matches, even a token of the same characters. */
    const std::string g(ROOT_KEY_ID_CHARS, 'G');
    EXPECT_FALSE(tee_qv_token_root_key_id_matches(g.data(), ROOT_KEY_ID_CHARS, g.c_str()));
    for (size_t i = 0; i < ROOT_KEY_ID_CHARS; i++) {
        std::string ref = good;
        ref[i] = 'G';
        EXPECT_FALSE(tee_qv_token_root_key_id_matches(kLivToken, ROOT_KEY_ID_CHARS, ref.c_str())) << "non-hex at " << i;
    }
}

TEST(TokenRootKeyIdMatches, NeverReadsPastItsInputs)
{
    /* The token has no terminator and ends flush against an inaccessible page. */
    GuardedBuffer tok(kLivToken, ROOT_KEY_ID_CHARS);
    GuardedBuffer ref(INTEL_ROOT_KEY_ID_LIV, ROOT_KEY_ID_CHARS + 1);
    EXPECT_TRUE(tee_qv_token_root_key_id_matches(tok.chars(), ROOT_KEY_ID_CHARS, ref.chars()));

    /* A short token is rejected by its length, before any read. */
    GuardedBuffer short_tok(kLivToken, ROOT_KEY_ID_CHARS - 1);
    EXPECT_FALSE(tee_qv_token_root_key_id_matches(short_tok.chars(), ROOT_KEY_ID_CHARS - 1, ref.chars()));

    /* A reference without a terminator is read at most 97 chars. */
    GuardedBuffer unterminated(INTEL_ROOT_KEY_ID_LIV "0", ROOT_KEY_ID_CHARS + 1);
    EXPECT_FALSE(tee_qv_token_root_key_id_matches(tok.chars(), ROOT_KEY_ID_CHARS, unterminated.chars()));

    /* A short reference is read only up to its NUL. */
    for (size_t len = 0; len < ROOT_KEY_ID_CHARS; len++) {
        std::string s = std::string(INTEL_ROOT_KEY_ID_LIV).substr(0, len);
        GuardedBuffer short_ref(s.c_str(), len + 1);
        EXPECT_FALSE(tee_qv_token_root_key_id_matches(tok.chars(), ROOT_KEY_ID_CHARS, short_ref.chars())) << len;
    }
}

/* ---- Arbitrary input ---------------------------------------------------- */

TEST(RootKeyIdRandomized, AgreesWithReferenceSemanticsOnArbitraryBytes)
{
    std::mt19937 rng(20261013u); /* fixed seed: deterministic */
    auto byte = [&rng]() { return static_cast<uint8_t>(rng()); };
    for (int it = 0; it < 100000; it++) {
        const Env &e = kEnvs[rng() % 3];
        /* Mostly well-formed and valid lengths, mutated in a few places. */
        std::vector<uint8_t> id(e.id, e.id + ROOT_KEY_ID_BYTES);
        std::string tok = e.token;
        std::string ref = kEnvs[(rng() % 4) ? (&e - kEnvs) : rng() % 3].ref;
        if (rng() % 2) id[rng() % id.size()] = byte();
        if (rng() % 2) tok[rng() % tok.size()] = static_cast<char>(byte());
        if (rng() % 3 == 0) ref[rng() % ref.size()] = static_cast<char>(byte());
        if (rng() % 8 == 0) id.resize(rng() % 64, byte());
        if (rng() % 8 == 0) tok.resize(rng() % 128, static_cast<char>(byte()));
        if (rng() % 8 == 0) ref.resize(rng() % 128, static_cast<char>(byte()));

        EXPECT_EQ(tee_qv_root_key_id_matches(id.data(), id.size(), ref.c_str()),
                  model_id_matches(id.data(), id.size(), ref.c_str())) << "iteration " << it;
        EXPECT_EQ(tee_qv_token_root_key_id_matches(tok.data(), tok.size(), ref.c_str()),
                  model_token_matches(tok.data(), tok.size(), ref.c_str())) << "iteration " << it;
    }
}
