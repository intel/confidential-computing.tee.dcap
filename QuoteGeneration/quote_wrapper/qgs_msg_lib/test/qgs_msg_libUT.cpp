/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "qgs_msg_lib.h"

#include <cstdint>
#include <cstring>
#include <vector>

#include "gtest/gtest.h"

namespace {

struct QgsBuf {
    uint8_t *data = nullptr;
    uint32_t size = 0;
    ~QgsBuf() { qgs_msg_free(data); }
};

constexpr uint16_t kMajorVer = 1;
constexpr uint16_t kMinorVer = 1;

// -------------------- qgs_msg_free --------------------

TEST(QgsMsgFreeTest, NullIsSafe) {
    qgs_msg_free(nullptr);  // must not crash
    SUCCEED();
}

// -------------------- gen_get_quote_req --------------------

TEST(GenGetQuoteReqTest, RejectsNullReport) {
    QgsBuf out;
    EXPECT_EQ(qgs_msg_gen_get_quote_req(nullptr, 32, nullptr, 0,
                                        &out.data, &out.size),
              QGS_MSG_ERROR_INVALID_PARAMETER);
}

TEST(GenGetQuoteReqTest, RejectsZeroReportSize) {
    const uint8_t report[1] = {0};
    QgsBuf out;
    EXPECT_EQ(qgs_msg_gen_get_quote_req(report, 0, nullptr, 0,
                                        &out.data, &out.size),
              QGS_MSG_ERROR_INVALID_PARAMETER);
}

TEST(GenGetQuoteReqTest, RejectsIdListPointerAndSizeMismatch) {
    const uint8_t report[4] = {1, 2, 3, 4};
    const uint8_t id_list[2] = {0xAA, 0xBB};
    QgsBuf out;
    // p_id_list != NULL but id_list_size == 0
    EXPECT_EQ(qgs_msg_gen_get_quote_req(report, sizeof(report),
                                        id_list, 0,
                                        &out.data, &out.size),
              QGS_MSG_ERROR_INVALID_PARAMETER);
    // p_id_list == NULL but id_list_size != 0
    EXPECT_EQ(qgs_msg_gen_get_quote_req(report, sizeof(report),
                                        nullptr, 8,
                                        &out.data, &out.size),
              QGS_MSG_ERROR_INVALID_PARAMETER);
}

TEST(GenGetQuoteReqTest, RejectsNullOutputPointers) {
    const uint8_t report[4] = {1, 2, 3, 4};
    uint8_t *p = nullptr;
    uint32_t sz = 0;
    EXPECT_EQ(qgs_msg_gen_get_quote_req(report, 4, nullptr, 0, nullptr, &sz),
              QGS_MSG_ERROR_INVALID_PARAMETER);
    EXPECT_EQ(qgs_msg_gen_get_quote_req(report, 4, nullptr, 0, &p, nullptr),
              QGS_MSG_ERROR_INVALID_PARAMETER);
}

TEST(GenGetQuoteReqTest, HappyPathWithoutIdList) {
    const uint8_t report[16] = {0xDE, 0xAD, 0xBE, 0xEF};
    QgsBuf out;
    ASSERT_EQ(qgs_msg_gen_get_quote_req(report, sizeof(report),
                                        nullptr, 0,
                                        &out.data, &out.size),
              QGS_MSG_SUCCESS);
    ASSERT_NE(out.data, nullptr);
    ASSERT_EQ(out.size, sizeof(qgs_msg_get_quote_req_t) + sizeof(report));

    auto *hdr = reinterpret_cast<qgs_msg_get_quote_req_t *>(out.data);
    EXPECT_EQ(hdr->header.major_version, kMajorVer);
    EXPECT_EQ(hdr->header.minor_version, kMinorVer);
    EXPECT_EQ(hdr->header.type, static_cast<uint32_t>(GET_QUOTE_REQ));
    EXPECT_EQ(hdr->header.size, out.size);
    EXPECT_EQ(hdr->header.error_code, 0u);
    EXPECT_EQ(hdr->report_size, sizeof(report));
    EXPECT_EQ(hdr->id_list_size, 0u);
    EXPECT_EQ(std::memcmp(hdr->report_id_list, report, sizeof(report)), 0);
}

TEST(GenGetQuoteReqTest, HappyPathWithIdList) {
    const uint8_t report[8]  = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
    const uint8_t id_list[3] = {0xAA, 0xBB, 0xCC};
    QgsBuf out;
    ASSERT_EQ(qgs_msg_gen_get_quote_req(report, sizeof(report),
                                        id_list, sizeof(id_list),
                                        &out.data, &out.size),
              QGS_MSG_SUCCESS);
    auto *hdr = reinterpret_cast<qgs_msg_get_quote_req_t *>(out.data);
    EXPECT_EQ(hdr->report_size, sizeof(report));
    EXPECT_EQ(hdr->id_list_size, sizeof(id_list));
    EXPECT_EQ(std::memcmp(hdr->report_id_list, report, sizeof(report)), 0);
    EXPECT_EQ(std::memcmp(hdr->report_id_list + sizeof(report),
                          id_list, sizeof(id_list)), 0);
}

// -------------------- inflate_get_quote_req --------------------

TEST(InflateGetQuoteReqTest, RoundTrip) {
    const uint8_t report[12] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    const uint8_t id_list[5] = {0x10, 0x20, 0x30, 0x40, 0x50};
    QgsBuf serialized;
    ASSERT_EQ(qgs_msg_gen_get_quote_req(report, sizeof(report),
                                        id_list, sizeof(id_list),
                                        &serialized.data, &serialized.size),
              QGS_MSG_SUCCESS);

    const uint8_t *p_report = nullptr;
    const uint8_t *p_id_list = nullptr;
    uint32_t report_size = 0;
    uint32_t id_list_size = 0;
    ASSERT_EQ(qgs_msg_inflate_get_quote_req(serialized.data, serialized.size,
                                            &p_report, &report_size,
                                            &p_id_list, &id_list_size),
              QGS_MSG_SUCCESS);
    EXPECT_EQ(report_size, sizeof(report));
    EXPECT_EQ(id_list_size, sizeof(id_list));
    EXPECT_EQ(std::memcmp(p_report, report, sizeof(report)), 0);
    EXPECT_EQ(std::memcmp(p_id_list, id_list, sizeof(id_list)), 0);
}

TEST(InflateGetQuoteReqTest, NoIdListYieldsNullIdPointer) {
    const uint8_t report[4] = {0xCA, 0xFE, 0xBA, 0xBE};
    QgsBuf serialized;
    ASSERT_EQ(qgs_msg_gen_get_quote_req(report, sizeof(report),
                                        nullptr, 0,
                                        &serialized.data, &serialized.size),
              QGS_MSG_SUCCESS);

    const uint8_t *p_report = nullptr;
    const uint8_t *p_id_list = reinterpret_cast<const uint8_t *>(0xDEADBEEF);
    uint32_t report_size = 0;
    uint32_t id_list_size = 99;
    ASSERT_EQ(qgs_msg_inflate_get_quote_req(serialized.data, serialized.size,
                                            &p_report, &report_size,
                                            &p_id_list, &id_list_size),
              QGS_MSG_SUCCESS);
    EXPECT_EQ(id_list_size, 0u);
    EXPECT_EQ(p_id_list, nullptr);
}

TEST(InflateGetQuoteReqTest, RejectsBufferShorterThanHeader) {
    uint8_t junk[4] = {0};
    const uint8_t *r = nullptr, *l = nullptr;
    uint32_t rs = 0, ls = 0;
    EXPECT_EQ(qgs_msg_inflate_get_quote_req(junk, sizeof(junk),
                                            &r, &rs, &l, &ls),
              QGS_MSG_ERROR_INVALID_PARAMETER);
}

TEST(InflateGetQuoteReqTest, RejectsWrongMajorVersion) {
    const uint8_t report[4] = {1, 2, 3, 4};
    QgsBuf serialized;
    ASSERT_EQ(qgs_msg_gen_get_quote_req(report, sizeof(report),
                                        nullptr, 0,
                                        &serialized.data, &serialized.size),
              QGS_MSG_SUCCESS);
    reinterpret_cast<qgs_msg_get_quote_req_t *>(serialized.data)
        ->header.major_version = kMajorVer + 1;

    const uint8_t *r = nullptr, *l = nullptr;
    uint32_t rs = 0, ls = 0;
    EXPECT_EQ(qgs_msg_inflate_get_quote_req(serialized.data, serialized.size,
                                            &r, &rs, &l, &ls),
              QGS_MSG_ERROR_INVALID_VERSION);
}

TEST(InflateGetQuoteReqTest, RejectsWrongType) {
    const uint8_t report[4] = {1, 2, 3, 4};
    QgsBuf serialized;
    ASSERT_EQ(qgs_msg_gen_get_quote_req(report, sizeof(report),
                                        nullptr, 0,
                                        &serialized.data, &serialized.size),
              QGS_MSG_SUCCESS);
    reinterpret_cast<qgs_msg_get_quote_req_t *>(serialized.data)
        ->header.type = GET_COLLATERAL_REQ;

    const uint8_t *r = nullptr, *l = nullptr;
    uint32_t rs = 0, ls = 0;
    EXPECT_EQ(qgs_msg_inflate_get_quote_req(serialized.data, serialized.size,
                                            &r, &rs, &l, &ls),
              QGS_MSG_ERROR_INVALID_TYPE);
}

TEST(InflateGetQuoteReqTest, RejectsHeaderSizeMismatch) {
    const uint8_t report[4] = {1, 2, 3, 4};
    QgsBuf serialized;
    ASSERT_EQ(qgs_msg_gen_get_quote_req(report, sizeof(report),
                                        nullptr, 0,
                                        &serialized.data, &serialized.size),
              QGS_MSG_SUCCESS);
    reinterpret_cast<qgs_msg_get_quote_req_t *>(serialized.data)
        ->header.size = serialized.size + 1;

    const uint8_t *r = nullptr, *l = nullptr;
    uint32_t rs = 0, ls = 0;
    EXPECT_EQ(qgs_msg_inflate_get_quote_req(serialized.data, serialized.size,
                                            &r, &rs, &l, &ls),
              QGS_MSG_ERROR_INVALID_SIZE);
}

TEST(InflateGetQuoteReqTest, RejectsNonZeroErrorCode) {
    const uint8_t report[4] = {1, 2, 3, 4};
    QgsBuf serialized;
    ASSERT_EQ(qgs_msg_gen_get_quote_req(report, sizeof(report),
                                        nullptr, 0,
                                        &serialized.data, &serialized.size),
              QGS_MSG_SUCCESS);
    reinterpret_cast<qgs_msg_get_quote_req_t *>(serialized.data)
        ->header.error_code = 0x42;

    const uint8_t *r = nullptr, *l = nullptr;
    uint32_t rs = 0, ls = 0;
    EXPECT_EQ(qgs_msg_inflate_get_quote_req(serialized.data, serialized.size,
                                            &r, &rs, &l, &ls),
              QGS_MSG_ERROR_INVALID_CODE);
}

TEST(InflateGetQuoteReqTest, RejectsZeroReportSizeInPayload) {
    const uint8_t report[4] = {1, 2, 3, 4};
    QgsBuf serialized;
    ASSERT_EQ(qgs_msg_gen_get_quote_req(report, sizeof(report),
                                        nullptr, 0,
                                        &serialized.data, &serialized.size),
              QGS_MSG_SUCCESS);
    reinterpret_cast<qgs_msg_get_quote_req_t *>(serialized.data)
        ->report_size = 0;

    const uint8_t *r = nullptr, *l = nullptr;
    uint32_t rs = 0, ls = 0;
    EXPECT_EQ(qgs_msg_inflate_get_quote_req(serialized.data, serialized.size,
                                            &r, &rs, &l, &ls),
              QGS_MSG_ERROR_INVALID_CODE);
}

// -------------------- collateral_req round trip --------------------

TEST(GenInflateCollateralReqTest, RoundTrip) {
    const uint8_t fmspc[6]  = {0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6};
    const uint8_t pckca[10] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
    QgsBuf serialized;
    ASSERT_EQ(qgs_msg_gen_get_collateral_req(fmspc, sizeof(fmspc),
                                             pckca, sizeof(pckca),
                                             &serialized.data, &serialized.size),
              QGS_MSG_SUCCESS);

    const uint8_t *p_fmspc = nullptr;
    const uint8_t *p_pckca = nullptr;
    uint32_t fmspc_size = 0, pckca_size = 0;
    ASSERT_EQ(qgs_msg_inflate_get_collateral_req(serialized.data,
                                                 serialized.size,
                                                 &p_fmspc, &fmspc_size,
                                                 &p_pckca, &pckca_size),
              QGS_MSG_SUCCESS);
    EXPECT_EQ(fmspc_size, sizeof(fmspc));
    EXPECT_EQ(pckca_size, sizeof(pckca));
    EXPECT_EQ(std::memcmp(p_fmspc, fmspc, sizeof(fmspc)), 0);
    EXPECT_EQ(std::memcmp(p_pckca, pckca, sizeof(pckca)), 0);
}

TEST(GenInflateCollateralReqTest, GenRejectsZeroSizes) {
    const uint8_t fmspc[1] = {0};
    const uint8_t pckca[1] = {0};
    QgsBuf out;
    EXPECT_EQ(qgs_msg_gen_get_collateral_req(fmspc, 0, pckca, 1,
                                             &out.data, &out.size),
              QGS_MSG_ERROR_INVALID_PARAMETER);
    EXPECT_EQ(qgs_msg_gen_get_collateral_req(fmspc, 1, pckca, 0,
                                             &out.data, &out.size),
              QGS_MSG_ERROR_INVALID_PARAMETER);
    EXPECT_EQ(qgs_msg_gen_get_collateral_req(nullptr, 1, pckca, 1,
                                             &out.data, &out.size),
              QGS_MSG_ERROR_INVALID_PARAMETER);
}

// -------------------- gen_error_resp / gen_get_quote_resp --------------------

TEST(GenErrorRespTest, RejectsSuccessAsErrorCode) {
    QgsBuf out;
    EXPECT_EQ(qgs_msg_gen_error_resp(QGS_MSG_SUCCESS, GET_QUOTE_RESP,
                                     &out.data, &out.size),
              QGS_MSG_ERROR_INVALID_PARAMETER);
}

TEST(GenErrorRespTest, RejectsUnknownType) {
    QgsBuf out;
    EXPECT_EQ(qgs_msg_gen_error_resp(QGS_MSG_ERROR_UNEXPECTED, 0xDEAD,
                                     &out.data, &out.size),
              QGS_MSG_ERROR_INVALID_TYPE);
}

TEST(GenErrorRespTest, HappyPath) {
    QgsBuf out;
    ASSERT_EQ(qgs_msg_gen_error_resp(QGS_MSG_ERROR_OUT_OF_MEMORY,
                                     GET_COLLATERAL_RESP,
                                     &out.data, &out.size),
              QGS_MSG_SUCCESS);
    auto *hdr = reinterpret_cast<qgs_msg_header_t *>(out.data);
    EXPECT_EQ(hdr->type, static_cast<uint32_t>(GET_COLLATERAL_RESP));
    EXPECT_EQ(hdr->error_code,
              static_cast<uint32_t>(QGS_MSG_ERROR_OUT_OF_MEMORY));
    EXPECT_EQ(hdr->size, out.size);
}

TEST(GenInflateQuoteRespTest, RoundTrip) {
    const uint8_t id[4]    = {0xDE, 0xAD, 0xBE, 0xEF};
    const uint8_t quote[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    QgsBuf resp;
    ASSERT_EQ(qgs_msg_gen_get_quote_resp(id, sizeof(id),
                                         quote, sizeof(quote),
                                         &resp.data, &resp.size),
              QGS_MSG_SUCCESS);
    const uint8_t *p_id = nullptr, *p_quote = nullptr;
    uint32_t id_size = 0, quote_size = 0;
    ASSERT_EQ(qgs_msg_inflate_get_quote_resp(resp.data, resp.size,
                                             &p_id, &id_size,
                                             &p_quote, &quote_size),
              QGS_MSG_SUCCESS);
    EXPECT_EQ(id_size, sizeof(id));
    EXPECT_EQ(quote_size, sizeof(quote));
    EXPECT_EQ(std::memcmp(p_id, id, sizeof(id)), 0);
    EXPECT_EQ(std::memcmp(p_quote, quote, sizeof(quote)), 0);
}

}  // namespace
