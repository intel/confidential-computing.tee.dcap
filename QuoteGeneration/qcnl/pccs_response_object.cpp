/*
 * Copyright (C) 2011-2021 Intel Corporation. All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *   * Redistributions of source code must retain the above copyright
 *     notice, this list of conditions and the following disclaimer.
 *   * Redistributions in binary form must reproduce the above copyright
 *     notice, this list of conditions and the following disclaimer in
 *     the documentation and/or other materials provided with the
 *     distribution.
 *   * Neither the name of Intel Corporation nor the names of its
 *     contributors may be used to endorse or promote products derived
 *     from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 */
/**
 * File: pccs_response_object.cpp
 *
 * Description: Object class to save PCCS/PCS response message
 *
 */
#include "pccs_response_object.h"
#include "qcnl_def.h"
#include "qcnl_util.h"
#include "sgx_default_qcnl_wrapper.h"

PccsResponseObject::PccsResponseObject() : is_body_json_(false) {
}

PccsResponseObject::~PccsResponseObject() {
}

PccsResponseObject &PccsResponseObject::set_raw_header(const char *header, uint32_t header_size) {
    // Set raw header
    if (header && header_size > 0) {
        header_raw_.assign(header, header_size);
        // Convert raw header to unordered_map
        http_header_to_map(header, header_size, header_map_);
    }

    return *this;
}
PccsResponseObject &PccsResponseObject::set_raw_body(const char *body, uint32_t body_size) {
    // Reset prior state so that calling set_raw_body() with a null/empty body
    // clears the response rather than leaving the previous parse visible.
    // is_body_json_ = false gates every access to body_json_, and Parse()
    // resets the document root before parsing, so body_json_ needs no explicit
    // SetNull() here.
    body_raw_.clear();
    is_body_json_ = false;

    // Set raw body
    if (body && body_size > 0) {
        body_raw_.assign(body, body_size);
        // Parse response body. Only treat the body as a JSON document when the
        // root is an object: get_body_key_value() and other consumers call
        // rapidjson HasMember()/operator[], both of which require IsObject()
        // (RAPIDJSON_ASSERT is compiled out in release builds, so a non-object
        // root would otherwise be reinterpreted via the value union, causing
        // type confusion when a peer returns a scalar, array, or null body).
        // Parse with an explicit length (not c_str()) so a body containing an
        // embedded NUL is parsed in full rather than silently truncated at the
        // first '\0', which could otherwise accept a different document than
        // the one received.
        ParseResult ok = body_json_.Parse(body_raw_.data(), body_raw_.size());
        is_body_json_ = ok && body_json_.IsObject();
    }

    return *this;
}

string &PccsResponseObject::get_raw_header() {
    return this->header_raw_;
}

string &PccsResponseObject::get_raw_body() {
    return this->body_raw_;
}

string PccsResponseObject::get_header_key_value(const char *key) {
    unordered_map<string, string>::const_iterator it;
    it = header_map_.find(key);
    if (it != header_map_.end()) {
        return it->second;
    } else {
        qcnl_log(SGX_QL_LOG_INFO, "[QCNL] Header '%s' not found. \n", key);
        return "";
    }
}

string PccsResponseObject::get_body_key_value(const char *key) {
    if (is_body_json_ && body_json_.HasMember(key)) {
        Value &val = body_json_[key];
        if (val.IsString()) {
            return val.GetString();
        } else {
            qcnl_log(SGX_QL_LOG_INFO, "[QCNL] Body '%s' is not string. \n", key);
            return "";
        }

    } else {
        return "";
    }
}

string PccsResponseObject::get_real_response_body(const char *key) {
    string body = get_body_key_value(key);
    if (body.empty())
        return body_raw_;
    else
        return body;
}

uint32_t PccsResponseObject::get_cache_max_age() {
    stringstream ss(this->get_header_key_value(intelpcs::CACHE_CONTROL));
    string directive;
    while (std::getline(ss, directive, ',')) {
        std::size_t pos = directive.find("max-age=");
        if (pos != std::string::npos) {
            string value = directive.substr(pos + 8);
            try {
                string::size_type sz;
                return stoi(value, &sz);
            } catch (const invalid_argument &) {
                qcnl_log(SGX_QL_LOG_INFO, "[QCNL] Failed to parse Cache-Control: max-age. \n");
                return 0;
            }
        } else {
            qcnl_log(SGX_QL_LOG_INFO, "[QCNL] Cache-Control: max-age not found in header. \n");
        }
    }
    return 0;
}
