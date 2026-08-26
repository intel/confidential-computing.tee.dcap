/*
* Copyright(c) 2011-2026 Intel Corporation
*
* SPDX-License-Identifier: BSD-3-Clause
*/

#include "jwt-cpp/jwt.h"
#include "rapidjson/document.h"
#include "rapidjson/writer.h"
#include "rapidjson/stringbuffer.h"
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#include <openssl/bio.h>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>

#define ECP384_KEY_SIZE 48

static int generate_ec384_pkey(EVP_PKEY **ppkey)
{
    if (ppkey == NULL)
        return -1;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    int ret = -1;
    do
    {
        ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
        if (ctx == NULL)
            break;
        if (EVP_PKEY_keygen_init(ctx) <= 0)
            break;
        if (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_secp384r1) <= 0)
            break;
        if (EVP_PKEY_keygen(ctx, &pkey) <= 0)
            break;

        *ppkey = pkey;
        ret = 0;
    } while (0);

    EVP_PKEY_CTX_free(ctx);
    if (ret != 0)
        EVP_PKEY_free(pkey);
    return ret;
}

static std::string generate_pub_jwk_from_ec_pkey(EVP_PKEY *pkey)
{
    if (pkey == NULL || EVP_PKEY_bits(pkey) != ECP384_KEY_SIZE * 8)
    {
        return "";
    }

    bool flag = false;
    BIGNUM *bn_x = NULL, *bn_y = NULL;
    uint8_t x[ECP384_KEY_SIZE] = {0};
    uint8_t y[ECP384_KEY_SIZE] = {0};

    do
    {
        if (!EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_X, &bn_x))
        {
            break;
        }
        if (!EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_Y, &bn_y))
        {
            break;
        }
        if (BN_num_bytes(bn_x) > ECP384_KEY_SIZE || BN_num_bytes(bn_y) > ECP384_KEY_SIZE)
        {
            break;
        }
        if (BN_bn2binpad(bn_x, x, ECP384_KEY_SIZE) != ECP384_KEY_SIZE)
        {
            break;
        }
        if (BN_bn2binpad(bn_y, y, ECP384_KEY_SIZE) != ECP384_KEY_SIZE)
        {
            break;
        }
        flag = true;
    } while (0);

    BN_clear_free(bn_x);
    BN_clear_free(bn_y);

    if (flag == true)
    {
        std::string xin((char *)x, ECP384_KEY_SIZE);
        std::string sx = jwt::base::encode<jwt::alphabet::base64url>(jwt::base::pad<jwt::alphabet::base64url>(xin));
        std::string yin((char *)y, ECP384_KEY_SIZE);
        std::string sy = jwt::base::encode<jwt::alphabet::base64url>(jwt::base::pad<jwt::alphabet::base64url>(yin));

        // Generate jwk
        rapidjson::Document doc;
        doc.SetObject();

        doc.AddMember("alg", "ES384", doc.GetAllocator());
        doc.AddMember("kty", "EC", doc.GetAllocator());
        {
            rapidjson::Value str(rapidjson::kStringType);
            str.SetString(sx.c_str(), (unsigned int)sx.length());
            doc.AddMember("x", str, doc.GetAllocator());
        }
        {
            rapidjson::Value str(rapidjson::kStringType);
            str.SetString(sy.c_str(), (unsigned int)sy.length());
            doc.AddMember("y", str, doc.GetAllocator());
        }
        doc.AddMember("crv", "P-384", doc.GetAllocator());

        rapidjson::StringBuffer buf;
        rapidjson::Writer<rapidjson::StringBuffer> writer(buf);
        doc.Accept(writer);
        std::string jwk = buf.GetString();

        return jwk;
    }
    return "";
}

// Generate EC384 key pair:
//     EC private key (PEM format)
//     EC public key ( JWK format)
int generate_ec384_keys(std::string &pub_jwk, std::string &priv_key)
{
    EVP_PKEY *pkey = NULL;

    if (generate_ec384_pkey(&pkey) != 0)
    {
        return -1;
    }
    std::string jwk = generate_pub_jwk_from_ec_pkey(pkey);
    if (jwk == "")
    {
        EVP_PKEY_free(pkey);
        return -1;
    }

    BIO *bio = BIO_new(BIO_s_mem());
    if (bio == NULL)
    {
        EVP_PKEY_free(pkey);
        return -1;
    }
    if (!PEM_write_bio_PrivateKey(bio, pkey, NULL, NULL, 0, NULL, NULL))
    {
        EVP_PKEY_free(pkey);
        BIO_free(bio);
        return -1;
    }
    if (BIO_flush(bio) != 1)
    {
        EVP_PKEY_free(pkey);
        BIO_free(bio);
        return -1;
    }
    size_t size = BIO_number_written(bio) + 1;
    void *buf = malloc(size);
    if (buf == NULL)
    {
        EVP_PKEY_free(pkey);
        BIO_free(bio);
        return -1;
    }
    memset(buf, 0, size);
    if (BIO_read(bio, buf, (int)size - 1) < 1)
    {
        EVP_PKEY_free(pkey);
        BIO_free(bio);
        free(buf);
        return -1;
    }
    std::string key((char *)buf);
    EVP_PKEY_free(pkey);
    BIO_free(bio);
    free(buf);

    priv_key = key;
    pub_jwk = jwk;
    return 0;
}
