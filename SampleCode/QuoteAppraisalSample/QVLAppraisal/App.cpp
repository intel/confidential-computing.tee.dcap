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


#include <stdio.h>
#include <vector>
#include <string>
#include <assert.h>
#include <fstream>
#include <map>
#include <sgx_ql_quote.h>
#include <sgx_dcap_qal.h>  // Provided by libsgx-dcap-quote-verify-dev DEB/RPM package
#include "sgx_dcap_quoteverify.h"
#include "jwt-cpp/jwt.h"

// attestation environments
#define ENV_LIV "LIV"
#define ENV_SBX "SBX"
#define ENV_VAL "VAL"
#define DEFAULT_ENV ENV_LIV

#define DEFAULT_QUOTE   "../../QuoteGenerationSample/quote.dat"
#define PUBKEY_FILENAME "../Policies/ec_pub.pem"

using namespace std;

string enclave_policy = "../Policies/sgx_enclave_policy.jwt";
string tdx_policy = "../Policies/tenant_td_policy.jwt";
vector<string> sgx_platform_policy = {
    "../Policies/sgx_platform_policy_strict.jwt",
    "../Policies/sgx_platform_policy_platform_grace_period.jwt",
    "../Policies/sgx_platform_policy_collateral_grace_period.jwt",
    "../Policies/sgx_platform_policy_rejected_id.jwt",
};
vector<string> tdx_platform_policy = {
    "../Policies/tdx_platform_policy_strict.jwt",
    "../Policies/tdx_platform_policy_platform_grace_period.jwt",
    "../Policies/tdx_platform_policy_collateral_grace_period.jwt",
    "../Policies/tdx_platform_policy_rejected_id.jwt",
    // Alibaba Cloud predefined TDX platform policy with FMSPC 90C06F000000
    "../Policies/alibabacloud_tdx_platform_policy_90C06F000000.jwt",
};
string &g_tenant_policy = enclave_policy;
vector<string> &g_platform_policy = sgx_platform_policy;

#define SGX_QUOTE_TYPE 0x0
#define TDX_QUOTE_TYPE 0x81

int check_quote_type(uint8_t *quote)
{
    uint32_t *p_type = (uint32_t *) (quote + sizeof(uint16_t) * 2);

    if (*p_type == SGX_QUOTE_TYPE) {
        printf("Info: Quote type - SGX quote.\n");
        g_tenant_policy = enclave_policy;
        g_platform_policy = sgx_platform_policy;
    }
    else if (*p_type == TDX_QUOTE_TYPE) {
        printf("Info: Quote type - TDX quote.\n");
        g_tenant_policy = tdx_policy;
        g_platform_policy = tdx_platform_policy;
    }
    else {
        printf("Error: Unsupported quote type.\n");
        //quote type is not supported
        return -1;
    }
    return 0;
}

vector<uint8_t> readBinaryContent(const string& filePath)
{
    ifstream file(filePath, ios::binary);
    if (!file.is_open())
    {
        printf("Error: Unable to open quote file %s\n", filePath.c_str());
        return {};
    }

    file.seekg(0, ios_base::end);
    streampos fileSize = file.tellg();

    file.seekg(0, ios_base::beg);
    vector<uint8_t> retVal(fileSize);
    file.read(reinterpret_cast<char*>(retVal.data()), fileSize);
    file.close();
    return retVal;
}
#define PATHSIZE 0x418U

int get_policy_token(char **p_qap, const char *policy_token_file)
{
    size_t file_size;
    char *buffer = NULL;
    FILE *fp = NULL;

    if(!p_qap || !policy_token_file) {
        printf("Error: get_policy_token: invalid parameter.\n");
        return -1;
    }
    *p_qap = NULL;

    // open token file to read
    fp = fopen(policy_token_file, "rb");
    if (!fp) {
        printf("Error: get_policy_token: failed to open file %s.\n", policy_token_file);
        return -1;
    }

    fseek(fp, 0, SEEK_END);
    file_size = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (!(buffer = (char *)malloc(file_size+1))) {
        printf("Error: get_policy_token: failed to allocate buffer to read file %s.\n", policy_token_file);
        fclose(fp);
        return -1;
    }

    // read token to buffer
    if(file_size != fread(buffer, 1, file_size, fp)) {
        printf("Error: get_policy_token: read file content failed.\n");
        fclose(fp);
        free(buffer);
        return -1;
    }
    fclose(fp);
    buffer[file_size] = 0;

    *p_qap = buffer;
    return 0;
}


/**
 * @param quote - ECDSA quote buffer
 * @param environment - TEE attestation environment
 */
int ecdsa_quote_verification(vector<uint8_t> quote, tee_attestation_env_t environment)
{
    quote3_error_t dcap_ret = SGX_QL_ERROR_UNEXPECTED;

    unsigned int jwt_token_size = 0;
    uint8_t *jwt_token = NULL;
 
    uint8_t *appraisal_result = NULL;
    uint32_t appraisal_result_buf_size = 0;

    uint8_t n_qaps = 0;
    uint8_t *p_qaps[2] = {NULL, NULL};
    time_t current_time = time(NULL);

    vector<uint8_t> pub_key = readBinaryContent(PUBKEY_FILENAME);
    pub_key.push_back(0);
    const uint8_t *key_list[1];
    key_list[0] = pub_key.data();

    // verify quote and generate JWT token
    // if the environment is not specified by the caller, it defaults to production (LIV) and use tee_verify_quote_qvt
    // if the environment is specified to different than LIV, it uses tee_verify_quote_qvt_env
    if (environment == tee_attestation_env_t::TEE_ATT_ENV_LIV)
    {
        dcap_ret = tee_verify_quote_qvt(
                     quote.data(), (uint32_t)quote.size(),
                     NULL,
                     NULL,
                     NULL,
                     &jwt_token_size,
                     &jwt_token);
    }
    else
    {
        dcap_ret = tee_verify_quote_qvt_env(
                     quote.data(), (uint32_t)quote.size(),
                     NULL,
                     0,
                     NULL,
                     NULL,
                     &jwt_token_size,
                     &jwt_token,
                     environment);
    }

    if(dcap_ret ==  SGX_QL_SUCCESS){
        printf("Info: tee_verify_quote_qvt successfully returned\n");
    }
    else{
        printf("Error: tee_verify_quote_qvt failed: 0x%04x\n", dcap_ret);
        return -1;
    }

    // appraisal

    tee_policy_bundle_t bundle;
    tee_policy_auth_result_t auth_result;
    uint32_t result = 0;
    for (size_t j = 0; j < g_platform_policy.size(); j++) {
	printf("------------------------------------\n");
	printf("Appraise with policies:\n");
        n_qaps = 0;
        if (get_policy_token((char**)&p_qaps[n_qaps], g_tenant_policy.c_str()) == 0) {
	    printf("\ttenant policy:  %s\n", g_tenant_policy.c_str());
            n_qaps++;
        }
        if(get_policy_token((char**)&p_qaps[n_qaps], g_platform_policy[j].c_str()) == 0) {
	    n_qaps++;
	    printf("\tplatform policy: %s\n", g_platform_policy[j].c_str());
        }
	if(n_qaps <= 0) {
            printf("Error: failed to get policy token\n");
	    break;
	}

        dcap_ret = tee_appraise_verification_token((const uint8_t *)jwt_token, (uint8_t **)p_qaps, n_qaps,
                                     current_time, NULL, &appraisal_result_buf_size, &appraisal_result);
        if (dcap_ret == SGX_QL_SUCCESS) {
            printf("\tInfo: tee_appraise_verification_token successfully returned.\n");
	}
        else {
            printf("\tError: tee_appraise_verification_token failed: 0x%04x\n", dcap_ret);
	    goto CLEANUP;
        }

	// read appraial result from token
        {
            string jwt_str((const char*)appraisal_result);
            auto decoded = jwt::decode(jwt_str);
            auto result_str = decoded.get_payload_claim("appraisal_result").to_json().to_str();
            if (result_str.find("\"overall_appraisal_result\":1") != string::npos) {
                printf("\tInfo: appraisal result: success\n");
            }
            else {
                printf("\tError: appraisal result: failure\n");
                printf("\tAppraisal result:%s\n", result_str.c_str());
	        goto CLEANUP;
            }
        }

        // check whether the input policies are used in the appraisal process
        memset(&bundle, 0, sizeof(tee_policy_bundle_t));
        bundle.p_tenant_identity_policy = (const uint8_t*)p_qaps[0];
        bundle.platform_policy.p_policy = (const uint8_t*)p_qaps[1];
        bundle.platform_policy.pt = CUSTOMIZED;
        auth_result = TEE_AUTH_FAILURE;

        dcap_ret = tee_authenticate_appraisal_result(appraisal_result, &bundle, &auth_result);
        if (dcap_ret != SGX_QL_SUCCESS) {
            printf("\tError: tee_authenticate_appraisal_result() failed: 0x%04x\n", dcap_ret);
	    goto CLEANUP;
        }
        else
        {
            if (auth_result == TEE_AUTH_SUCCESS)
            {
                printf("\tInfo: Policies are authenticated Successfully.\n");
            }
            else if (auth_result == TEE_AUTH_FAILURE)
            {
                printf("\tError: Authentication failures occur in some policies. Please check.\n");
                goto CLEANUP;
            }
            else
            {
                printf("\tError: There are some policies un-authenticated. Please check.\n");
                goto CLEANUP;
            }
        }

	// authenticate policy owner
        dcap_ret = tee_authenticate_policy_owner(
                    quote.data(), (uint32_t)quote.size(),
                    appraisal_result,
                    (const uint8_t **)key_list, sizeof(key_list)/sizeof(key_list[0]),
                    NULL, NULL,
                    &auth_result,
                    NULL);
        if (dcap_ret != SGX_QL_SUCCESS) {
            printf("\tError: tee_authenticate_policy_owner failed: 0x%04x\n", dcap_ret);
            goto CLEANUP;
        }
        if(auth_result != TEE_AUTH_SUCCESS) {
            printf("\tError: Authenticate policy owner failed, %x\n", auth_result);
            goto CLEANUP;
        }
        else {
            printf("\tInfo: Authenticate policy owner successfully\n");
        }

        result |= 1 << j;

CLEANUP:
        // free the policy tokens
        for(int i = 0; i < n_qaps; i++) {
            if(p_qaps[i]) free(p_qaps[i]);
        }

	// free the appraisal result token
        if(appraisal_result) {
            dcap_ret = tee_free_appraisal_token(appraisal_result);
            if(dcap_ret !=  SGX_QL_SUCCESS){
                printf("\tError: tee_free_appraisal_token failed: 0x%04x\n", dcap_ret);
            }
            appraisal_result = 0;
            appraisal_result_buf_size = 0;
        }
    }

    // free the quote verification result token
    if(jwt_token) {
        dcap_ret = tee_free_verify_quote_qvt(jwt_token, &jwt_token_size);
        if(dcap_ret !=  SGX_QL_SUCCESS){
            printf("\tError: tee_free_verify_quote_qvt failed: 0x%04x\n", dcap_ret);
        }
    }

    printf("Results:\n");
    for (size_t j = 0; j < g_platform_policy.size(); j++) {
        printf("Appraisal result: %s, tenant policy: %s, platform policy: %s\n", (result & (1<<j)) ? "success":"failure", g_tenant_policy.c_str()+12, g_platform_policy[j].c_str()+12);
    }
    return 0;
}

void usage()
{
    printf("\nUsage:\n");
#ifdef TEE_ATT_ENV
    printf("\tPlease specify quote path, e.g. \"./app -quote <path/to/quote> -env <%s|%s|%s>\"\n", ENV_LIV, ENV_SBX, ENV_VAL);
#else
    printf("\tPlease specify quote path, e.g. \"./app -quote <path/to/quote>\"\n");
#endif
    printf("\tDefault quote path is %s when no command line args\n", DEFAULT_QUOTE);
#ifdef TEE_ATT_ENV
    printf("\tDefault environment is %s\n\n", DEFAULT_ENV);
#endif
}


// Application entry
int main(int argc, char *argv[])
{
    vector<uint8_t> quote;

    std::string quote_path = DEFAULT_QUOTE;
    std::string env = DEFAULT_ENV;
    const std::map<std::string, tee_attestation_env_t> envMap = {
        {ENV_LIV, tee_attestation_env_t::TEE_ATT_ENV_LIV},
        {ENV_SBX, tee_attestation_env_t::TEE_ATT_ENV_SBX},
        {ENV_VAL, tee_attestation_env_t::TEE_ATT_ENV_VAL}
    };
    tee_attestation_env_t environment = envMap.at(env);

    //Just for sample use, better to change solid command line args solution in production env
    if (argc != 1 && argc != 3 && argc != 5) {
        usage();
        return 0;
    }

    // Parse command-line arguments
    for (int i = 1; i < argc; ++i)
    {
        if (strcmp(argv[i], "-quote") == 0)
        {
            if (i + 1 < argc)
            {
                quote_path = argv[++i];
            }
            else
            {
                printf("Error: -quote requires a value.\n");
                usage();
                return -1;
            }
        }
#ifdef TEE_ATT_ENV
        else if (strcmp(argv[i], "-env") == 0)
        {
            if (i + 1 < argc)
            {
                env = argv[++i];
                if (envMap.find(env) == envMap.end())
                {
                    std::string separator = "";
                    std::string envs = "";
                    for (const auto& pair : envMap)
                    {
                        envs += separator + pair.first;
                        separator = "|";
                    }
                    printf("Error: Invalid -env value: \"%s\". Allowed values are: %s.", env.c_str(), envs.c_str());
                    usage();
                    return -1;
                }
                else
                {
                    auto it = envMap.find(env);
                    if (it != envMap.end()) {
                        environment = it->second;
                    }
                }
            }
            else
            {
                printf("Error: -env requires a value.");
                usage();
                return -1;
            }
        }
#endif
        else
        {
            printf("Error: Unknown parameter: %s\n", argv[i]);
            usage();
            return -1;
        }
    }

    //read quote from file
    //
    quote = readBinaryContent(quote_path.c_str());
    if (quote.empty()) {
        usage();
        return -1;
    }

    printf("Info: ECDSA quote path: %s\n", quote_path.c_str());
    printf("Info: Environment : %s\n", env.c_str());

    // check quote type and specify the policy files
    if (0 != check_quote_type(quote.data())) {
        usage();
        return -1;
    }

    // Unrusted quote verification
    if (ecdsa_quote_verification(quote, environment) != 0)
        return -1;

    printf("\n");

    return 0;
}
