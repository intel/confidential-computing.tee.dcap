/*
 * Copyright(c) 2011-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef SERVTD_ATTEST

#define _GNU_SOURCE
#include <sys/socket.h>
#include <linux/vm_sockets.h>
#include "qgs_msg_lib.h"
#include "tdx_attest.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h> // For strtoul
#include <linux/ioctl.h>
#include <linux/types.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <syslog.h>
#include <unistd.h>

#define TDX_ATTEST_DEV_PATH "/dev/tdx_guest"
#define CFG_FILE_PATH "/etc/tdx-attest.conf"
#define DCAP_TDX_QUOTE_CONFIGFS_PATH_ENV "DCAP_TDX_QUOTE_CONFIGFS_PATH"
#define QUOTE_CONFIGFS_PATH "/sys/kernel/config/tsm/report"
#define DEFAULT_DCAP_TDX_QUOTE_CONFIGFS_PATH QUOTE_CONFIGFS_PATH"/com.intel.dcap"

#define DCAP_TDX_RTMR_SYSFS_PATH_ENV "DCAP_TDX_RTMR_SYSFS_PATH"
#define DEFAULT_DCAP_TDX_RTMR_SYSFS_PATH "/sys/class/misc/tdx_guest/measurements"

// TODO: Should include kernel header, but the header file are included by
// different package in differnt distro, and installed in different locations.
// So add these defines here. Need to remove them later when kernel header
// became stable.

#define TDX_CMD_GET_REPORT0 _IOWR('T', 1, struct tdx_report_req)
#ifdef V3_DRIVER
#define TDX_CMD_VERIFY_REPORT _IOWR('T', 2, struct tdx_verify_report_req)
#define TDX_CMD_EXTEND_RTMR _IOW('T', 3, struct tdx_extend_rtmr_req)
#define TDX_CMD_GET_QUOTE _IOWR('T', 4, struct tdx_quote_req)
#else
#define TDX_CMD_VERIFY_REPORT _IOR('T', 2, struct tdx_verify_report_req)
#define TDX_CMD_EXTEND_RTMR _IOR('T', 3, struct tdx_extend_rtmr_req)
#define TDX_CMD_GET_QUOTE _IOR('T', 4, struct tdx_quote_req)
#endif


/* TD Quote status codes */
#define GET_QUOTE_SUCCESS               0
#define GET_QUOTE_IN_FLIGHT             0xffffffffffffffff
#define GET_QUOTE_ERROR                 0x8000000000000000
#define GET_QUOTE_SERVICE_UNAVAILABLE   0x8000000000000001

#define TDX_EXTEND_RTMR_DATA_LEN        48

#ifdef DEBUG
#define TDX_TRACE                                          \
    do {                                                   \
        fprintf(stderr, "\n[%s:%d] ", __FILE__, __LINE__); \
        perror(NULL);                                      \
    }while(0)
#else
#define TDX_TRACE
#endif

struct tdx_report_req {
    __u8 reportdata[TDX_REPORT_DATA_SIZE];
    __u8 tdreport[TDX_REPORT_SIZE];
};

struct tdx_extend_rtmr_req {
    __u8 data[TDX_EXTEND_RTMR_DATA_LEN];
    __u8 index;
};

struct tdx_quote_hdr {
    /* Quote version, filled by TD */
    __u64 version;
    /* Status code of Quote request, filled by VMM */
    __u64 status;
    /* Length of TDREPORT, filled by TD */
    __u32 in_len;
    /* Length of Quote, filled by VMM */
    __u32 out_len;
    /* Actual Quote data or TDREPORT on input */
    __u64 data[0];
};

struct tdx_quote_req {
    __u64 buf;
    __u64 len;
};

static const unsigned HEADER_SIZE = 4;
static const size_t REQ_BUF_SIZE = 4 * 4 * 1024; // 4 pages
static const size_t QUOTE_BUF_SIZE = 8 * 1024; //8K
static const size_t QUOTE_MIN_SIZE = 1020;
static const unsigned MAX_PORT_NUMBER = 0xFFFF; // accepted port range 0..65535 (0xFFFF)
static const unsigned WRONG_PORT_NUMBER = MAX_PORT_NUMBER + 1;
static const long DEFAULT_VSOCK_TIMEOUT_SEC = 30;
static const long MAX_VSOCK_TIMEOUT_SEC = 3600;

static const tdx_uuid_t g_intel_tdqe_uuid = {TDX_SGX_ECDSA_ATTESTATION_ID};

/* Read port and timeout from CFG_FILE_PATH in a single pass.
 * port is set to WRONG_PORT_NUMBER if not found/invalid.
 * timeout_sec is set to DEFAULT_VSOCK_TIMEOUT_SEC if not found/invalid;
 * 0 means disable the receive timeout. */
static void read_vsock_config(unsigned int *p_port, long *p_timeout_sec)
{
    *p_port = WRONG_PORT_NUMBER;
    *p_timeout_sec = DEFAULT_VSOCK_TIMEOUT_SEC;

    FILE *p_config_fd = fopen(CFG_FILE_PATH, "r");
    if (NULL == p_config_fd) {
        TDX_TRACE;
        return;
    }

    char *p_line = NULL;
    size_t line_len = 0;
    int port_found = 0, timeout_found = 0;

    while (-1 != getline(&p_line, &line_len, p_config_fd)) {
        char temp[11] = {0};
        int number = 0;

        /* skip comment lines */
        if (sscanf(p_line, " %10[#]", temp) == 1)
            continue;

        if (!port_found) {
            /* leading or trailing white space are ignored, white space around '='
               are also ignored. The number should no longer than 10 characters.
               Trailing non-whitespace are not allowed. */
            if (sscanf(p_line, " port = %10[0-9] %n", temp, &number) == 1
                && number > 0 && ((size_t)number < line_len) && !p_line[number]) {
                char *endp = NULL;
                errno = 0;
                long val = strtol(temp, &endp, 10);
                /* Make sure number is positive then make the cast. It's not likely to
                   have a negative value, just a defense-in-depth. */
                if (endp == temp || errno == ERANGE || val > MAX_PORT_NUMBER) {
                    TDX_TRACE;
                    *p_port = WRONG_PORT_NUMBER;
                } else {
                    *p_port = (unsigned int)val & 0xFFFF;
#ifdef DEBUG
                    fprintf(stdout, "\nGet the vsock port number [%u]\n", *p_port);
#endif
                    port_found = 1;
                }
            }
        }

        if (!timeout_found) {
            number = 0;
            if (sscanf(p_line, " timeout = %10[0-9] %n", temp, &number) == 1
                && number > 0 && ((size_t)number < line_len) && !p_line[number]) {
                char *endp = NULL;
                errno = 0;
                long val = strtol(temp, &endp, 10);
                if (endp == temp || errno == ERANGE || val < 0 || val > MAX_VSOCK_TIMEOUT_SEC) {
                    TDX_TRACE;
                    *p_timeout_sec = DEFAULT_VSOCK_TIMEOUT_SEC;
                } else {
                    *p_timeout_sec = val; // 0 means disable
                    timeout_found = 1;
                }
            }
        }

        if (port_found && timeout_found)
            break;
    }

    free(p_line);
    fclose(p_config_fd);
}

static tdx_attest_error_t get_tdx_report(
    int devfd,
    const tdx_report_data_t *p_tdx_report_data,
    tdx_report_t *p_tdx_report)
{
    if (-1 == devfd) {
        return TDX_ATTEST_ERROR_UNEXPECTED;
    }
    if (!p_tdx_report) {
        fprintf(stderr, "\nNeed to input TDX report.");
        return TDX_ATTEST_ERROR_INVALID_PARAMETER;
    }
    if (!p_tdx_report_data) {
        fprintf(stderr, "\nNeed to input TDX report data.");
        return TDX_ATTEST_ERROR_INVALID_PARAMETER;
    }
    struct tdx_report_req req = {0};
    memcpy(req.reportdata, p_tdx_report_data->d, sizeof(req.reportdata));

    if (-1 == ioctl(devfd, TDX_CMD_GET_REPORT0, &req)) {
        TDX_TRACE;
        return TDX_ATTEST_ERROR_REPORT_FAILURE;
    }
    memcpy(p_tdx_report->d, req.tdreport, sizeof(p_tdx_report->d));
    return TDX_ATTEST_SUCCESS;
}

#define MAX_PATH 260

static int b_mkdir = 1;
pthread_mutex_t mkdir_mutex;

void __attribute__((constructor)) init_mutex(void) { pthread_mutex_init(&mkdir_mutex, NULL); }
void __attribute__((destructor)) destroy_mutex(void) { pthread_mutex_destroy(&mkdir_mutex); }

static tdx_attest_error_t prepare_configfs(char **p_configfs_path) {
    int ret = TDX_ATTEST_ERROR_QUOTE_FAILURE;
    char *configfs_path = NULL;
    do {
        // Retrive DCAP TDX quote configFS path from environment
        configfs_path = secure_getenv(DCAP_TDX_QUOTE_CONFIGFS_PATH_ENV);
        if (configfs_path == NULL) {
            syslog(LOG_INFO, "libtdx_attest: env '%s' is not provided - try default path.",
                   DCAP_TDX_QUOTE_CONFIGFS_PATH_ENV);
            break;
        }
        if (strnlen(configfs_path, MAX_PATH) >= MAX_PATH - 20) {
            syslog(LOG_ERR, "libtdx_attest: env '%s' is too long.", DCAP_TDX_QUOTE_CONFIGFS_PATH_ENV);
            return ret;
        }

        // Check whether the configFS directory exists
        DIR *dir = opendir(configfs_path);
        if (dir == NULL) {
            syslog(LOG_ERR, "libtdx_attest: env '%s' is not valid directory.",
                   DCAP_TDX_QUOTE_CONFIGFS_PATH_ENV);
            return ret;
        }
        closedir(dir);
        ret = TDX_ATTEST_SUCCESS;
    } while (0);

    while (ret != TDX_ATTEST_SUCCESS) {
        // Default DCAP TDX quote configFS path
        ret = TDX_ATTEST_ERROR_NOT_SUPPORTED;
        configfs_path = DEFAULT_DCAP_TDX_QUOTE_CONFIGFS_PATH;
        pthread_mutex_lock(&mkdir_mutex);
        DIR *dir = opendir(configfs_path);
        if (dir != NULL) {
            pthread_mutex_unlock(&mkdir_mutex);
            ret = TDX_ATTEST_SUCCESS;
            closedir(dir);
            break;
        }
        if (errno == ENOMEM) {
            pthread_mutex_unlock(&mkdir_mutex);
            ret = TDX_ATTEST_ERROR_OUT_OF_MEMORY;
            break;
        }else if (errno != ENOENT) {
            pthread_mutex_unlock(&mkdir_mutex);
            syslog(LOG_ERR, "libtdx_attest: unavailable default configFS.");
            ret = TDX_ATTEST_ERROR_QUOTE_FAILURE;
            break;
        }

        dir = opendir(QUOTE_CONFIGFS_PATH);
        if (dir == NULL) {
            if (errno == ENOENT) {
                pthread_mutex_unlock(&mkdir_mutex);
                syslog(LOG_INFO, "libtdx_attest: configFS not supported - fallback to TDcall mode.");
                ret = TDX_ATTEST_ERROR_NOT_SUPPORTED;
                break;
            } else if (errno == ENOMEM) {
                pthread_mutex_unlock(&mkdir_mutex);
                ret = TDX_ATTEST_ERROR_OUT_OF_MEMORY;
                break;
            } else {
                pthread_mutex_unlock(&mkdir_mutex);
                syslog(LOG_ERR, "libtdx_attest: unavailable default configFS.");
                ret = TDX_ATTEST_ERROR_QUOTE_FAILURE;
                break;
            }
        }
        closedir(dir);

        // Create default DCAP TDX quote configFS path only once
        if (!b_mkdir) {
            pthread_mutex_unlock(&mkdir_mutex);
            syslog(LOG_ERR, "libtdx_attest: unavailable default configFS.");
            ret = TDX_ATTEST_ERROR_QUOTE_FAILURE;
            break;
        }
        b_mkdir = 0;

        if (mkdir(configfs_path, S_IRWXU | S_IRWXG)) {
            pthread_mutex_unlock(&mkdir_mutex);
            if (errno == EEXIST && (dir = opendir(configfs_path)) != NULL) {
                // Another process has just created configfs_path
                ret = TDX_ATTEST_SUCCESS;
                closedir(dir);
                break;
            }
            syslog(LOG_ERR, "libtdx_attest: cannot create default configFS.");
            ret = TDX_ATTEST_ERROR_QUOTE_FAILURE;
            break;
        }
        char provider_path[MAX_PATH];
        snprintf(provider_path, sizeof(provider_path), "%s/provider", configfs_path);
        for (size_t retry = 0; retry < 5; retry++) {
            // Linux kernel will create provider, generation, inblob, outblob in configfs_path
            // after configfs_path direcotry created.
            if (access(provider_path, F_OK) == 0) {
                ret = TDX_ATTEST_SUCCESS;
                break;
            }
            usleep((useconds_t)retry);
        }
        if (ret != TDX_ATTEST_SUCCESS) {
            pthread_mutex_unlock(&mkdir_mutex);
            syslog(LOG_ERR, "libtdx_attest: unavailable default configFS.");
            ret = TDX_ATTEST_ERROR_QUOTE_FAILURE;
            break;
        }

        pthread_mutex_unlock(&mkdir_mutex);
        ret = TDX_ATTEST_SUCCESS;
        break;
    }

    if (ret != TDX_ATTEST_SUCCESS) {
        //Both configfs path are unavailable
        return ret;
    }

    // For Intel TDX, provider is "tdx_guest"
    char provider_path[MAX_PATH];
    snprintf(provider_path, sizeof(provider_path), "%s/provider", configfs_path);
    int fd = open(provider_path, O_RDONLY);
    if (-1 == fd) {
        TDX_TRACE;
        syslog(LOG_ERR, "libtdx_attest: cannot open configFS `%s`.", provider_path);
        return TDX_ATTEST_ERROR_UNEXPECTED;
    }

    // Read the entire file in one shot
    char provider[16] = {0};
    ssize_t byte_size = read(fd, provider, 15);
    close(fd);

    if (byte_size == -1 || byte_size == 0 ||
        strncmp(provider, "tdx_guest", sizeof("tdx_guest") - 1)) {
        syslog(LOG_ERR, "libtdx_attest: configFS unsupported provider.");
        return TDX_ATTEST_ERROR_QUOTE_FAILURE;
    }
    *p_configfs_path = configfs_path;
    return TDX_ATTEST_SUCCESS;
}

static tdx_attest_error_t read_configfs_generation(char *generation_path, long* p_generation)
{
    int fd = open(generation_path, O_RDONLY);
    if (-1 == fd) {
        TDX_TRACE;
        syslog(LOG_ERR, "libtdx_attest: failed to open configFS generation.");
        return TDX_ATTEST_ERROR_UNEXPECTED;
    }
#ifdef DEBUG
    fprintf(stdout, "\nstart to read generation\n");
#endif
    #define GENERATION_MAX_LENGTH 20
    char str_generation[GENERATION_MAX_LENGTH + 1] = {0};  // +1 for null terminator
    ssize_t byte_size = read(fd, str_generation, GENERATION_MAX_LENGTH);
    if (byte_size == -1) {
        TDX_TRACE;
        close(fd);
        syslog(LOG_ERR, "libtdx_attest: failed to read configFS generation.");
        return TDX_ATTEST_ERROR_UNEXPECTED;
    }
    close(fd);
    if (byte_size == 0) {
        syslog(LOG_ERR, "libtdx_attest: no content of configFS generation.");
        return TDX_ATTEST_ERROR_UNEXPECTED;
    }
    if (byte_size >= GENERATION_MAX_LENGTH) {
        syslog(LOG_ERR, "libtdx_attest: too large configFS generation.");
        return TDX_ATTEST_ERROR_UNEXPECTED;
    }

    // Null-terminate at byte_size
    str_generation[byte_size] = '\0';
    errno = 0;
    long generation = strtol(str_generation, NULL, 10);
    if (errno != 0) {
        TDX_TRACE;
        syslog(LOG_ERR, "libtdx_attest: cannot parse configFS generation.");
        return TDX_ATTEST_ERROR_UNEXPECTED;
    }
    *p_generation = generation;

#ifdef DEBUG
    fprintf(stdout, "\ngeneration: %ld\n", generation);
#endif
    return TDX_ATTEST_SUCCESS;
}

#define RETRY_WAIT_TIME_USEC 10000000
static tdx_attest_error_t configfs_get_quote(
    const tdx_report_data_t *p_tdx_report_data,
    uint8_t **pp_quote,
    uint32_t *p_quote_size)
{
    char *configfs_path = NULL;
    tdx_attest_error_t ret = prepare_configfs(&configfs_path);
    if (TDX_ATTEST_SUCCESS != ret)
        return ret;

    char inblob_path[MAX_PATH];
    snprintf(inblob_path, sizeof(inblob_path), "%s/inblob", configfs_path);

    // Lock `inblob` to avoid other processes accessing it using libtdx_attest
    // Will unlock it via close()
    int fd_lock = open(inblob_path, O_WRONLY | O_CLOEXEC);
    if (-1 == fd_lock) {
        TDX_TRACE;
        syslog(LOG_ERR, "libtdx_attest: failed to open configFS inblob.");
        return TDX_ATTEST_ERROR_UNEXPECTED;
    }
    if (flock(fd_lock, LOCK_EX)) {
        TDX_TRACE;
        close(fd_lock);
        syslog(LOG_ERR, "libtdx_attest: failed to lock configFS inblob.");
        return TDX_ATTEST_ERROR_UNEXPECTED;
    }

    /* Read and check generation value before writing inblob, after writing inblob and after
        reading outblob to make sure that outblob matches inblob */
    char generation_path[MAX_PATH];
    snprintf(generation_path, sizeof(generation_path), "%s/generation", configfs_path);
    long generation1;
    ret = read_configfs_generation(generation_path, &generation1);
    if (ret) {
        close(fd_lock);
        return ret;
    }

    // Write TDX report data to inblob
    int fd_inblob = open(inblob_path, O_WRONLY);
    if (-1 == fd_inblob) {
        TDX_TRACE;
        close(fd_lock);
        syslog(LOG_ERR, "libtdx_attest: failed to open configFS inblob.");
        return TDX_ATTEST_ERROR_UNEXPECTED;
    }

    ssize_t byte_size = 0;
    // Wait and retry when EBUSY; other TDX Quotes are being generating
    for (int retry = 0; retry < 3; retry++) {
        errno = 0;
        byte_size = write(fd_inblob, p_tdx_report_data, sizeof(*p_tdx_report_data));
        if (errno != EBUSY)
            break;
        usleep(RETRY_WAIT_TIME_USEC);
    }
    if (byte_size != sizeof(*p_tdx_report_data)) {
        if (errno == EBUSY) {
            TDX_TRACE;
            ret = TDX_ATTEST_ERROR_BUSY;
        } else {
            TDX_TRACE;
            ret = TDX_ATTEST_ERROR_UNEXPECTED;
        }
        close(fd_lock);
        close(fd_inblob);
        syslog(LOG_ERR, "libtdx_attest: failed to write configFS inblob.");
        return ret;
    }
    close(fd_inblob);

    long generation2;
    do {
        ret = read_configfs_generation(generation_path, &generation2);
        if (ret) {
            close(fd_lock);
            return ret;
        }
    // In rare cases, generation is not updated
    } while (generation2 == generation1 && !usleep(0));
    if (generation2 != generation1 + 1) {
        // Another TDX quote generation has been triggered
        close(fd_lock);
        return TDX_ATTEST_ERROR_BUSY;
    }

    // Read TDX quote from outblob
    char outblob_path[MAX_PATH];
    snprintf(outblob_path, sizeof(outblob_path), "%s/outblob", configfs_path);
    int fd = open(outblob_path, O_RDONLY);
    if (-1 == fd) {
        TDX_TRACE;
        syslog(LOG_ERR, "libtdx_attest: failed to open configFS outblob.");
        close(fd_lock);
        return TDX_ATTEST_ERROR_UNEXPECTED;
    }

    // Allocate memory for the entire file content
    void* p_quote_buf = malloc(QUOTE_BUF_SIZE);
    if (p_quote_buf == NULL) {
        close(fd_lock);
        close(fd);
        return TDX_ATTEST_ERROR_OUT_OF_MEMORY;
    }
#ifdef DEBUG
    fprintf(stdout, "\nstart to read outblob\n");
#endif
    // Read the entire file in one shot
    for (int retry = 0; retry < 3; retry++) {
        errno = 0;
        byte_size = read(fd, p_quote_buf, QUOTE_BUF_SIZE);
        if (errno == EBUSY) {
            usleep(RETRY_WAIT_TIME_USEC);
        } else if (errno != EINTR && errno != ETIMEDOUT)
            break;
    }
    if (byte_size == -1 || byte_size == 0) {
        if (errno == EBUSY || errno == EINTR || errno == ETIMEDOUT) {
            TDX_TRACE;
            ret = TDX_ATTEST_ERROR_BUSY;
        } else
            ret = TDX_ATTEST_ERROR_QUOTE_FAILURE;
        close(fd_lock);
        close(fd);
        free(p_quote_buf);
        syslog(LOG_ERR, "libtdx_attest: failed to read configFS outblob.");
        return ret;
    }
    close(fd);

    uint32_t quote_size = (uint32_t)byte_size;
#ifdef DEBUG
    fprintf(stdout, "\nquote size: %d\n", quote_size);
#endif
    if (quote_size <= QUOTE_MIN_SIZE || quote_size == QUOTE_BUF_SIZE) {
        close(fd_lock);
        free(p_quote_buf);
        syslog(LOG_ERR, "libtdx_attest: failed to get quote in configFS mode.");
        return TDX_ATTEST_ERROR_QUOTE_FAILURE;
    }

    long generation3;
    ret = read_configfs_generation(generation_path, &generation3);
    close(fd_lock);
    if (ret) {
        free(p_quote_buf);
        return ret;
    }
    // Another TDX quote generation is triggered
    if (generation3 != generation2) {
        free(p_quote_buf);
        return TDX_ATTEST_ERROR_BUSY;
    }

    void *temp = realloc(p_quote_buf, quote_size);
    if (!temp) {
        free(p_quote_buf);
        return TDX_ATTEST_ERROR_OUT_OF_MEMORY;
    }
    *pp_quote = temp;

    if (p_quote_size) {
        *p_quote_size = quote_size;
    }
    return TDX_ATTEST_SUCCESS;
}


static tdx_attest_error_t generate_get_quote_blob(
    const tdx_report_t *p_tdx_report,
    struct tdx_quote_hdr *p_get_quote_blob)
{
    uint32_t msg_size = 0;
    qgs_msg_error_t qgs_msg_ret = QGS_MSG_SUCCESS;
    uint8_t *p_req = NULL;
    qgs_msg_ret = qgs_msg_gen_get_quote_req((uint8_t*)p_tdx_report, sizeof(*p_tdx_report),
        NULL, 0, &p_req, &msg_size);
    if (QGS_MSG_SUCCESS != qgs_msg_ret) {
#ifdef DEBUG
        fprintf(stdout, "\nqgs_msg_gen_get_quote_req return 0x%x\n", qgs_msg_ret);
#endif
        return TDX_ATTEST_ERROR_UNEXPECTED;
    }

    if (msg_size > REQ_BUF_SIZE - sizeof(struct tdx_quote_hdr) - HEADER_SIZE) {
#ifdef DEBUG
        fprintf(stdout, "\nqmsg_size[%d] is too big\n", msg_size);
#endif
        qgs_msg_free(p_req);
        return TDX_ATTEST_ERROR_NOT_SUPPORTED;
    }

    uint8_t* p_blob_payload = (uint8_t *)&p_get_quote_blob->data;
    p_blob_payload[0] = (uint8_t)((msg_size >> 24) & 0xFF);
    p_blob_payload[1] = (uint8_t)((msg_size >> 16) & 0xFF);
    p_blob_payload[2] = (uint8_t)((msg_size >> 8) & 0xFF);
    p_blob_payload[3] = (uint8_t)(msg_size & 0xFF);

    memcpy(p_blob_payload + HEADER_SIZE, p_req, msg_size);
    qgs_msg_free(p_req);

    p_get_quote_blob->version = 1;
    p_get_quote_blob->status = 0;
    p_get_quote_blob->in_len = HEADER_SIZE + msg_size;
    p_get_quote_blob->out_len = 0;
    return TDX_ATTEST_SUCCESS;
}


static tdx_attest_error_t extract_quote_from_blob_payload(
    uint8_t* p_blob_payload,
    uint32_t payload_body_size,
    uint8_t **pp_quote,
    uint32_t *p_quote_size)
{
    const uint8_t *p_selected_id_ = NULL;
    uint32_t id_size_ = 0;
    const uint8_t *p_quote = NULL;
    uint32_t quote_size = 0;
    qgs_msg_error_t qgs_msg_ret = qgs_msg_inflate_get_quote_resp(
        p_blob_payload + HEADER_SIZE, payload_body_size,
        &p_selected_id_, &id_size_,
        &p_quote, &quote_size);
    if (QGS_MSG_SUCCESS != qgs_msg_ret) {
#ifdef DEBUG
        fprintf(stdout, "\nqgs_msg_inflate_get_quote_resp return 0x%x", qgs_msg_ret);
#endif
        return TDX_ATTEST_ERROR_UNEXPECTED;
    }

    // We've called qgs_msg_inflate_get_quote_resp, the message type should be GET_QUOTE_RESP
    qgs_msg_header_t *p_header = (qgs_msg_header_t *)(p_blob_payload + HEADER_SIZE);
    if (p_header->error_code != 0) {
#ifdef DEBUG
        fprintf(stdout, "\nerror code in resp msg is 0x%x", p_header->error_code);
#endif
        return TDX_ATTEST_ERROR_UNEXPECTED;
    }
    *pp_quote = malloc(quote_size);
    if (!*pp_quote) {
        return TDX_ATTEST_ERROR_OUT_OF_MEMORY;
    }
    memcpy(*pp_quote, p_quote, quote_size);
    if (p_quote_size) {
        *p_quote_size = quote_size;
    }
    return TDX_ATTEST_SUCCESS;
}


static tdx_attest_error_t vsock_get_quote_payload(
    uint8_t* p_blob_payload,
    uint32_t blob_payload_size,
    uint32_t *p_payload_body_size)
{
    tdx_attest_error_t ret = TDX_ATTEST_ERROR_UNEXPECTED;

    uint32_t recieved_bytes = 0;
    uint32_t body_size = 0;

    unsigned int vsock_port = WRONG_PORT_NUMBER;
    long vsock_timeout = DEFAULT_VSOCK_TIMEOUT_SEC;
    read_vsock_config(&vsock_port, &vsock_timeout);
    if (vsock_port == WRONG_PORT_NUMBER) {
        syslog(LOG_INFO, "libtdx_attest: cannot parse sock port - use configfs mode.");
        return TDX_ATTEST_ERROR_NOT_SUPPORTED;
    }
    int s = socket(AF_VSOCK, SOCK_STREAM, 0);
    if (-1 == s) {
        syslog(LOG_ERR, "libtdx_attest: cannot create socket.");
        return TDX_ATTEST_ERROR_VSOCK_FAILURE;
    }
    if (vsock_timeout > 0) {
        struct timeval rcvtimeo = { .tv_sec = vsock_timeout, .tv_usec = 0 };
        if (setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &rcvtimeo, sizeof(rcvtimeo)) != 0) {
            TDX_TRACE;
            syslog(LOG_WARNING, "libtdx_attest: cannot set vsock receive timeout, "
                   "recv may block indefinitely.");
        }
    }

    struct sockaddr_vm vm_addr;
    memset(&vm_addr, 0, sizeof(vm_addr));
    vm_addr.svm_family = AF_VSOCK;
    vm_addr.svm_reserved1 = 0;
    vm_addr.svm_port = vsock_port;
    vm_addr.svm_cid = VMADDR_CID_HOST;
    if (connect(s, (struct sockaddr *)&vm_addr, sizeof(vm_addr))) {
        syslog(LOG_ERR, "libtdx_attest: cannot connect socket.");
        ret = TDX_ATTEST_ERROR_VSOCK_FAILURE;
        goto ret_point;
    }

    // Write to socket
    if (blob_payload_size != send(s, p_blob_payload,
        blob_payload_size, 0)) {
        TDX_TRACE;
        ret = TDX_ATTEST_ERROR_VSOCK_FAILURE;
        goto ret_point;
    }

    // Read the response size header
    if (HEADER_SIZE != recv(s, p_blob_payload,
        HEADER_SIZE, 0)) {
        TDX_TRACE;
        ret = TDX_ATTEST_ERROR_VSOCK_FAILURE;
        goto ret_point;
    }

    // decode the size
    for (unsigned i = 0; i < HEADER_SIZE; ++i) {
        body_size = body_size * 256 + ((p_blob_payload[i]) & 0xFF);
    }

    // prepare the buffer and read the reply body
#ifdef DEBUG
    fprintf(stdout, "\nReply message body is %u bytes", body_size);
#endif

    if (REQ_BUF_SIZE - sizeof(struct tdx_quote_hdr) - HEADER_SIZE < body_size) {
#ifdef DEBUG
        fprintf(stdout, "\nReply message body is too big");
#endif
        ret = TDX_ATTEST_ERROR_UNEXPECTED;
        goto ret_point;
    }
    while( recieved_bytes < body_size) {
        int recv_ret = (int)recv(s, p_blob_payload + HEADER_SIZE + recieved_bytes,
                                    body_size - recieved_bytes, 0);
        if (recv_ret <= 0) {
            TDX_TRACE;
            ret = TDX_ATTEST_ERROR_VSOCK_FAILURE;
            goto ret_point;
        }
        recieved_bytes += (uint32_t)recv_ret;
    }

    *p_payload_body_size = body_size;
#ifdef DEBUG
    fprintf(stdout, "\nGet %u bytes response from vsock", recieved_bytes);
#endif
    ret = TDX_ATTEST_SUCCESS;

ret_point:
    close(s);
    return ret;
}

tdx_attest_error_t tdcall_get_quote_payload(
    int devfd,
    struct tdx_quote_hdr *p_get_quote_blob,
    uint32_t *p_payload_body_size)
{
    int ioctl_ret;
    struct tdx_quote_req arg;
    arg.buf = (__u64)p_get_quote_blob;
    arg.len = REQ_BUF_SIZE;

    ioctl_ret = ioctl(devfd, TDX_CMD_GET_QUOTE, &arg);
    if (EBUSY == ioctl_ret) {
        TDX_TRACE;
        return TDX_ATTEST_ERROR_BUSY;
    } else if (ioctl_ret) {
        TDX_TRACE;
        syslog(LOG_ERR, "libtdx_attest: cannot get quote by TD call.");
        return TDX_ATTEST_ERROR_QUOTE_FAILURE;
    }
    if (p_get_quote_blob->status
        || p_get_quote_blob->out_len <= HEADER_SIZE
        || p_get_quote_blob->out_len > REQ_BUF_SIZE - sizeof(struct tdx_quote_hdr)) {
        TDX_TRACE;
        if (GET_QUOTE_IN_FLIGHT == p_get_quote_blob->status) {
            return TDX_ATTEST_ERROR_BUSY;
        } else if (GET_QUOTE_SERVICE_UNAVAILABLE == p_get_quote_blob->status) {
            return TDX_ATTEST_ERROR_NOT_SUPPORTED;
        } else {
            return TDX_ATTEST_ERROR_UNEXPECTED;
        }
    }

    uint32_t body_size = 0;
    for (unsigned i = 0; i < HEADER_SIZE; ++i) {
        body_size = body_size * 256 + ((((uint8_t*)p_get_quote_blob->data)[i]) & 0xFF);
    }
    if (body_size != p_get_quote_blob->out_len - HEADER_SIZE) {
        TDX_TRACE;
        return TDX_ATTEST_ERROR_UNEXPECTED;
    }

    *p_payload_body_size = body_size;
#ifdef DEBUG
    fprintf(stdout, "\nGet %u bytes response from tdvmcall", body_size);
#endif
    return TDX_ATTEST_SUCCESS;
}

tdx_attest_error_t tdx_att_get_quote(
    const tdx_report_data_t *p_tdx_report_data,
    const tdx_uuid_t *p_att_key_id_list,
    uint32_t list_size,
    tdx_uuid_t *p_att_key_id,
    uint8_t **pp_quote,
    uint32_t *p_quote_size,
    uint32_t flags)
{
    tdx_attest_error_t ret = TDX_ATTEST_ERROR_UNEXPECTED;

    if ((!p_att_key_id_list && list_size) ||
        (p_att_key_id_list && !list_size)) {
        return TDX_ATTEST_ERROR_INVALID_PARAMETER;
    }
    if (!pp_quote) {
        return TDX_ATTEST_ERROR_INVALID_PARAMETER;
    }
    if (flags) {
        //TODO: I think we need to have a runtime version to make this flag usable.
        return TDX_ATTEST_ERROR_INVALID_PARAMETER;
    }

    // Currently only intel TDQE are supported
    if (1 < list_size) {
        return TDX_ATTEST_ERROR_INVALID_PARAMETER;
    }
    if (p_att_key_id_list && memcmp(p_att_key_id_list, &g_intel_tdqe_uuid,
                    sizeof(g_intel_tdqe_uuid))) {
        return TDX_ATTEST_ERROR_UNSUPPORTED_ATT_KEY_ID;
    }

    *pp_quote = NULL;

    // Zeroed: the whole buffer is shared with the VMM, but only in_len bytes are filled.
    struct tdx_quote_hdr *p_get_quote_blob = calloc(1, REQ_BUF_SIZE);
    if (!p_get_quote_blob) {
        return TDX_ATTEST_ERROR_OUT_OF_MEMORY;
    }

    uint32_t payload_body_size = 0;

    tdx_report_t tdx_report;
    memset(&tdx_report, 0, sizeof(tdx_report));

    int devfd = open(TDX_ATTEST_DEV_PATH, O_RDWR | O_SYNC);
    if (-1 == devfd) {
        TDX_TRACE;
        free(p_get_quote_blob);
        return TDX_ATTEST_ERROR_DEVICE_FAILURE;
    }

    ret = get_tdx_report(devfd, p_tdx_report_data, &tdx_report);
    if (TDX_ATTEST_SUCCESS != ret) {
        goto ret_point;
    }

    ret = generate_get_quote_blob(&tdx_report, p_get_quote_blob);
    if (TDX_ATTEST_SUCCESS != ret) {
        goto ret_point;
    }

    ret = vsock_get_quote_payload((uint8_t*)p_get_quote_blob->data, p_get_quote_blob->in_len, &payload_body_size);
    if (TDX_ATTEST_SUCCESS == ret) {
        ret = extract_quote_from_blob_payload((uint8_t*)p_get_quote_blob->data, payload_body_size, pp_quote, p_quote_size);
    }
    if (TDX_ATTEST_SUCCESS == ret || TDX_ATTEST_ERROR_NOT_SUPPORTED != ret) {
        goto ret_point;
    }

#ifdef DEBUG
    fprintf(stdout, "\ngoto configfs logic\n");
#endif

    ret = configfs_get_quote(p_tdx_report_data, pp_quote, p_quote_size);
    if (TDX_ATTEST_SUCCESS == ret || TDX_ATTEST_ERROR_NOT_SUPPORTED != ret) {
        goto ret_point;
    }

#ifdef DEBUG
    fprintf(stdout, "\ngoto legacy logic\n");
#endif

    ret = tdcall_get_quote_payload(devfd, p_get_quote_blob, &payload_body_size);
    if (TDX_ATTEST_SUCCESS == ret) {
        ret = extract_quote_from_blob_payload((uint8_t*)p_get_quote_blob->data, payload_body_size, pp_quote, p_quote_size);
    }

ret_point:
    if (TDX_ATTEST_SUCCESS == ret && p_att_key_id) {
        *p_att_key_id = g_intel_tdqe_uuid;
    }
    close(devfd);
    free(p_get_quote_blob);

    return ret;
}

tdx_attest_error_t tdx_att_free_quote(
    uint8_t *p_quote)
{
    free(p_quote);
    return TDX_ATTEST_SUCCESS;
}

tdx_attest_error_t tdx_att_get_report(
    const tdx_report_data_t *p_tdx_report_data,
    tdx_report_t *p_tdx_report)
{
    int devfd;
    tdx_attest_error_t ret = TDX_ATTEST_SUCCESS;

    devfd = open(TDX_ATTEST_DEV_PATH, O_RDWR | O_SYNC);
    if (-1 == devfd) {
        TDX_TRACE;
        return TDX_ATTEST_ERROR_DEVICE_FAILURE;
    }

    ret = get_tdx_report(devfd, p_tdx_report_data, p_tdx_report);

    close(devfd);
    return ret;
}

tdx_attest_error_t tdx_att_get_supported_att_key_ids(
        tdx_uuid_t *p_att_key_id_list,
        uint32_t *p_list_size)
{
    if (!p_list_size) {
        return TDX_ATTEST_ERROR_INVALID_PARAMETER;
    }
    if (p_att_key_id_list && !*p_list_size) {
        return TDX_ATTEST_ERROR_INVALID_PARAMETER;
    }
    if (!p_att_key_id_list && *p_list_size) {
        return TDX_ATTEST_ERROR_INVALID_PARAMETER;
    }
    if (p_att_key_id_list) {
        p_att_key_id_list[0] = g_intel_tdqe_uuid;
    }
    *p_list_size = 1;
    return TDX_ATTEST_SUCCESS;
}

static int sysfs_extend_rtmr(uint64_t rtmr, const uint8_t *data)
{
    const char *mrpath;
    char mrfname[MAX_PATH];
    ssize_t rc;
    int fd;

    mrpath = secure_getenv(DCAP_TDX_RTMR_SYSFS_PATH_ENV);
    if (mrpath == NULL)
        mrpath = DEFAULT_DCAP_TDX_RTMR_SYSFS_PATH;

    rc = snprintf(mrfname, sizeof(mrfname), "%s/rtmr%" PRIu64 ":sha384", mrpath, rtmr);
    if (rc >= (ssize_t)sizeof(mrfname)) {
        syslog(LOG_ERR, "libtdx_attest: env '%s' is too long.", DCAP_TDX_RTMR_SYSFS_PATH_ENV);
        return -ENAMETOOLONG;
    }

    fd = open(mrfname, O_WRONLY);
    if (fd < 0) {
        int err = -errno;
        syslog(LOG_ERR, "libtdx_attest: failed to open RTMR file %s.", mrfname);
        return err;
    }

    rc = write(fd, data, TDX_EXTEND_RTMR_DATA_LEN);
    close(fd);

    if (rc != TDX_EXTEND_RTMR_DATA_LEN) {
        int err = rc < 0 ? -errno : -EIO;
        syslog(LOG_ERR, "libtdx_attest: failed to write to RTMR file %s.", mrfname);
        return err;
    }

    return 0;
}

static int ioctl_extend_rtmr(uint64_t rtmr, const uint8_t *data)
{
    int err = -EOPNOTSUPP;

#ifdef TDX_CMD_EXTEND_RTMR
    struct tdx_extend_rtmr_req req;
    int devfd;

    devfd = open(TDX_ATTEST_DEV_PATH, O_RDWR | O_SYNC);
    if (devfd < 0) {
        err = -errno;
        TDX_TRACE;
        return err;
    }

    memcpy(req.data, data, TDX_EXTEND_RTMR_DATA_LEN);
    req.index = (uint8_t)rtmr;

    err = ioctl(devfd, TDX_CMD_EXTEND_RTMR, &req);
    close(devfd);

    if (err < 0) {
        err = -errno;
        TDX_TRACE;
    }
#endif

    return err;
}

tdx_attest_error_t tdx_att_extend(
    const tdx_rtmr_event_t *p_rtmr_event)
{
    int err;

    if (!p_rtmr_event || p_rtmr_event->version != 1) {
        return TDX_ATTEST_ERROR_INVALID_PARAMETER;
    }
    if (p_rtmr_event->event_data_size) {
        return TDX_ATTEST_ERROR_NOT_SUPPORTED;
    }
    if (p_rtmr_event->rtmr_index > 3) {
        return TDX_ATTEST_ERROR_INVALID_PARAMETER;
    }

    static_assert(TDX_EXTEND_RTMR_DATA_LEN == sizeof(p_rtmr_event->extend_data),
                  "rtmr extend size mismatch!");

    err = sysfs_extend_rtmr(p_rtmr_event->rtmr_index, p_rtmr_event->extend_data);
    if (err == -ENOENT)
        err = ioctl_extend_rtmr(p_rtmr_event->rtmr_index, p_rtmr_event->extend_data);

    switch (err) {
    case 0:
        return TDX_ATTEST_SUCCESS;
    case -ENOENT:
        return TDX_ATTEST_ERROR_DEVICE_FAILURE;
    case -EINVAL:
        return TDX_ATTEST_ERROR_INVALID_RTMR_INDEX;
    case -EOPNOTSUPP:
        return TDX_ATTEST_ERROR_NOT_SUPPORTED;
    default:
        return TDX_ATTEST_ERROR_EXTEND_FAILURE;
    }
}

#else

#include "tdx_attest.h"
#include "servtd_com.h"
#include "servtd_external.h"
#include "qgs_msg_lib.h"

#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>

__attribute__ ((visibility("default"))) tdx_attest_error_t tdx_att_get_quote_by_report (
               const void *p_tdx_report,
               uint32_t tdx_report_size,
               void *p_quote,
               uint32_t *p_quote_size)
{
    uint32_t quote_size = 0;
    uint32_t in_msg_size = 0;
    tdx_attest_error_t ret = TDX_ATTEST_ERROR_UNEXPECTED;
    struct servtd_tdx_quote_hdr *p_get_quote_blob = NULL;
    uint8_t *p_blob_payload = NULL;
    uint32_t msg_size = 0;
    int servtd_get_quote_ret = 0;
    const uint8_t *tmp_p_quote = NULL;
    const uint8_t *p_selected_id = NULL;
    uint32_t id_size = 0;
    qgs_msg_error_t qgs_msg_ret = QGS_MSG_SUCCESS;
    qgs_msg_header_t *p_header = NULL;
    uint8_t *p_req = NULL;

    if (NULL == p_tdx_report || TDX_REPORT_SIZE != tdx_report_size) {
        ret = TDX_ATTEST_ERROR_INVALID_PARAMETER;
        goto ret_point;
    }

    if (NULL == p_quote || NULL == p_quote_size || 0 == *p_quote_size) {
        ret = TDX_ATTEST_ERROR_INVALID_PARAMETER;
        goto ret_point;
    }

    // Zeroed: the whole buffer is shared with the VMM, but only in_len bytes are filled.
    p_get_quote_blob = (struct servtd_tdx_quote_hdr *)calloc(1, SERVTD_REQ_BUF_SIZE);
    if (!p_get_quote_blob) {
        ret = TDX_ATTEST_ERROR_OUT_OF_MEMORY;
        goto ret_point;
    }

    qgs_msg_ret = qgs_msg_gen_get_quote_req(p_tdx_report, tdx_report_size,
        NULL, 0, &p_req, &msg_size);
    if (QGS_MSG_SUCCESS != qgs_msg_ret) {
        ret = TDX_ATTEST_ERROR_UNEXPECTED;
        goto ret_point;
    }

    if (msg_size > SERVTD_REQ_BUF_SIZE - sizeof(struct servtd_tdx_quote_hdr) - SERVTD_HEADER_SIZE) {
        ret = TDX_ATTEST_ERROR_NOT_SUPPORTED;
        goto ret_point;
    }

    p_blob_payload = (uint8_t *)&p_get_quote_blob->data;
    p_blob_payload[0] = (uint8_t)((msg_size >> 24) & 0xFF);
    p_blob_payload[1] = (uint8_t)((msg_size >> 16) & 0xFF);
    p_blob_payload[2] = (uint8_t)((msg_size >> 8) & 0xFF);
    p_blob_payload[3] = (uint8_t)(msg_size & 0xFF);

    // Serialization
    memcpy(p_blob_payload + SERVTD_HEADER_SIZE, p_req, msg_size);

    p_get_quote_blob->version = 1;
    p_get_quote_blob->status = 0;
    p_get_quote_blob->in_len = SERVTD_HEADER_SIZE + msg_size;
    p_get_quote_blob->out_len = 0;

    servtd_get_quote_ret = servtd_get_quote(p_get_quote_blob, SERVTD_REQ_BUF_SIZE);
    if (servtd_get_quote_ret) {
        // Note: the host-side transport's own retry signal (e.g. a VMCALL
        // RETRY that a Service TD reports as busy) is collapsed into
        // QUOTE_FAILURE here, so callers only see TDX_ATTEST_ERROR_BUSY for
        // GET_QUOTE_IN_FLIGHT below.
        ret = TDX_ATTEST_ERROR_QUOTE_FAILURE;
        goto ret_point;
    }

    /* VMM-authored: upper-bound out_len against the trusted allocation before any
     * derived arithmetic.  The only trusted size is SERVTD_REQ_BUF_SIZE (TD-local
     * constant); the VMM controls every byte of p_get_quote_blob after the VMCALL. */
    if (p_get_quote_blob->out_len >
            SERVTD_REQ_BUF_SIZE - sizeof(struct servtd_tdx_quote_hdr)) {
        ret = TDX_ATTEST_ERROR_UNEXPECTED;
        goto ret_point;
    }

    if (p_get_quote_blob->status
        || p_get_quote_blob->out_len <= SERVTD_HEADER_SIZE) {
        if (GET_QUOTE_IN_FLIGHT == p_get_quote_blob->status) {
            ret = TDX_ATTEST_ERROR_BUSY;
        } else if (GET_QUOTE_SERVICE_UNAVAILABLE == p_get_quote_blob->status) {
            ret = TDX_ATTEST_ERROR_NOT_SUPPORTED;
        } else {
            ret = TDX_ATTEST_ERROR_UNEXPECTED;
        }
        goto ret_point;
    }

    //in_msg_size is the size of serialized response, remove 4bytes header
    for (unsigned i = 0; i < SERVTD_HEADER_SIZE; ++i) {
        in_msg_size = in_msg_size * 256 + ((p_blob_payload[i]) & 0xFF);
    }
    if (in_msg_size != p_get_quote_blob->out_len - SERVTD_HEADER_SIZE) {
        ret = TDX_ATTEST_ERROR_UNEXPECTED;
        goto ret_point;
    }

    qgs_msg_ret = qgs_msg_inflate_get_quote_resp(
        p_blob_payload + SERVTD_HEADER_SIZE, in_msg_size,
        &p_selected_id, &id_size,
        (const uint8_t **)&tmp_p_quote, &quote_size);
    if (QGS_MSG_SUCCESS != qgs_msg_ret) {
        ret = TDX_ATTEST_ERROR_UNEXPECTED;
        goto ret_point;
    }

    // We've called qgs_msg_inflate_get_quote_resp, the message type should be GET_QUOTE_RESP
    p_header = (qgs_msg_header_t *)(p_blob_payload + SERVTD_HEADER_SIZE);
    if (p_header->error_code != 0) {
        ret = TDX_ATTEST_ERROR_UNEXPECTED;
        goto ret_point;
    }

    if (quote_size > *p_quote_size) {
        ret = TDX_ATTEST_ERROR_OUT_OF_MEMORY;
        goto ret_point;
    }

    /* Verify the source pointer and length derived from VMM-supplied fields lie
     * wholly within the trusted p_get_quote_blob allocation.  Prevents the VMM
     * from using selected_id_size to position tmp_p_quote past the 64 KiB buffer
     * and exfiltrating adjacent service-TD heap contents as a "quote". */
    if ((uintptr_t)tmp_p_quote <  (uintptr_t)p_get_quote_blob ||
        (uintptr_t)tmp_p_quote >= (uintptr_t)p_get_quote_blob + SERVTD_REQ_BUF_SIZE ||
        quote_size > SERVTD_REQ_BUF_SIZE -
                     ((uintptr_t)tmp_p_quote - (uintptr_t)p_get_quote_blob)) {
        ret = TDX_ATTEST_ERROR_UNEXPECTED;
        goto ret_point;
    }

    memcpy(p_quote, tmp_p_quote, quote_size);

    *p_quote_size = quote_size;
    ret = TDX_ATTEST_SUCCESS;

ret_point:
    qgs_msg_free(p_req);
    SAFE_FREE(p_get_quote_blob);
    return ret;
}

#endif
