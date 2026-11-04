/*
 * Copyright(c) 2011-2026 Intel Corporation
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */
/** File: local_cache.h
 *
 * Description: Implementation of local cache for PCK certificate chain & collaterals
 *
 */
#ifndef LOCALCACHE_H_
#define LOCALCACHE_H_
#pragma once

#include "qcnl_config.h"
#include "qcnl_util.h"
#include "se_memcpy.h"
#include <fstream>
#include <list>
#include <mutex>
#include <time.h>
#include <unordered_map>
#include <vector>
#include <algorithm>

#ifdef _MSC_VER
#include <io.h>
#include <windows.h>
#else
#include <dirent.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#endif

using namespace std;
static std::mutex mutex_cache_lock;

template <typename Key, typename Value>
class MemoryCache {
private:
    list<Key> keys_;
    unordered_map<Key, pair<Value, typename list<Key>::iterator>> map_;
    size_t size_;

public:
    // Set default cache size to 20
    MemoryCache() : size_(20) {}

    void set(const Key key, const Value value) {
        auto pos = map_.find(key);
        if (pos == map_.end()) {
            keys_.push_front(key);
            map_[key] = {value, keys_.begin()};
            if (map_.size() > size_) {
                map_.erase(keys_.back());
                keys_.pop_back();
            }
        } else {
            keys_.erase(pos->second.second);
            keys_.push_front(key);
            map_[key] = {value, keys_.begin()};
        }
    }

    bool get(const Key key, Value &value) {
        auto pos = map_.find(key);
        if (pos == map_.end())
            return false;
        keys_.erase(pos->second.second);
        keys_.push_front(key);
        map_[key] = {pos->second.first, keys_.begin()};
        value = pos->second.first;
        return true;
    }

    void remove(const Key key) {
        auto pos = map_.find(key);
        if (pos != map_.end()) {
            keys_.erase(pos->second.second);
            map_.erase(key);
        }
    }
};

#pragma pack(push, 1)

struct CacheItemHeader {
    uint16_t version;
    sgx_qpl_cache_type_t cache_type;
    time_t expiry;
};

#pragma pack(pop)
// (key, value) pair, where
//    Cache Key = sha256(URL)
//    Cache value = CacheItemHeader || HTTP RESPONSE(HEADER SIZE || HEADER || BODY SIZE || BODY)
class LocalCache {
private:
    //
    MemoryCache<string, vector<uint8_t>> mem_cache_;
#ifdef _MSC_VER
    wstring cache_dir_;
#else
    string cache_dir_;
    int cache_dir_fd_ = -1;

    static bool is_cache_key_valid(const string &key) {
        if (key.empty() || key == "." || key == ".." ||
            key.find('/') != string::npos || key.find('\0') != string::npos) {
            qcnl_log(SGX_QL_LOG_ERROR, "[QCNL] Invalid cache entry name.\n");
            return false;
        }
        return true;
    }
#endif

public:
    static LocalCache &Instance() {
        static LocalCache myInstance;
        return myInstance;
    }

    LocalCache(LocalCache const &) = delete;
    LocalCache(LocalCache &&) = delete;
    LocalCache &operator=(LocalCache const &) = delete;
    LocalCache &operator=(LocalCache &&) = delete;

    bool get_data(const string &key, vector<uint8_t> &value) {
#ifndef _MSC_VER
        if (!is_cache_key_valid(key))
            return false;
#endif
        // Lock the cache mutex
        std::lock_guard<std::mutex> lock(mutex_cache_lock);

        bool cache_hit = false;
        if (!mem_cache_.get(key, value)) {
            // If memory cache missed, turn to file cache
            if (!cache_dir_.empty()) {
#ifdef _MSC_VER
                wstring wskey(key.begin(), key.end());
                const auto file_name = cache_dir_ + L"\\" + wskey;
                ifstream ifs(file_name, std::ios::in | std::ios::binary);
                if (ifs.is_open()) {
                    qcnl_log(SGX_QL_LOG_INFO, "[QCNL] Cache hit in folder '%s'. \n", cache_dir_.c_str());
                    value.assign(std::istreambuf_iterator<char>(ifs), std::istreambuf_iterator<char>());
                    // Need to update memory cache if file cache is hit
                    mem_cache_.set(key, value);
                    cache_hit = true;
                }
                ifs.close();
#else
                string lowercase = key;
                std::transform(lowercase.begin(), lowercase.end(), lowercase.begin(),
                               [](unsigned char c) { return std::tolower(c); });
                /* O_NOFOLLOW rejects a symlink at the final component. */
                int fd = ::openat(cache_dir_fd_, lowercase.c_str(),
                                  O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
                if (fd >= 0) {
                    qcnl_log(SGX_QL_LOG_INFO, "[QCNL] Cache hit in folder '%s'. \n", cache_dir_.c_str());
                    value.clear();
                    uint8_t buf[4096];
                    for (;;) {
                        ssize_t n = ::read(fd, buf, sizeof(buf));
                        if (n > 0) {
                            value.insert(value.end(), buf, buf + n);
                        } else if (n == 0) {
                            break;
                        } else {
                            if (errno == EINTR) continue;
                            value.clear();
                            break;
                        }
                    }
                    ::close(fd);
                    if (!value.empty()) {
                        // Need to update memory cache if file cache is hit
                        mem_cache_.set(key, value);
                        cache_hit = true;
                    }
                }
#endif
            }
        } else {
            qcnl_log(SGX_QL_LOG_INFO, "[QCNL] Cache hit in memory. \n");
            cache_hit = true;
        }

        return cache_hit;
    }

    void set_data(const string &key, vector<uint8_t> &value) {
#ifndef _MSC_VER
        if (!is_cache_key_valid(key))
            return;
#endif
        // Lock the cache mutex
        std::lock_guard<std::mutex> lock(mutex_cache_lock);

        // Update memory cache
        mem_cache_.set(key, value);

        if (!cache_dir_.empty()) {
            // Update file cache
#ifdef _MSC_VER
            wstring wskey(key.begin(), key.end());
            const auto file_name = cache_dir_ + L"\\" + wskey;
            ofstream ofs(file_name, ios::out | ios::binary);
            if (!ofs.is_open()) {
                qcnl_log(SGX_QL_LOG_ERROR, "[QCNL] Failed to write cache file '%s'. \n", file_name.c_str());
            }
            ofs.write(reinterpret_cast<const char *>(&value[0]), value.size());
            ofs.close();
#else
            string lowercase = key;
            std::transform(lowercase.begin(), lowercase.end(), lowercase.begin(),
                           [](unsigned char c) { return std::tolower(c); });
            const auto file_name = cache_dir_ + "/" + lowercase;
            /* O_NOFOLLOW rejects a symlink at the final component;
             * 0600 restricts the new file to the owning uid. */
            int fd = ::openat(cache_dir_fd_, lowercase.c_str(),
                              O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
                              0600);
            if (fd != -1) {
                if (::fchmod(fd, 0600) != 0) {
                    qcnl_log(SGX_QL_LOG_ERROR, "[QCNL] Failed to write cache file '%s' (%s). \n",
                                file_name.c_str(), strerror(errno));
                    ::close(fd);
                    ::unlinkat(cache_dir_fd_, lowercase.c_str(), 0);
                    return;
                }
                const uint8_t *p = value.data();
                size_t remaining = value.size();

                while (remaining > 0) {
                    ssize_t n = ::write(fd, p, remaining);
                    if (n < 0) {
                        if (errno == EINTR) {
                            continue;
                        }
                        break;
                    }
                    p += n;
                    remaining -= (size_t)n;
                }

                ::close(fd);
                if (remaining == 0) {
                    qcnl_log(SGX_QL_LOG_INFO, "[QCNL] Updated file cache successfully. \n");
                } else {
                    qcnl_log(SGX_QL_LOG_ERROR, "[QCNL] Failed to write cache file '%s' (%s). \n",
                                file_name.c_str(), strerror(errno));
                    ::unlinkat(cache_dir_fd_, lowercase.c_str(), 0);
                }
                return;
            } else {
                qcnl_log(SGX_QL_LOG_ERROR, "[QCNL] Failed to write cache file '%s' (%s). \n",
                    file_name.c_str(), strerror(errno));
            }
#endif
        }
    }

    void remove_data(const string &key) {
#ifndef _MSC_VER
        if (!is_cache_key_valid(key))
            return;
#endif
        // Lock the cache mutex
        std::lock_guard<std::mutex> lock(mutex_cache_lock);

        // Remove memory cache entry
        mem_cache_.remove(key);

        if (!cache_dir_.empty()) {
            // Remove file cache
#ifdef _MSC_VER
            wstring wskey(key.begin(), key.end());
            const auto file_name = cache_dir_ + L"\\" + wskey;
            if (!::DeleteFile(file_name.c_str())) {
                qcnl_log(SGX_QL_LOG_ERROR, "[QCNL] Error deleting cache item '%s'. \n", key.c_str());
            }
#else
            string lowercase = key;
            std::transform(lowercase.begin(), lowercase.end(), lowercase.begin(),
                           [](unsigned char c) { return std::tolower(c); });
            if (::unlinkat(cache_dir_fd_, lowercase.c_str(), 0) != 0) {
                qcnl_log(SGX_QL_LOG_ERROR, "[QCNL] Error deleting cache item '%s'. \n", key.c_str());
            }
#endif
        }
    }

#ifdef _WIN32
    bool process_file(const std::wstring &entry_path, int cache_type) {
        std::ifstream ifs(entry_path, std::ios::in | std::ios::binary);
        if (ifs.is_open()) {
            CacheItemHeader cache_header;
            ifs.read(reinterpret_cast<char *>(&cache_header), sizeof(cache_header));
            if (ifs && cache_header.cache_type & cache_type) {
                ifs.close();
                if(!::DeleteFile(entry_path.c_str()))
                    return false;
            } else {
                ifs.close();
            }
            return true;
        }
        else {
            return false;
        }
    }
#else
    bool process_file(const std::string &entry_name, int cache_type) {
        if (!is_cache_key_valid(entry_name))
            return false;
        int fd = ::openat(cache_dir_fd_, entry_name.c_str(),
                          O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
        if (fd < 0) {
            qcnl_log(SGX_QL_LOG_ERROR, "[QCNL] Failed to open cache item '%s' (%s).\n",
                     entry_name.c_str(), strerror(errno));
            return false;
        }
        CacheItemHeader cache_header;
        ssize_t total = 0;
        while (total < (ssize_t)sizeof(cache_header)) {
            ssize_t n = ::read(fd, reinterpret_cast<char *>(&cache_header) + total,
                               sizeof(cache_header) - total);
            if (n > 0) {
                total += n;
            } else if (n == 0) {
                break;
            } else {
                if (errno == EINTR) continue;
                qcnl_log(SGX_QL_LOG_ERROR, "[QCNL] Failed to read cache item '%s' (%s).\n",
                         entry_name.c_str(), strerror(errno));
                ::close(fd);
                return false;
            }
        }
        ::close(fd);
        if (total == (ssize_t)sizeof(cache_header) && (cache_header.cache_type & cache_type)) {
            if (::unlinkat(cache_dir_fd_, entry_name.c_str(), 0) != 0) {
                qcnl_log(SGX_QL_LOG_ERROR, "[QCNL] Error deleting cache item '%s' (%s).\n",
                         entry_name.c_str(), strerror(errno));
                return false;
            }
        }
        return true;
    }
#endif

    sgx_qcnl_error_t clear_cache(uint32_t cache_type) {
        sgx_qcnl_error_t ret = SGX_QCNL_SUCCESS;
        // Lock the cache mutex
        std::lock_guard<std::mutex> lock(mutex_cache_lock);

        if (cache_dir_.empty()) {
            return ret;
        }

#ifdef _WIN32
        std::wstring search_path = cache_dir_ + L"\\*.*";
        WIN32_FIND_DATA fd;
        HANDLE hFind = FindFirstFile(search_path.c_str(), &fd);

        if (hFind != INVALID_HANDLE_VALUE) {
            do {
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                    std::wstring entry_path = cache_dir_ + L"\\" + fd.cFileName;
                    if (!process_file(entry_path, cache_type)) {
                        ret = SGX_QCNL_UNEXPECTED_ERROR;
                        break;
                    }
                }
            } while (FindNextFile(hFind, &fd));
            FindClose(hFind);
        } else {
            qcnl_log(SGX_QL_LOG_ERROR, "Could not open directory: %s \n", cache_dir_.c_str());
            ret = SGX_QCNL_UNEXPECTED_ERROR;
        }
#else
        // A separate open file description gives each enumeration a fresh offset.
        int dir_fd = ::openat(cache_dir_fd_, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        DIR *dir = dir_fd >= 0 ? fdopendir(dir_fd) : nullptr;
        if (dir != nullptr) {
            for (;;) {
                errno = 0;
                struct dirent *ent = readdir(dir);
                if (ent == nullptr) {
                    if (errno != 0) {
                        qcnl_log(SGX_QL_LOG_ERROR, "[QCNL] Error reading cache directory '%s' (%s).\n",
                                 cache_dir_.c_str(), strerror(errno));
                        ret = SGX_QCNL_UNEXPECTED_ERROR;
                    }
                    break;
                }
                struct stat file_stat {};
                if (fstatat(cache_dir_fd_, ent->d_name, &file_stat, AT_SYMLINK_NOFOLLOW) != 0) {
                    qcnl_log(SGX_QL_LOG_ERROR, "[QCNL] Error inspecting cache item '%s' (%s).\n",
                             ent->d_name, strerror(errno));
                    ret = SGX_QCNL_UNEXPECTED_ERROR;
                    break;
                }
                if (S_ISREG(file_stat.st_mode)) {
                    if (!process_file(ent->d_name, cache_type)) {
                        ret = SGX_QCNL_UNEXPECTED_ERROR;
                        break;
                    }
                }
            }
            if (closedir(dir) != 0) {
                qcnl_log(SGX_QL_LOG_ERROR, "[QCNL] Error closing cache directory '%s' (%s).\n",
                         cache_dir_.c_str(), strerror(errno));
                ret = SGX_QCNL_UNEXPECTED_ERROR;
            }
        } else {
            qcnl_log(SGX_QL_LOG_ERROR, "Could not open directory: %s (%s)\n",
                     cache_dir_.c_str(), strerror(errno));
            if (dir_fd >= 0)
                ::close(dir_fd);
            ret = SGX_QCNL_UNEXPECTED_ERROR;
        }
#endif
        return ret;
    }

protected:
    LocalCache() {
        init_cache_directory();
    }
    ~LocalCache() {
#ifndef _MSC_VER
        if (cache_dir_fd_ >= 0)
            ::close(cache_dir_fd_);
#endif
    }

#ifdef _MSC_VER
    void init_cache_directory() {
        const DWORD buffSize = MAX_PATH;

        auto env_home = std::make_unique<wchar_t[]>(buffSize);
        memset(env_home.get(), 0, buffSize);
        GetEnvironmentVariable(L"LOCALAPPDATA", env_home.get(), buffSize);
        std::wstring wenv_home(env_home.get());

        auto env_azdcap_cache = std::make_unique<wchar_t[]>(buffSize);
        memset(env_azdcap_cache.get(), 0, buffSize);
        GetEnvironmentVariable(L"AZDCAP_CACHE", env_azdcap_cache.get(), buffSize);
        std::wstring wenv_azdcap_cache(env_azdcap_cache.get());

        const std::wstring application_name(L"\\.dcap-qcnl");
        std::wstring dirname;

        if (wenv_azdcap_cache != L"" && wenv_azdcap_cache[0] != 0) {
            dirname = wenv_azdcap_cache;
        } else if (wenv_home != L"" && wenv_home[0] != 0) {
            dirname = wenv_home.append(L"\\..\\LocalLow");
        }

        dirname += application_name;
        make_dir(dirname);
        cache_dir_ = dirname;
    }

    bool make_dir(const std::wstring &dirname) {
        CreateDirectory(dirname.c_str(), NULL);
        if (GetLastError() == ERROR_PATH_NOT_FOUND && GetLastError() != ERROR_ALREADY_EXISTS)
            return false;
        return true;
    }
#else
    /*
     * Validate the opened directory and retain its descriptor so later operations
     * cannot be redirected by replacement of the directory pathname:
     *   - it is a real directory (not a symlink)
     *   - it is owned by the effective uid of the current process
     *   - it has no group- or world-write bits set
     */
    int open_trusted_directory(const std::string &dirname) {
        std::string path = dirname;
        while (path.size() > 1 && path.back() == '/') {
            path.pop_back();
        }
        int fd = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0)
            return -1;
        struct stat buf {};
        if (fstat(fd, &buf) != 0) {
            int error = errno;
            ::close(fd);
            errno = error;
            return -1;
        }
        if (!S_ISDIR(buf.st_mode) || buf.st_uid != geteuid() ||
            (buf.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
            ::close(fd);
            errno = EPERM;
            return -1;
        }
        return fd;
    }

    void init_cache_directory() {
        const char *cache_locations[5];
        cache_locations[0] = ::getenv("AZDCAP_CACHE");
        cache_locations[1] = ::getenv("XDG_CACHE_HOME");
        cache_locations[2] = ::getenv("HOME");
        cache_locations[3] = ::getenv("TMPDIR");
        cache_locations[4] = "/tmp";

        string application_name("/.dcap-qcnl");

        for (auto &cache_location : cache_locations) {
            if (cache_location != 0 && strcmp(cache_location, "") != 0) {
                string dirname = cache_location + application_name;
                int fd = open_trusted_directory(dirname);
                if (fd >= 0) {
                    cache_dir_fd_ = fd;
                    cache_dir_ = dirname;
                    qcnl_log(SGX_QL_LOG_INFO, "[QCNL] Found existing cache directory: %s\n", dirname.c_str());
                    return;
                } else {
                    qcnl_log(SGX_QL_LOG_INFO, "[QCNL] Cache directory '%s' is unavailable or not trusted (%s).\n",
                             dirname.c_str(), strerror(errno));
                }
            }
        }

        for (auto &cache_location : cache_locations) {
            if (cache_location != 0 && strcmp(cache_location, "") != 0) {
                string dirname = cache_location + application_name;
                if (mkdir(dirname.c_str(), 0777) != 0 && errno != EEXIST) {
                    qcnl_log(SGX_QL_LOG_ERROR, "[QCNL] Error creating directory '%s' (%s).\n",
                             dirname.c_str(), strerror(errno));
                    continue;
                }
                int fd = open_trusted_directory(dirname);
                if (fd >= 0) {
                    cache_dir_fd_ = fd;
                    cache_dir_ = dirname;
                    qcnl_log(SGX_QL_LOG_INFO, "[QCNL] Using cache directory: %s\n", dirname.c_str());
                    return;
                }
                qcnl_log(SGX_QL_LOG_ERROR, "[QCNL] Cache directory '%s' is unavailable or not trusted (%s).\n",
                         dirname.c_str(), strerror(errno));
            }
        }
    }

#endif
};

#endif // LOCALCACHE_H_