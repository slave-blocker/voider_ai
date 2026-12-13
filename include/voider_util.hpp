// voider_util.hpp: tiny shared helpers.
//
// These helpers keep the small binaries readable without pulling in a framework.
// They are intentionally boring wrappers around shell quoting, command capture,
// one-line file IO, and simple status-file parsing.

#pragma once
#include <algorithm>
#include <arpa/inet.h>
#include <map>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <unistd.h>
#include "voider_config.hpp"

namespace vu {
namespace fs = std::filesystem;

inline bool ipv4(const std::string& text) {
    in_addr ip{};
    if (text.find('\0') != std::string::npos || inet_pton(AF_INET, text.c_str(), &ip) != 1) {
        return false;
    }
    auto host = ntohl(ip.s_addr);
    return (host >> 24) != 0 && (host & 255) != 0;
}

// Status producers use both KEY=value and KEY value. Last update wins.
inline std::map<std::string, std::string> fields(const std::string& p) {
    std::map<std::string, std::string> out;
    std::ifstream f(p);
    std::string line;
    while (std::getline(f, line)) {
        line = trim(line);
        if (line.empty()) {
            continue;
        }
        auto eq = line.find('=');
        auto sp = line.find_first_of(" \t");
        size_t at = eq != std::string::npos && (sp == std::string::npos || eq < sp) ? eq : sp;
        if (at != std::string::npos) {
            out[trim(line.substr(0, at))] = trim(line.substr(at + 1));
        }
    }
    return out;
}

inline std::string shq(const std::string& s) {
    std::string r = "'";
    for (char c : s) {
        r += (c == '\'') ? "'\\''" : std::string(1, c);
    }
    return r + "'";
}

// system() returns an encoded wait status. Never return that from main:
// exit(256) would otherwise report success for a child that exited 1.
inline int exit_status(int status) {
    return status >= 0 && WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}

inline int run(const std::string& s, bool echo = true) {
    if (echo) {
        std::cout << s << "\n";
    }
    return exit_status(std::system(s.c_str()));
}

inline std::string cap(const std::string& cmd) {
    std::array<char, 1024> b{};
    std::string r;
    FILE* f = popen(cmd.c_str(), "r");
    if (!f) {
        return r;
    }
    while (fgets(b.data(), b.size(), f)) {
        r += b.data();
    }
    pclose(f);
    return trim(r);
}

inline std::string read1(const fs::path& p) {
    std::ifstream f(p);
    std::string s;
    std::getline(f, s);
    return trim(s);
}

inline std::string read_file(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    return {std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()};
}

inline bool hex64(const std::string& s) {
    if (s.size() != 64) {
        return false;
    }
    for (unsigned char c : s) {
        if (!std::isxdigit(c)) {
            return false;
        }
    }
    return true;
}

inline void write1(const std::string& p, const std::string& s) {
    fs::create_directories(fs::path(p).parent_path());
    std::ofstream(p) << s << "\n";
}

inline bool exists_nonempty(const std::string& p) {
    return fs::exists(p) && fs::file_size(p) > 0;
}

inline bool mounted(const std::string& p) {
    return std::system(("mountpoint -q " + shq(p)).c_str()) == 0;
}

// Keep an open logger's inode: renaming it would leave supervised writers
// filling an unlinked RAM file. The caller serializes its own appends.
inline bool trim_log(const fs::path& path, size_t limit = 262144, size_t keep = 65536) {
    int fd = ::open(path.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        return false;
    }
    struct stat st{};
    bool ok =
        ::fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 1 && st.st_uid == geteuid();
    if (ok && st.st_size > (off_t)limit) {
        std::string tail(std::min(keep, (size_t)st.st_size), '\0');
        ssize_t n = ::pread(fd, tail.data(), tail.size(), st.st_size - (off_t)tail.size());
        if (n != (ssize_t)tail.size()) {
            ok = false;
        } else {
            auto newline = tail.find('\n');
            if (newline != std::string::npos) {
                tail.erase(0, newline + 1);
            }
            // O_APPEND writers retain their descriptor and continue at
            // the new end. Recheck next sweep after any concurrent write.
            ok = ::pwrite(fd, tail.data(), tail.size(), 0) == (ssize_t)tail.size() &&
                 ::ftruncate(fd, tail.size()) == 0;
        }
    }
    ::close(fd);
    return ok;
}

inline void append_log(const fs::path& path, const std::string& line) {
    trim_log(path);
    int fd = ::open(path.c_str(), O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        return;
    }
    struct stat st{};
    if (::fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 1 &&
        st.st_uid == geteuid()) {
        std::string record = line + '\n';
        size_t done = 0;
        while (done < record.size()) {
            ssize_t n = ::write(fd, record.data() + done, record.size() - done);
            if (n < 0 && errno == EINTR) {
                continue;
            }
            if (n <= 0) {
                break;
            }
            done += (size_t)n;
        }
    }
    ::close(fd);
}

inline bool replace_config_value(const std::string& p, const std::string& key,
                                 const std::string& value) {
    std::error_code ec;
    if (fs::is_symlink(p, ec) || !fs::is_regular_file(p, ec)) {
        return false;
    }
    struct stat st{};
    if (::stat(p.c_str(), &st) != 0) {
        return false;
    }
    std::ifstream in(p);
    if (!in.good()) {
        return false;
    }
    std::string body, line;
    int matches = 0;
    while (std::getline(in, line)) {
        std::string t = trim(line);
        auto at = t.find('=');
        if (!t.empty() && t[0] != '#' && at != std::string::npos && trim(t.substr(0, at)) == key) {
            line = key + "=" + value;
            matches++;
        }
        body += line + "\n";
    }
    if (matches != 1) {
        return false;
    }
    std::string tmp = p + ".tmp." + std::to_string((long long)getpid());
    {
        std::ofstream out(tmp, std::ios::trunc);
        if (out.good()) {
            out << body;
            out.flush();
            if (!out.good()) {
                out.close();
                fs::remove(tmp, ec);
                return false;
            }
            out.close();
            if (::chmod(tmp.c_str(), st.st_mode & 0777) != 0) {
                fs::remove(tmp, ec);
                return false;
            }
            fs::rename(tmp, p, ec);
            if (!ec) {
                return true;
            }
            fs::remove(tmp, ec);
        }
    }
    // Curated STATE files are individual bind mounts over a read-only OS.
    // Their parent directory cannot hold a sibling temporary and a mount
    // point cannot be replaced by rename(2).  The mounted file itself is
    // writable, so use one bounded write plus fsync as the required
    // appliance fallback.  The state commit immediately snapshots it.
    int fd = ::open(p.c_str(), O_WRONLY | O_TRUNC | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        return false;
    }
    size_t done = 0;
    while (done < body.size()) {
        ssize_t n = ::write(fd, body.data() + done, body.size() - done);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            ::close(fd);
            return false;
        }
        done += (size_t)n;
    }
    bool ok = ::fsync(fd) == 0 && ::fchmod(fd, st.st_mode & 0777) == 0;
    if (::close(fd) != 0) {
        ok = false;
    }
    if (!ok) {
        return false;
    }
    std::ifstream verify(p, std::ios::binary);
    std::string current{std::istreambuf_iterator<char>(verify), std::istreambuf_iterator<char>()};
    return current == body;
}
}
