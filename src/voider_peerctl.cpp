#include <array>
#include <cstdlib>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include "voider_config.hpp"
#include "voider_util.hpp"

using vu::read1;
using vu::run;
using vu::shq;

namespace fs = std::filesystem;
static Cfg C;

static void permissions(const std::string& p, int mode) {
    struct stat st{};
    if (lstat(p.c_str(), &st) || st.st_uid != geteuid() ||
        !(S_ISDIR(st.st_mode) || (S_ISREG(st.st_mode) && st.st_nlink == 1)) ||
        chmod(p.c_str(), mode)) {
        throw std::runtime_error("cannot secure peer file");
    }
}

static void ensure_server_wg0_key() {
    fs::create_directories("/etc/voider/private");
    permissions("/etc/voider/private", 0700);
    if (!fs::exists("/etc/voider/private/wg0.key")) {
        if (run("wg genkey | tee /etc/voider/private/wg0.key | wg pubkey > /etc/voider/private/wg0.pub")) {
            throw std::runtime_error("WireGuard key generation failed");
        }
    } else if (!fs::exists("/etc/voider/private/wg0.pub")) {
        if (run("wg pubkey < /etc/voider/private/wg0.key > /etc/voider/private/wg0.pub")) {
            throw std::runtime_error("WireGuard public key generation failed");
        }
    }
    permissions("/etc/voider/private/wg0.key", 0600);
    permissions("/etc/voider/private/wg0.pub", 0644);
}

static void w1(const std::string& p, const std::string& s, int mode = 0600) {
    fs::create_directories(fs::path(p).parent_path());
    int fd = open(p.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        throw std::runtime_error("cannot write peer file");
    }
    struct stat st{};
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 1 &&
              st.st_uid == geteuid() && fchmod(fd, mode) == 0 && ftruncate(fd, 0) == 0;
    size_t done = 0;
    while (ok && done < s.size()) {
        ssize_t n = write(fd, s.data() + done, s.size() - done);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            ok = false;
        } else {
            done += (size_t)n;
        }
    }
    if (close(fd)) {
        ok = false;
    }
    if (!ok) {
        throw std::runtime_error("peer file write failed");
    }
}

static int valid(const std::string& r, int id) {
    return (r == "client" || r == "server") && id >= 2 && id <= 254;
}

static std::string dir(const std::string& r, int id) {
    return C.mat + "/" + r + "/" + std::to_string(id);
}

static std::string pconf(const std::string& r, int id) {
    return (r == "client" ? C.pc : C.ps) + "/" + std::to_string(id) + ".conf";
}

static std::string addr(const std::string&, int id) {
    // For exported clients, this is the client's transport address in the
    // server's single wg0 network. The server itself remains wg0=172.31.0.1.
    return "172.31.0." + std::to_string(id) + "/24";
}

static std::string peeraddr(const std::string&, int) {
    // Client bundles must route the server gateway and server call identity.
    // Imported-server bundles must route the remote server gateway/call target.
    return "172.31.0.1/32, 172.29.1.1/32";
}

static int listen_port(const std::string& r, int id) {
    // Server role has exactly one shared default-namespace wg0 listener.
    // Imported-server slots may still use per-slot wgX ports.
    return r == "client" ? 51820 : 51820 + id;
}

static int gen(const std::string& r, int id) {
    std::string d = dir(r, id);
    fs::create_directories(d);
    permissions(d, 0700);
    if (r == "client") {
        ensure_server_wg0_key();
    }
    if (!fs::exists(d + "/private.key") && run("wg genkey | tee " + shq(d + "/private.key") +
                                               " | wg pubkey > " + shq(d + "/public.key"))) {
        throw std::runtime_error("WireGuard key generation failed");
    }
    if (!fs::exists(d + "/preshared.key") && run("wg genpsk > " + shq(d + "/preshared.key"))) {
        throw std::runtime_error("WireGuard secret generation failed");
    }
    if (!fs::exists(d + "/node.id")) {
        w1(d + "/node.id", r + " " + std::to_string(id) + "\n", 0644);
    }
    permissions(d + "/private.key", 0600);
    permissions(d + "/preshared.key", 0600);
    permissions(d + "/public.key", 0644);
    std::string pub = read1(d + "/public.key"), psk = read1(d + "/preshared.key");
    if (pub.size() != 44 || psk.size() != 44 || read1(d + "/private.key").size() != 44) {
        throw std::runtime_error("invalid WireGuard key material");
    }
    fs::create_directories(fs::path(pconf(r, id)).parent_path());
    std::ostringstream f;
    f << "ROLE=" << r << "\nID=" << id << "\nPIVPN=0\nWG_OWNED=1\nWG_IF=wg" << id
      << "\nPORT=" << listen_port(r, id) << "\nTORPORT=" << (C.tundup_torport_base + id)
      << "\nLOCAL_ADDR=" << addr(r, id) << "\nPEER_ALLOWED_IP=" << peeraddr(r, id)
      << "\nPRIVATE_KEY=" << d << "/private.key\nPUBLIC_KEY=" << pub << "\nPRESHARED_KEY=" << d
      << "/preshared.key\nPRESHARED_KEY_VALUE=" << psk << "\n";
    if (r == "client") {
        f << "SERVER_PUBLIC_KEY=" << read1("/etc/voider/private/wg0.pub") << "\n";
    }
    w1(pconf(r, id), f.str());
    std::ostringstream wg;
    wg << "# generated by voider-peerctl; no PiVPN\n[Interface]\nPrivateKey = "
       << read1(d + "/private.key") << "\nAddress = " << addr(r, id)
       << "\nListenPort = " << listen_port(r, id)
       << "\n\n# Peer public key is learned from the imported voider bundle.\n# AllowedIPs = "
       << peeraddr(r, id) << "\n# PresharedKey = " << psk << "\n";
    w1(d + "/wg-native.conf", wg.str());
    std::cout << "PEER_CREATED role=" << r << " id=" << id << " pivpn=0 pub=" << pub << "\n";
    return 0;
}

static int show(const std::string& r, int id) {
    std::ifstream f(pconf(r, id));
    std::cout << f.rdbuf();
    return 0;
}

static int remove_peer(const std::string& r, int id) {
    return run("rm -rf " + shq(dir(r, id)) + " " + shq(pconf(r, id)));
}

int main(int ac, char** av) {
    umask(0077);
    try {
        C = cfg();
        if (ac < 4) {
            std::cerr << "usage: voider-peerctl create|show|remove ROLE ID\n";
            return 2;
        }
        std::string c = av[1], r = av[2];
        int id = atoi(av[3]);
        if (!valid(r, id)) {
            return 3;
        }
        if (c == "create") {
            return gen(r, id);
        }
        if (c == "show") {
            return show(r, id);
        }
        if (c == "remove") {
            return remove_peer(r, id);
        }
        return 2;
    } catch (const std::exception& e) {
        std::cerr << "PEER_ERROR " << e.what() << '\n';
        return 1;
    }
}
