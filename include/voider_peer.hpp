#pragma once
#include "voider_mailbox.hpp"
#include <arpa/inet.h>
#include <map>

inline std::string peer_path(const Cfg& c, const std::string& role, int id) {
    return (role == "client" ? c.pc : c.ps) + "/" + std::to_string(id) + ".conf";
}

// One snapshot per operation. Pair files use first-match semantics, including
// empty values. Keep the local namespace number separate from the remote slot.
class PeerConfig {
    std::map<std::string, std::string> values;

public:
    PeerConfig() = default;

    PeerConfig(const Cfg& c, const std::string& role, int id) {
        std::ifstream input(peer_path(c, role, id));
        std::string line;
        while (std::getline(input, line)) {
            auto at = line.find('=');
            if (at != std::string::npos) {
                values.emplace(trim(line.substr(0, at)), trim(line.substr(at + 1)));
            }
        }
        if (input.bad()) {
            values.clear();
        }
    }

    std::string get(const std::string& key, const std::string& fallback = "") const {
        auto i = values.find(key);
        return i == values.end() || i->second.empty() ? fallback : i->second;
    }

    int address_slot(int fallback) const {
        auto ip = get("LOCAL_ADDR", get("ADDRESS"));
        if (ip.empty()) {
            return fallback;
        }
        ip = ip.substr(0, ip.find('/'));
        in_addr addr{};
        if (ip.find('\0') != std::string::npos || inet_pton(AF_INET, ip.c_str(), &addr) != 1) {
            return 0;
        }
        auto host = ntohl(addr.s_addr);
        return (host >> 8) == 0xac1f00 && vmb::slot_ok(host & 255) ? host & 255 : 0;
    }

    int certificate_slot(const std::string& role, int id) const {
        if (role == "client") {
            return id;
        }
        int saved = toi(get("REMOTE_CERT_INDEX"), 0);
        if (vmb::slot_ok(saved)) {
            return saved;
        }
        int slot = address_slot(id);
        return slot ? slot : id;
    }

    unsigned wg_port(const std::string& role, int id) const {
        if (role == "client") {
            return 51820;
        }
        int port = toi(get("PORT"), 0);
        return port >= 1024 && port <= 65535 ? port : 51820 + id;
    }

    std::string secret_path(const Cfg& c, const std::string& role, int id) const {
        return get("PRESHARED_KEY",
                   c.mat + "/" + role + "/" + std::to_string(id) + "/preshared.key");
    }
};
