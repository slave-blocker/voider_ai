#pragma once
#include "voider_util.hpp"
#include "voider_addresses.h"

// One transaction per network namespace. Only Voider-owned objects are touched.
inline int nft(const std::string& rules, const std::string& ns = "") {
    return vu::run("printf '%s\\n' " + vu::shq(rules) + " | timeout 10 " +
                       (ns.empty() ? "" : "ip netns exec " + ns + " ") + "nft -f -",
                   false);
}

inline bool network_config(const Cfg& c) {
    // Fixed appliance wiring must agree with the static firewall and OpenRC.
    return c.config_valid && c.phone_if == "eth1" && c.wan_if == "eth0" &&
           c.client_ifs == "wg+,tcs+" && c.server_br_prefix == "br" &&
           c.tor_netns_socks_ip == "172.30.255.1" && c.tor_netns_socks_if == "voider-socks0" &&
           c.tor_netns_socks_port == 19050 && c.fake_seed == VOIDER_SEED && c.fake_width == 10 &&
           c.fake_host_base == 10 && c.fake_client_base3 == 40 && c.fake_server_base3 == 10 &&
           c.sip == 5060 && c.qc == CLIENT_QUEUE && c.qp == PHONE_QUEUE && !c.bypass;
}
