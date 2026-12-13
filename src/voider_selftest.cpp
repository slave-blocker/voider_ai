// voider-selftest: non-destructive health checks.
//
// Hard invariants fail: fixed phone /30, four UI buttons, and BOOT/SYSTEM/STATE paths.
// Runtime dependencies and current state are warnings where the check may be
// run on a development machine instead of the final Alpine appliance.

#include <filesystem>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>
#include "voider_transport_allowlist.hpp"
#include "voider_util.hpp"

using vu::read_file;

namespace fs = std::filesystem;
static Cfg C;
static int fails = 0, warns = 0;

static void ok(const std::string& s) {
    std::cout << "OK   " << s << "\n";
}

static void warn(const std::string& s) {
    warns++;
    std::cout << "WARN " << s << "\n";
}

static void fail(const std::string& s) {
    fails++;
    std::cout << "FAIL " << s << "\n";
}

static void want(bool b, const std::string& s) {
    b ? ok(s) : fail(s);
}

static void soft(bool b, const std::string& s) {
    b ? ok(s) : warn(s);
}

static bool cmd(const std::string& c) {
    return std::system(("command -v " + c + " >/dev/null 2>&1").c_str()) == 0;
}

static int config() {
    want(C.config_valid, "configuration contains only known, valid settings");
    want(C.phone_ip == "172.16.19.85", "fixed phone IP 172.16.19.85");
    want(C.phone_gw == "172.16.19.86", "fixed voider phone gateway 172.16.19.86");
    want(C.dhcp_start == C.phone_ip && C.dhcp_end == C.phone_ip, "DHCP is one fixed lease");
    want(C.dhcp_enabled == 1, "factory-reset phone receives the fixed lease automatically");
    want(C.dhcp_cidr == 30 && C.dhcp_netmask == "255.255.255.252", "phone side is /30");
    want(C.ui_buttons == 4, "UI uses 4 physical buttons");
    want(C.boot_dev.size() && C.system_dev.size() && C.state_dev.size(),
         "BOOT/SYSTEM/STATE devices configured or AUTO");
    want(C.integrity_manifest.size(), "canonical integrity manifest path configured");
    want((C.admin_ssh_lan == 0 || C.admin_ssh_lan == 1) &&
             C.admin_auth_keys.rfind(C.cert + "/", 0) == 0,
         "management SSH has a fail-closed boolean switch and curated public key");
    want(!C.tor_dot_dir.empty() && !C.tor_dot_tmpfs_size.empty(),
         "Tor writable dot-state tmpfs path/size configured");
    want(C.state_allowlist.find(C.tor_hs_dir) != std::string::npos &&
             C.state_allowlist.find(C.tor_dot_dir) == std::string::npos &&
             C.state_allowlist.find(C.sftp_base) == std::string::npos &&
             C.runtime_allowlist.find(C.sftp_base) != std::string::npos,
         "STATE includes Tor identity while volatile Tor/SFTP runtime data stays in RAM");
    want(C.transports_available == vta::all() && vta::valid(C.transports_available),
         "fresh configuration makes all seven transports available in fixed priority order");
    want(C.mailbox_record_bytes == 1024 && C.mailbox_max_pending == 1 && C.mailbox_ttl_sec == 600,
         "CAP2 mailbox record count, size, and lifetime are bounded");
    return fails;
}

static int deps() {
    for (auto c : {"ip", "nft", "udhcpc", "udhcpd", "wg", "tor", "ssh-keygen", "openssl",
                   "iptables", "ip6tables", "conntrack", "nc"}) {
        soft(cmd(c), std::string("runtime command visible: ") + c);
    }
    soft(fs::exists("/sbin/openrc") || fs::exists("/sbin/rc-service"), "OpenRC visible");
    return fails;
}

static int runtime() {
    soft(fs::exists("/run/voider"), "/run/voider exists");
    soft(fs::exists(C.wan_status), "WAN status file exists");
    soft(fs::exists(C.phone_status), "phone status file exists");
    soft(fs::exists(C.integrity_manifest), "STATE integrity manifest exists now");
    soft(fs::exists(C.state_tar), "deterministic STATE archive exists now");
    soft(fs::exists("/run/voider/integrity.status"), "integrity status file exists");
    if (fs::exists("/run/voider/integrity.status")) {
        auto s = read_file("/run/voider/integrity.status");
        soft(s.find("STATE=calculating") != std::string::npos ||
                 s.find("STATE=match") != std::string::npos ||
                 s.find("STATE=failure") != std::string::npos,
             "integrity status file has a supported state");
    }
    if (fs::exists("/proc/sys/net/ipv6/conf/" + C.wan_if + "/accept_ra")) {
        soft(vu::read1("/proc/sys/net/ipv6/conf/" + C.wan_if + "/accept_ra") == "2",
             "WAN accepts IPv6 Router Advertisements while forwarding");
    }
    if (fs::exists("/sys/class/graphics/fb0/name")) {
        auto display = vu::cap("/usr/local/sbin/voider-ui --display-probe 2>/dev/null");
        auto name = vu::read1("/sys/class/graphics/fb0/name");
        bool physical =
            name.find("ili9340") != std::string::npos || name.find("PITFT") != std::string::npos;
        soft(physical ? display.find("DISPLAY_FOUND") == 0 : display == "DISPLAY_NONE",
             "display service probe matches attached physical panel");
    }
    return fails;
}
#ifdef VOIDER_DEVELOPMENT
#include "../dev/selftest.inc"
#endif

int main(int ac, char** av) {
    C = cfg();
    std::string mode = ac > 1 ? av[1] : "all";
#ifdef VOIDER_DEVELOPMENT
    bool source_tree = fs::exists("Makefile") && fs::exists("src/voider_selftest.cpp") &&
                       fs::exists("docs/NETNS_SIP_STATELESS_REWRITE.md");
#endif
    if (mode == "all") {
        config();
        deps();
        runtime();
#ifdef VOIDER_DEVELOPMENT
        if (source_tree) {
            build();
            appliance_model();
            tundup_model();
        } else {
            ok("source-model checks skipped on installed appliance");
        }
#endif
    } else if (mode == "config") {
        config();
    }
#ifdef VOIDER_DEVELOPMENT
    else if (mode == "build") {
        build();
    }
#endif
    else if (mode == "deps") {
        deps();
    } else if (mode == "runtime") {
        runtime();
    }
#ifdef VOIDER_DEVELOPMENT
    else if (mode == "appliance") {
        appliance_model();
    } else if (mode == "tundup") {
        tundup_model();
    }
#endif
    else {
        std::cerr << "usage: voider-selftest all|config|deps|runtime\n";
        return 2;
    }
    std::cout << "SUMMARY fails=" << fails << " warnings=" << warns << "\n";
    return fails ? 1 : 0;
}
