// voider-wan: router-side DHCP and recovery monitor.
//
// Alpine can handle DHCP, but the appliance should recover by itself after a
// long cable unplug. This helper owns WAN_IF readiness for voider: carrier,
// udhcpc PID, IPv4 lease, default route, basic reachability, and public-IP
// refresh after recovery.

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include "voider_wan_ipv6.hpp"
#include <string>
#include <sstream>
#include <thread>
#include <unistd.h>
#include "voider_util.hpp"
#include "voider_runtime.hpp"

static Cfg C;
static const std::string ipv6_cache = "/run/voider/ipv6.status";
static const std::string public_refresh = "/run/voider/public-ip.refresh";

static bool stale(const std::string& path, int seconds) {
    std::error_code error;
    auto changed = std::filesystem::last_write_time(path, error);
    return error ||
           std::filesystem::file_time_type::clock::now() - changed > std::chrono::seconds(seconds);
}

static void ensure_ipv6_router_ra() {
    // Linux ignores Router Advertisements when forwarding is enabled unless
    // the receiving router-facing interface uses accept_ra=2.  IPv6 is only
    // an outer WireGuard underlay; the phone and call plane remain IPv4.
    vu::write1("/proc/sys/net/ipv6/conf/all/forwarding", "1");
    vu::write1("/proc/sys/net/ipv6/conf/" + C.wan_if + "/accept_ra", "2");
}

static bool carrier() {
    return vu::read1("/sys/class/net/" + C.wan_if + "/carrier") == "1";
}

static std::string default_route() {
    return vu::cap("ip route show default dev " + vu::shq(C.wan_if) + " 2>/dev/null");
}

static std::string route_gateway(const std::string& route) {
    auto via = route.find(" via ");
    if (via == std::string::npos) {
        return "";
    }
    via += 5;
    auto end = route.find_first_of(" \t\r\n", via);
    return route.substr(via, end - via);
}

static bool gateway_reachable(const std::string& route) {
    auto gw = route_gateway(route.substr(0, route.find('\n')));
    if (gw.empty()) {
        return !route.empty();
    }
    vu::run("ping -I " + vu::shq(C.wan_if) + " -c1 -W1 " + vu::shq(gw) +
            " >/dev/null 2>&1 || true");
    return std::system(("ip neigh show to " + vu::shq(gw) + " dev " + vu::shq(C.wan_if) +
                        " | grep -Eq 'lladdr .*(REACHABLE|STALE|DELAY|PROBE|PERMANENT)'")
                           .c_str()) == 0;
}

static std::string ip4() {
    for (const auto& ip : vwan6::assigned(C.wan_if, AF_INET)) {
        if (ip.rfind("169.254.", 0) != 0 && ip.rfind("127.", 0) != 0) {
            return ip;
        }
    }
    return "";
}

static bool probe(const std::string& command) {
    return vu::run(command + " >/dev/null 2>&1", false) == 0;
}

static bool redirect6_test() {
    int port = C.hp_port_max > 1024 && C.hp_port_max < 65534 ? C.hp_port_max + 1 : 61000;
    std::string rule = " PREROUTING -i " + vu::shq(C.wan_if) + " -p udp --dport " +
                       std::to_string(port) +
                       " -m comment --comment VOIDER-IPV6-READY-TEST -j REDIRECT --to-ports 51820";
    // Remove stale probes, but never spin on a failed delete.
    const std::string tool = "ip6tables -w 3 -t nat ";
    while (probe(tool + "-C" + rule)) {
        if (!probe(tool + "-D" + rule)) {
            return false;
        }
    }
    return probe(tool + "-A" + rule) && probe(tool + "-D" + rule);
}

static std::string ipv6_status(bool shared) {
    std::string addr, lan;
    for (const auto& ip : vwan6::assigned(C.wan_if)) {
        if (addr.empty() && vwan6::global(ip)) {
            addr = ip;
        }
        if (lan.empty() &&
            (vwan6::global(ip) || ip.rfind("fc", 0) == 0 || ip.rfind("fd", 0) == 0)) {
            lan = ip;
        }
    }
    bool route = vwan6::default_route(C.wan_if);
    bool ping = probe("ping -6 -I " + vu::shq(C.wan_if) + " -c1 -W2 2606:4700:4700::1111");
    bool nat = probe("ip6tables -w 3 -t nat -L PREROUTING");
    bool redirect = !shared || redirect6_test();
    bool ready = !addr.empty() && route && ping && nat;
    std::ostringstream out;
    out << "READY=" << ready << "\nDIRECT6=" << ready << "\nHP6=" << (ready && redirect)
        << "\nPUB6=" << (ready ? addr : "") << "\nWAN6=" << addr << "\nLAN6=" << lan
        << "\nADDR6=" << (addr.empty() ? "missing" : "ok")
        << "\nROUTE6=" << (route ? "ok" : "missing") << "\nPING6=" << (ping ? "ok" : "bad")
        << "\nIP6TABLES_NAT=" << (nat ? "ok" : "bad") << "\nREDIRECT6="
        << (!shared    ? "skip"
            : redirect ? "ok"
                       : "bad")
        << "\nMODE=outer-ipv6-inner-ipv4\n";
    return out.str();
}

static bool netok() {
    return std::system(("ping -I " + vu::shq(C.wan_if) + " -c1 -W1 " + vu::shq(C.wan_check_host) +
                        " >/dev/null 2>&1")
                           .c_str()) == 0;
}

static pid_t dhcp_pid() {
    auto text = vu::read1(C.wan_dhcp_pid);
    int pid = toi(text, 0);
    if (pid <= 1 || text != std::to_string(pid) || kill(pid, 0)) {
        return 0;
    }
    auto args = vu::read_file("/proc/" + text + "/cmdline");
    if (args.empty()) {
        return 0;
    }
    std::istringstream input(args);
    std::string arg;
    if (!std::getline(input, arg, '\0')) {
        return 0;
    }
    if (std::filesystem::path(arg).filename() == "busybox") {
        std::getline(input, arg, '\0');
    }
    if (std::filesystem::path(arg).filename() != "udhcpc") {
        return 0;
    }
    while (std::getline(input, arg, '\0')) {
        if (arg == "-i" && std::getline(input, arg, '\0')) {
            return arg == C.wan_if ? pid : 0;
        }
    }
    return 0;
}

static bool address_changed(const std::string& previous, const std::string& current) {
    return !previous.empty() && !current.empty() && previous != current;
}

static bool record_address(const std::string& current) {
    if (current.empty()) {
        return false;
    }
    std::string path = C.wan_status + ".ip";
    std::string previous = vu::read1(path);
    if (previous == current) {
        return false;
    }
    vu::write1(path, current);
    bool changed = address_changed(previous, current);
    if (changed) {
        std::error_code error;
        std::filesystem::remove(C.pubip_file, error);
        error.clear();
        std::filesystem::remove(C.pubip_runtime, error);
        error.clear();
        std::filesystem::remove(ipv6_cache, error);
    }
    return changed;
}

// A lookup returns one short address. Reject truncation and failed downloads,
// even when their first bytes look like a valid address.
static std::string lookup(const std::string& url) {
    std::string command = "exec wget -q -T " + std::to_string(C.pubip_timeout) + " -O - -- " +
                          vu::shq(url) + " 2>/dev/null";
    FILE* pipe = popen(command.c_str(), "r");
    if (!pipe) {
        return "";
    }
    char data[64];
    size_t n = fread(data, 1, sizeof data, pipe);
    bool complete = feof(pipe) && !ferror(pipe) && n < sizeof data;
    if (vu::exit_status(pclose(pipe)) || !complete) {
        return "";
    }
    return trim(std::string(data, n));
}

static bool public_ip(std::ostream& log, std::ostream& result) {
    std::map<std::string, int> votes;
    std::string best;
    for (const auto& url : csv(C.pubip_services)) {
        auto ip = lookup(url);
        if (!vu::ipv4(ip)) {
            log << "public-ip-fail " << url << '\n';
            continue;
        }
        log << "public-ip-ok " << url << ' ' << ip << '\n';
        if (best.empty()) {
            best = ip;
        }
        if (++votes[ip] >= 2) {
            best = ip;
            break;
        }
    }
    if (best.empty()) {
        best = vu::read1(C.pubip_file);
    }
    if (!vu::ipv4(best)) {
        log << "ERROR no valid public ip\n";
        return false;
    }
    if (!vr::publish(C.pubip_file, best + "\n")) {
        return false;
    }
    if (C.pubip_runtime != C.pubip_file && !vr::publish(C.pubip_runtime, best + "\n")) {
        return false;
    }
    result << best << '\n';
    return true;
}

static void refresh_public_ip(bool changed) {
    if (!changed && vu::exists_nonempty(C.pubip_file) && !stale(public_refresh, 900)) {
        return;
    }
    vu::write1(public_refresh, "attempted");
    std::ofstream log("/run/voider/last-publicip");
    public_ip(log, log);
}

static std::string script() {
    for (auto p : {"/usr/share/udhcpc/default.script", "/etc/udhcpc/default.script",
                   "/lib/udhcpc/default.script"}) {
        if (access(p, X_OK) == 0) {
            return p;
        }
    }
    return "/usr/share/udhcpc/default.script";
}

static void write_status(std::string state) {
    if (stale(ipv6_cache, 60)) {
        vr::publish(ipv6_cache, ipv6_status(true));
    }
    auto v6 = vu::fields(ipv6_cache);
    bool online = netok();
    if (state == "connected") {
        state = online ? "ready" : "route-only";
    }
    vr::publish(C.wan_status,
                vr::stamp() + "STATE " + state + "\nCARRIER " + (carrier() ? "up" : "down") +
                    "\nIP4 " + ip4() + "\nROUTE " + (default_route().empty() ? "missing" : "ok") +
                    "\nNET " + (online ? "ok" : "bad") + "\nIP6 " + v6["PUB6"] + "\nROUTE6 " +
                    v6["ROUTE6"] + "\nNET6 " + v6["PING6"] + "\nIPV6_READY " + v6["READY"] +
                    "\nHP6_REDIRECT " + v6["REDIRECT6"] + "\nPID " + vu::read1(C.wan_dhcp_pid));
}

static int start() {
    std::filesystem::create_directories("/run/voider");
    ensure_ipv6_router_ra();
    if (!C.wan_dhcp_enabled) {
        write_status("disabled");
        return 0;
    }
    vu::run("ip link set " + vu::shq(C.wan_if) + " up");
    if (dhcp_pid()) {
        write_status("running");
        return 0;
    }
    std::filesystem::remove(C.wan_dhcp_pid);
    int rc = vu::run("udhcpc -b -i " + vu::shq(C.wan_if) + " -p " + vu::shq(C.wan_dhcp_pid) +
                     " -s " + vu::shq(script()) + " -t 5 -T 3 -A 3");
    std::this_thread::sleep_for(std::chrono::seconds(2));
    write_status((!ip4().empty() && !default_route().empty()) ? "ready" : "starting");
    return rc;
}

static int renew() {
    pid_t pid = dhcp_pid();
    if (!pid || kill(pid, SIGUSR1)) {
        return start();
    }
    std::this_thread::sleep_for(std::chrono::seconds(2));
    write_status((!ip4().empty() && !default_route().empty()) ? "ready" : "renewing");
    return 0;
}

static int replace_stale_lease() {
    if (pid_t pid = dhcp_pid()) {
        kill(pid, SIGTERM);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(250));
    std::filesystem::remove(C.wan_dhcp_pid);
    vu::run("ip -4 addr flush dev " + vu::shq(C.wan_if) + " scope global");
    vu::run("ip -4 route del default dev " + vu::shq(C.wan_if) + " 2>/dev/null || true");
    return start();
}

// Recovery is idempotent: safe to call after boot, after cable replug, or from the UI.
static int recover(bool prepare = true) {
    vr::Lock lock("/run/voider/wan-recovery.lock");
    if (!lock.held()) {
        return 0;
    }
    if (prepare) {
        ensure_ipv6_router_ra();
        if (vu::run("/usr/local/sbin/voider-tor-netns-socks start")) {
            return 11;
        }
    }
    if (!carrier()) {
        write_status("link-down");
        return 10;
    }
    auto route = default_route();
    if (!dhcp_pid() || ip4().empty() || route.empty()) {
        renew();
    } else if (!gateway_reachable(route)) {
        replace_stale_lease();
    }
    auto current = ip4();
    if (!current.empty() && !default_route().empty()) {
        refresh_public_ip(record_address(current));
        write_status("connected");
        return 0;
    }
    write_status("failed");
    return 11;
}

static int monitor() {
    vr::Lock owner("/run/voider/wan-monitor.lock");
    if (!owner.held()) {
        return 1;
    }
    ensure_ipv6_router_ra();
    while (true) {
        recover(false);
        std::this_thread::sleep_for(std::chrono::seconds(C.wan_monitor_sec));
    }
    return 0;
}

static int status() {
    write_status((!ip4().empty() && !default_route().empty())
                     ? "ready"
                     : (carrier() ? "degraded" : "link-down"));
    std::cout << std::ifstream(C.wan_status).rdbuf();
    return 0;
}
#ifdef VOIDER_DEVELOPMENT
#include "../dev/wan.inc"
#endif

int main(int ac, char** av) {
    C = cfg();
    std::string c = ac > 1 ? av[1] : "status";
    if (c == "--healthcheck") {
        return vr::fresh(C.wan_status, 90000) ? 0 : 1;
    }
#ifdef VOIDER_DEVELOPMENT
    if (c == "selftest") {
        return selftest();
    }
#endif
    if (c == "publicip") {
        return public_ip(std::cerr, std::cout) ? 0 : 1;
    }
    if (c == "ipv6-ready") {
        auto report = ipv6_status(ac < 3 || std::string(av[2]) != "server");
        std::cout << report;
        return report.rfind("READY=1", 0) == 0 ? 0 : 1;
    }
    if (c == "start" || c == "renew") {
        vr::Lock lock("/run/voider/wan-recovery.lock");
        return lock.held() ? (c == "start" ? start() : renew()) : 12;
    }
    if (c == "recover") {
        return recover();
    }
    if (c == "monitor") {
        return monitor();
    }
    if (c == "status") {
        return status();
    }
    std::cerr
        << "usage: voider-wan start|renew|recover|monitor|status|publicip|ipv6-ready [server]\n";
    return 2;
}
