static int selftest() {
    std::string secret = "pair-wireguard-preshared-key";
    std::string node = "00112233445566778899aabbccddeeff";
    std::string other = "ffeeddccbbaa99887766554433221100";
    std::string nonce = "0123456789abcdeffedcba9876543210";
    std::string sender, seen_nonce, responder;
    unsigned port = 0;
    std::string query = vtp::lan_query(secret, node, nonce);
    if (!vtp::verify_lan_query(query, secret, sender, seen_nonce) || sender != node ||
        seen_nonce != nonce) {
        return 1;
    }
    if (vtp::verify_lan_query(query, "wrong", sender, seen_nonce)) {
        return 2;
    }
    std::string answer = vtp::lan_answer(secret, node, nonce, other, 51820);
    if (!vtp::verify_lan_answer(answer, secret, node, nonce, responder, port) ||
        responder != other || port != 51820) {
        return 3;
    }
    if (vtp::verify_lan_answer(answer, secret, other, nonce, responder, port)) {
        return 4;
    }
    if (vtp::verify_lan_answer(vtp::lan_answer(secret, node, nonce, node, 51820), secret, node,
                               nonce, responder, port)) {
        return 5;
    }
    answer.back() = answer.back() == '0' ? '1' : '0';
    if (vtp::verify_lan_answer(answer, secret, node, nonce, responder, port)) {
        return 6;
    }
    if (query.find(secret) != std::string::npos || answer.find(secret) != std::string::npos ||
        query.find("USB_FP") != std::string::npos || answer.find("USB_FP") != std::string::npos) {
        return 7;
    }
    std::string order = "lan";
    for (Method method : REMOTE_ORDER) {
        order += ',' + method_name(method);
    }
    if (order != "lan,direct4,direct6,holepunch4,holepunch6,tor") {
        return 8;
    }
    if (!local_ntp_ready("Reference ID    : 53899587 (ntp3.duocast.net)\n"
                         "System time     : 28.000000000 seconds fast of NTP time\n"
                         "Leap status     : Normal\n")) {
        return 9;
    }
    if (local_ntp_ready("Reference ID    : 00000000 ()\n"
                        "Leap status     : Normal\n")) {
        return 10;
    }
    if (local_ntp_ready("Reference ID    : 53899587 (ntp3.duocast.net)\n"
                        "Leap status     : Not synchronised\n")) {
        return 11;
    }
    if (local_ntp_ready("Leap status     : Normal\n")) {
        return 12;
    }
    TorBootstrap tor;
    std::istringstream notices("[notice] Bootstrapped 100% (done): Done\n");
    tor.read(notices);
    if (tor.percent != -1) {
        return 24;
    }
    std::istringstream restart(
        "voider-tor pid=123\n[notice] Bootstrapped 100% (done): Done\nvoider-tor pid=124\n");
    tor.read(restart);
    if (tor.pid != 124 || tor.percent != -1) {
        return 25;
    }
    std::istringstream starting(
        "Jan 01 [notice] Bootstrapped 45% (loading)\n[notice] Bootstrapped 101%\n");
    tor.read(starting);
    if (tor.percent != 45) {
        return 26;
    }
    std::istringstream ready("[notice] Bootstrapped 100% (done): Done\n");
    tor.read(ready);
    if (tor.percent != 100) {
        return 27;
    }
    int failures = 0;
    if (health_lost(failures, true) || failures != 0) {
        return 13;
    }
    if (health_lost(failures, false) || failures != 1) {
        return 14;
    }
    if (health_lost(failures, false) || failures != 2) {
        return 15;
    }
    if (!health_lost(failures, false) || failures != 3) {
        return 16;
    }
    if (health_lost(failures, true) || failures != 0) {
        return 17;
    }
    paths = path_mask(vta::all());
    if (!available(Method::Lan4) || !available(Method::Direct6) || !available(Method::Tor)) {
        return 18;
    }
    paths = path_mask("hp4,tor");
    if (available(Method::Lan4) || !available(Method::Hole4) || !available(Method::Tor)) {
        return 19;
    }
    Peer sticky;
    sticky.phase = Phase::Up;
    sticky.selected = Method::Hole4;
    if (!available(sticky.selected)) {
        return 20;
    }
    paths = path_mask("tor");
    if (available(sticky.selected) || !available(Method::Tor)) {
        return 21;
    }
    if (vta::canonical("tor,hp4") != "hp4,tor" || vta::valid("") || vta::valid("tor,tor") ||
        !vta::canonical("typo").empty()) {
        return 22;
    }
    if (endpoint_family("23.254.230.83:51822") != AF_INET ||
        endpoint_family("[2a0d:7c40:3000:124::171]:51822") != AF_INET6 ||
        endpoint_family("[fe80::ba27:ebff:feb1:3517%2]:51820") != AF_INET6 ||
        endpoint_family("[fe80::1%]:51820") != AF_UNSPEC ||
        endpoint_family("(none)") != AF_UNSPEC ||
        method_family(Method::Direct6) == endpoint_family("23.254.230.83:51822")) {
        return 23;
    }
    std::cout << "LAN_DISCOVERY_SELFTEST_OK order=lan,direct,holepunch,tor available=7\n";
    return 0;
}
