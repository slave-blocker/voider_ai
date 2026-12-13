static int selftest() {
    Record offer;
    offer.fields = {{"AVAILABLE", vta::all()},
                    {"CERT_SLOT", "7"},
                    {"TYPE", "OFFER"},
                    {"V", "2"},
                    {"XID", "00112233445566778899aabbccddeeff"}};
    Record parsed = vtp::parse_record(vtp::serialize(offer));
    Record answer = offer;
    answer.fields["TYPE"] = "ANSWER";
    answer.fields["OFFER_HASH"] = vtp::sha256(vtp::serialize(offer));
    answer.fields["PLAN"] = "direct4,direct6,hp4,hp6,tor";
    if (!parsed.ok() || !vtp::correlated(offer, answer)) {
        return 1;
    }
    answer.fields["XID"] = "ffeeddccbbaa99887766554433221100";
    if (vtp::correlated(offer, answer)) {
        return 2;
    }
    answer.fields["XID"] = offer.get("XID");
    answer.fields["OFFER_HASH"] = std::string(64, '0');
    if (vtp::correlated(offer, answer)) {
        return 3;
    }
    if (vtp::parse_record(vtp::serialize(offer) + " XID=00112233445566778899aabbccddeeff").ok()) {
        return 4;
    }
    if (vtp::parse_record("CAP2 V=2 TYPE=ANSWER XID=bad CERT_SLOT=7 OFFER_HASH=bad").ok()) {
        return 5;
    }
    if (vtp::parse_record(vtp::serialize(offer) + " PUB4=1.2.3.4;command").ok()) {
        return 6;
    }
    Record signed_offer = offer;
    signed_offer.fields["AUTH"] = record_mac(signed_offer, "test-pair-secret");
    if (!authenticate(signed_offer, "test-pair-secret") ||
        authenticate(signed_offer, "other-secret")) {
        return 7;
    }
    Record local = offer;
    if (plan(offer, local) != "direct4,direct6,hp4,hp6,tor") {
        return 8;
    }
    local.fields["AVAILABLE"] = "tor";
    if (plan(offer, local) != "tor") {
        return 9;
    }
    offer.fields["AVAILABLE"] = "lan4";
    if (!plan(offer, local).empty()) {
        return 10;
    }
    offer.fields["AVAILABLE"] = vta::all();
    // Full ANSWER with maximum-width normal endpoints and identifiers must
    // fit the tightened record cap, including its on-disk newline.
    Record maximum = offer;
    maximum.fields.insert({{"AEAD", "none"},
                           {"AUTH", std::string(64, 'a')},
                           {"HP4_PORT", "65535"},
                           {"HP6_PORT", "65535"},
                           {"MAILBOX_USER", "vmc254"},
                           {"PUB4", "255.255.255.255"},
                           {"PUB6", "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255"},
                           {"SCHED", "dup"},
                           {"SERVER_PUBLIC_KEY", std::string(43, 'A') + '='},
                           {"SFTP_ONION", std::string(56, 'a') + ".onion"},
                           {"TUNMODE", "fp-only"},
                           {"TUNPORT", "65535"},
                           {"TUN_ONION", std::string(56, 'a') + ".onion"},
                           {"WG4", "65535"},
                           {"WG6", "65535"},
                           {"OFFER_HASH", std::string(64, 'b')},
                           {"PLAN", "direct4,direct6,hp4,hp6,tor"}});
    maximum.fields["TYPE"] = "ANSWER";
    maximum.fields["CERT_SLOT"] = "254";
    size_t maximum_bytes = vtp::serialize(maximum).size() + 1;
    if (maximum_bytes > 1024 || !vtp::parse_record(vtp::serialize(maximum)).ok()) {
        return 21;
    }
    std::string saved = C.ps;
    fs::path directory = fs::path("/tmp") / ("voider-cap2-selftest-" + std::to_string(getpid()));
    fs::create_directories(directory);
    C.ps = directory.string();
    std::ofstream(directory / "pair.psk") << "fixture-pair-secret\n";
    std::ofstream(directory / "42.conf")
        << "REMOTE_CERT_INDEX=77\nLOCAL_ADDR=172.31.0.66/24\nPRESHARED_KEY="
        << (directory / "pair.psk").string() << "\nTUNMODE=secure\nAEAD=AES-256-GCM\n";
    Record imported = local_record("OFFER", "server", 42, "00112233445566778899aabbccddeeff");
    sign(imported, "server", 42);
    bool slot_ok = PeerConfig(C, "server", 42).certificate_slot("server", 42) == 77 &&
                   imported.get("CERT_SLOT") == "77" && imported.get("TUNMODE") == "fp-only" &&
                   imported.get("AEAD") == "none" && imported.get("AVAILABLE") == vta::all() &&
                   !imported.fields.count("ALLOW") && !imported.fields.count("DIRECT4") &&
                   !imported.fields.count("DIRECT6") && !imported.fields.count("HP4") &&
                   !imported.fields.count("HP6") && !imported.fields.count("TOR") &&
                   authenticate(imported, "fixture-pair-secret");
    C.ps = saved;
    fs::remove_all(directory);
    if (!slot_ok) {
        return 11;
    }
    if (imported.fields.count("LAN4") || imported.fields.count("LAN6") ||
        imported.fields.count("TS") || imported.fields.count("PREFRUN_AT")) {
        return 12;
    }
    Record previous = offer;
    if (!already_consumed(offer, previous)) {
        return 13;
    }
    previous.fields["XID"] = "ffeeddccbbaa99887766554433221100";
    if (already_consumed(offer, previous)) {
        return 14;
    }
    Record good_answer = offer;
    good_answer.fields["TYPE"] = "ANSWER";
    good_answer.fields["OFFER_HASH"] = vtp::sha256(vtp::serialize(offer));
    good_answer.fields["PLAN"] = "tor";
    Record ready;
    ready.fields = {{"ANSWER_HASH", vtp::sha256(vtp::serialize(good_answer))},
                    {"CERT_SLOT", offer.get("CERT_SLOT")},
                    {"OFFER_HASH", vtp::sha256(vtp::serialize(offer))},
                    {"TYPE", "READY"},
                    {"V", "2"},
                    {"XID", offer.get("XID")}};
    ready = vtp::parse_record(vtp::serialize(ready));
    if (!vtp::acknowledged(offer, good_answer, ready)) {
        return 15;
    }
    ready.fields["ANSWER_HASH"] = std::string(64, '0');
    if (vtp::acknowledged(offer, good_answer, ready)) {
        return 16;
    }

    std::string saved_base = C.sftp_base;
    int saved_max = C.mailbox_max_pending, saved_bytes = C.mailbox_record_bytes;
    fs::path boxes = fs::path("/tmp") / ("voider-cap2-mailbox-" + std::to_string(getpid()));
    fs::remove_all(boxes);
    C.sftp_base = boxes.string();
    C.mailbox_max_pending = 1;
    C.mailbox_record_bytes = 1024;
    for (int slot : {7, 8}) {
        fs::create_directories(vmb::root(C, "client", slot) / "in");
        fs::create_directories(vmb::root(C, "client", slot) / "out");
    }
    auto put_offer = [&](int slot, const std::string& xid) {
        Record value = offer;
        value.fields["CERT_SLOT"] = std::to_string(slot);
        value.fields["XID"] = xid;
        std::ofstream(mailbox("client", "offer", slot, xid)) << vtp::serialize(value) << '\n';
    };
    std::string xid7 = "11112222333344445555666677778888",
                xid8 = "88887777666655554444333322221111";
    put_offer(7, xid7);
    put_offer(8, xid8);
    fs::path fresh_upload = vmb::root(C, "client", 7) /
                            "in/.11111111111111111111111111111111.offer.0123456789abcdef.tmp";
    std::ofstream(fresh_upload).close();
    auto only7 = pending_offers("client", 7);
    if (only7.size() != 1 || only7[0] != xid7 || !fs::exists(mailbox("client", "offer", 8, xid8)) ||
        !fs::exists(fresh_upload)) {
        return 17;
    }
    fs::remove(fresh_upload);
    fs::path traversal = vmb::root(C, "client", 7) / "in/bad.offer";
    fs::create_symlink(mailbox("client", "offer", 8, xid8), traversal);
    pending_offers("client", 7);
    if (fs::exists(traversal)) {
        return 18;
    }
    put_offer(7, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    put_offer(7, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    fs::last_write_time(mailbox("client", "offer", 7, xid7),
                        fs::file_time_type::clock::now() - std::chrono::seconds(3));
    fs::last_write_time(mailbox("client", "offer", 7, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                        fs::file_time_type::clock::now() - std::chrono::seconds(2));
    Record stale_answer = offer;
    stale_answer.fields["TYPE"] = "ANSWER";
    stale_answer.fields["OFFER_HASH"] = std::string(64, 'a');
    stale_answer.fields["PLAN"] = "tor";
    stale_answer.fields["XID"] = xid7;
    std::ofstream(mailbox("client", "answer", 7, xid7)) << vtp::serialize(stale_answer) << '\n';
    auto newest = pending_offers("client", 7);
    if (newest.size() != 1 || newest.front() != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" ||
        fs::exists(mailbox("client", "answer", 7, xid7))) {
        return 19;
    }
    // Two interrupted uploads can overlap the next atomic upload. Preserve
    // exactly the allowance and remove further temporaries on the sweep.
    for (char ch : {'d', 'e', 'f'}) {
        fs::path path = vmb::root(C, "client", 7) / "in" /
                        ("." + std::string(32, ch) + ".offer.0123456789abcdef.tmp");
        std::ofstream(path).close();
        fs::last_write_time(path,
                            fs::file_time_type::clock::now() - std::chrono::seconds('g' - ch));
    }
    pending_offers("client", 7);
    int temporaries = 0;
    for (const auto& entry : fs::directory_iterator(vmb::root(C, "client", 7) / "in")) {
        if (temporary_name(entry.path().filename().string())) {
            temporaries++;
        }
    }
    if (temporaries != 2 ||
        fs::exists(vmb::root(C, "client", 7) / "in" /
                   ("." + std::string(32, 'd') + ".offer.0123456789abcdef.tmp")) ||
        !fs::exists(vmb::root(C, "client", 7) / "in" /
                    ("." + std::string(32, 'f') + ".offer.0123456789abcdef.tmp"))) {
        return 22;
    }
    // A valid ANSWER without its OFFER must not accumulate in root-owned out.
    stale_answer.fields["XID"] = std::string(32, 'c');
    std::ofstream(mailbox("client", "answer", 7, std::string(32, 'c')))
        << vtp::serialize(stale_answer) << '\n';
    pending_offers("client", 7);
    if (fs::exists(mailbox("client", "answer", 7, std::string(32, 'c')))) {
        return 23;
    }
    fs::path edge = vmb::root(C, "client", 7) / "out/boundary";
    if (!write_mailbox(edge, std::string(1023, 'x')) || fs::file_size(edge) != 1024 ||
        write_mailbox(edge, std::string(1024, 'x')) || fs::file_size(edge) != 1024) {
        return 24;
    }
    fs::path oversized = vmb::root(C, "client", 7) / "in/cccccccccccccccccccccccccccccccc.offer";
    std::ofstream(oversized) << std::string(1025, 'x');
    pending_offers("client", 7);
    if (fs::exists(oversized)) {
        return 20;
    }
    C.sftp_base = saved_base;
    C.mailbox_max_pending = saved_max;
    C.mailbox_record_bytes = saved_bytes;
    fs::remove_all(boxes);
    std::cout << "CAP2_SELFTEST_OK mailbox-isolation=2 pending-bound=1 maximum-answer-bytes="
              << maximum_bytes << "\n";
    return 0;
}
