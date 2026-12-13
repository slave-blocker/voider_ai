static int selftest() {
    Cfg c;
    c.mailbox_record_bytes = 512;
    fs::path root = fs::path("/tmp") / ("voider-sync-selftest-" + std::to_string(getpid()));
    fs::remove_all(root);
    fs::create_directories(root);
    std::string xid = "00112233445566778899aabbccddeeff";
    vtp::Record answer;
    answer.fields = {{"AVAILABLE", vta::all()},
                     {"CERT_SLOT", "7"},
                     {"OFFER_HASH", std::string(64, 'a')},
                     {"PLAN", "hp4,tor"},
                     {"TYPE", "ANSWER"},
                     {"V", "2"},
                     {"XID", xid}};
    fs::path path = root / "answer";
    std::ofstream(path) << vtp::serialize(answer) << '\n';
    int failures = 0;
    if (!validated_record(c, path, "answer", xid, 7)) {
        failures++;
    }
    if (validated_record(c, path, "offer", xid, 7)) {
        failures++;
    }
    if (validated_record(c, path, "answer", xid, 8)) {
        failures++;
    }
    fs::path other = root / "other";
    fs::create_hard_link(path, other);
    if (validated_record(c, path, "answer", xid, 7)) {
        failures++;
    }
    fs::remove(other);
    fs::path link = root / "link";
    fs::create_symlink(path, link);
    if (validated_record(c, link, "answer", xid, 7)) {
        failures++;
    }
    if (validated_record(c, path, "answer", std::string(32, 'f'), 7)) {
        failures++;
    }
    std::ofstream(path, std::ios::trunc).close();
    if (vmb::valid_file(c, path, vmb::FileState::Complete)) {
        failures++;
    }
    if (!vmb::valid_file(c, path, vmb::FileState::Uploading)) {
        failures++;
    }
    std::ofstream(path, std::ios::trunc) << std::string(513, 'x');
    if (validated_record(c, path, "answer", xid, 7)) {
        failures++;
    }
    if (vmb::user("client", 7) != "vmc007" || vmb::user("server", 7) != "vms007" ||
        vmb::root(c, "client", 7) == vmb::root(c, "server", 7) ||
        vmb::root(c, "client", 7) == vmb::root(c, "client", 8) || !vmb::xid(xid) ||
        vmb::xid("../bad")) {
        failures++;
    }
    fs::remove_all(root);
    std::cout << "SYNC_TEST cases=12 fails=" << failures << "\n";
    return failures ? 1 : 0;
}
