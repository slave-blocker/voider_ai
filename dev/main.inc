static int selftest() {
    std::string path = "/tmp/voider-main-selftest-" + std::to_string((long)getpid());
    std::string expected(64, 'a');
    std::ofstream(path) << "mount diagnostic line\n" << expected << "\n";
    bool ok = fingerprint_result(path) == expected;
    std::string config = path + ".conf";
    std::ofstream(config) << "TRANSPORTS_AVAILABLE=" << vta::all() << "\n";
    bool persisted = vu::replace_config_value(config, "TRANSPORTS_AVAILABLE", "hp4,tor") &&
                     cfg(config.c_str()).transports_available == "hp4,tor";
    std::ofstream(config, std::ios::trunc) << "TRANSPORTS_AVAILABLE=typo\n";
    Cfg invalid = cfg(config.c_str());
    fs::path peers = path + ".peers";
    C.pc = (peers / "clients.d").string();
    C.ps = (peers / "servers.d").string();
    C.usb_fp_dir = (peers / "fingerprints").string();
    fs::create_directories(C.pc);
    fs::create_directories(C.ps);
    std::ofstream(C.pc + "/2.conf") << "ROLE=client\nID=2\n";
    std::ofstream(C.pc + "/3.conf") << "ROLE=client\nID=3\n";
    std::ofstream(C.ps + "/2.conf") << "ROLE=server\nID=2\nREMOTE_CERT_INDEX=9\n";
    auto contacts = vc::contacts(C);
    bool multiple = free_slot("client") == 4 && free_slot("server") == 3 && contacts.size() == 3 &&
                    contacts[0].name == "CLIENT 1" && contacts[1].name == "CLIENT 2" &&
                    contacts[2].name == "SERVER 1";
    std::ofstream(C.ps + "/10.conf") << "ROLE=server\nID=10\n";
    std::ofstream(C.pc + "/254.conf") << "ROLE=client\nID=254\n";
    std::ofstream(C.pc + "/10.conf") << "ROLE=client\nID=10\n";
    auto ordered = vc::contacts(C);
    bool stable = ordered.size() == 6 && ordered[0].slot == 2 && ordered[1].slot == 3 &&
                  ordered[2].slot == 10 && ordered[3].slot == 254 && ordered[4].role == "server" &&
                  ordered[4].slot == 2 && ordered[5].slot == 10;
    fs::remove(path);
    fs::remove(config);
    fs::remove_all(peers);
    int failures = (!ok) + (!persisted) + (!vta::valid("hp4,tor")) + vta::valid("") +
                   invalid.config_valid + (!invalid.transports_available.empty()) + (!multiple) +
                   (!stable);
    std::cout << "MAIN_TEST cases=8 fails=" << failures << "\n";
    return failures ? 1 : 0;
}
