static int selftest() {
    fs::path work = fs::path("/tmp") / ("voider-sftp-selftest-" + std::to_string((long)getpid()));
    fs::remove_all(work);
    C.pc = (work / "peers/clients.d").string();
    C.mat = (work / "peers/material").string();
    C.sftp_base = (work / "sftp").string();
    C.mailbox_key_dir = (work / "certs/mailboxes").string();
    int cases = 0, failures = 0, slot = 7;
    auto want = [&](bool ok) {
        cases++;
        if (!ok) {
            failures++;
        }
    };
    auto settings = sshd_settings("UsePAM yes\nAuthorizedKeysFile /Test/Keys\n");
    want(settings["usepam"] == "yes" && settings["authorizedkeysfile"] == "/Test/Keys");
    std::string expired = "vmc002:!:0:0:99999:7:::";
    std::string ready = "vmc002:NP::0:99999:7:::";
    want(ready_mailbox_shadow_line(expired) == ready &&
         mailbox_shadow_line_ready("vmc002", ready) &&
         !mailbox_shadow_line_ready("vmc002", expired));
    want(ready_mailbox_shadow_line(ready) == ready &&
         ready_mailbox_shadow_line("vms254:NP:0:0:99999:7:::") == "vms254:NP::0:99999:7:::" &&
         !mailbox_shadow_line_ready("vmc002", "vmc002:NP:0:0:99999:7:::"));
    std::string root_shadow = "root:*:0:0:99999:7:::";
    want(ready_mailbox_shadow_line(root_shadow) == root_shadow &&
         ready_mailbox_shadow_line("vmc001:!:0:0:99999:7:::") == "vmc001:!:0:0:99999:7:::" &&
         ready_mailbox_shadow_line("vmc002:!") == "vmc002:!");
    fs::create_directories(fs::path(C.pc));
    fs::path material = fs::path(C.mat) / "client" / std::to_string(slot);
    fs::create_directories(material);
    want(!provisioned_client_slot(slot) && !authorized_client_slot(slot) &&
         !active_client_slot(slot));
    std::ofstream(fs::path(C.pc) / "7.conf") << "ROLE=client\nID=7\n";
    for (const auto& name : {"private.key", "public.key", "preshared.key"}) {
        std::ofstream(material / name) << "test\n";
    }
    want(provisioned_client_slot(slot) && !authorized_client_slot(slot) &&
         !active_client_slot(slot));
    std::ofstream(material / "usb_secret.hex") << "test\n";
    std::ofstream(material / "tundup_psk.hex") << "test\n";
    fs::create_directories(C.mailbox_key_dir);
    std::ofstream(vmb::keys(C, "client", slot)) << "restrict ssh-ed25519 test\n";
    want(authorized_client_slot(slot) && !active_client_slot(slot));
    fs::path root = vmb::root(C, "client", slot);
    want(safe_directory(root) && safe_directory(root / "in") && safe_directory(root / "out") &&
         active_client_slot(slot));
    std::ofstream(root / "in/volatile.offer") << "test\n";
    want(vmb::root(C, "client", slot) != vmb::root(C, "server", slot) &&
         remove_slot_resources("client", slot) && !fs::exists(root) &&
         !fs::exists(vmb::keys(C, "client", slot)) && provisioned_client_slot(slot) &&
         !authorized_client_slot(slot) && !active_client_slot(slot));
    fs::remove_all(work);
    std::cout << "SFTP_LIFECYCLE_TEST cases=" << cases << " fails=" << failures << "\n";
    return failures ? 1 : 0;
}
