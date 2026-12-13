static int test_format(const std::string& dev) {
    require(base_name(dev).rfind("loop", 0) == 0 && env_yes("VOIDER_USB_TEST_ALLOW_LOOP"),
            "TEST_REQUIRES_LOOP", 60);
    Media media = ready_media(dev, true, "", true);
    format_usb(media, true);
    std::cout << "LOOP_FORMAT_OK " << part(media.dev) << "\n";
    return 0;
}

static int selftest() {
    int cases = 0;
    auto want = [&](bool ok, const std::string& label) {
        cases++;
        require(ok, "USB_TEST FAIL " + label, 1);
    };
    want(safe_member("./meta/manifest.txt"), "bundle allowlist");
    want(!safe_member("../../etc/shadow") && !safe_member("meta/../shadow"), "bundle traversal");
    want(valid_wg_key(std::string(43, 'A') + "=") && valid_onion(std::string(56, 'a') + ".onion"),
         "key shapes");
    std::string public_key = "ssh-ed25519 " + std::string(44, 'A');
    want(valid_host_pin(public_key) &&
             valid_host_pin(std::string(56, 'a') + ".onion " + public_key) &&
             !valid_host_pin("untrusted.example " + public_key),
         "current and legacy host pins");
    want(C.usb_mount.rfind("/run/voider/", 0) == 0, "RAM mountpoint");
    want(unescape_mount("/run/a\\040b") == "/run/a b", "mountinfo escaping");
    int probes = 0;
    Media m = wait_media([&] {
        if (++probes < 3) {
            throw Failure(20, "USB NOT READY");
        }
        return Media{"ready", "1", "test"};
    });
    want(probes == 3 && m.dev == "ready", "delayed enumeration retries");
    probes = 0;
    try {
        wait_media([&]() -> Media {
            probes++;
            throw Failure(23, "USB IS MOUNTED");
        });
    } catch (const Failure& e) {
        want(probes == 1 && std::string(e.what()) == "USB IS MOUNTED", "exact rejection retained");
    }
    WorkDir work("/tmp");
    std::string conf = work.path + "/peer.conf";
    write_file(conf, "ROLE=client\nUSB_FP=old\nUSB_FP=older\n");
    set_conf_value(conf, "USB_FP", "new");
    want(read_file(conf) == "ROLE=client\nUSB_FP=new\n", "fingerprint replacement");
    try {
        capture("exit 9");
        want(false, "command failure hidden");
    } catch (const Failure& e) {
        want(std::string(e.what()) == "USB TOOL FAILED", "command failure propagates");
    }
    std::cout << "USB_TEST cases=" << cases << " fails=0\n";
    return 0;
}
