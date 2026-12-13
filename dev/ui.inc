static bool ppm(const Canvas& canvas, const std::string& path) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) {
        return false;
    }
    f << "P6\n320 240\n255\n";
    for (const auto& c : canvas.p) {
        f.write((const char*)&c, 3);
    }
    return f.good();
}

static State diagnostic_fixture(State s, int issue) {
    if (issue == 0) {
        s.boot = false;
    }
    if (issue == 1) {
        s.os_ok = false;
    }
    if (issue == 2) {
        s.phone = false;
    }
    if (issue == 3) {
        s.wan_carrier = false;
    }
    if (issue == 4) {
        s.wan = false;
    }
    if (issue == 5) {
        s.peers = 0;
    }
    return s;
}

static std::vector<std::string> page_ids() {
    return {"home",
            "language",
            "contacts",
            "contact_kind",
            "contact_select",
            "contact",
            "manage",
            "pair_insert",
            "pair_erase",
            "add_insert",
            "add_confirm",
            "usb_remove",
            "pair_wait",
            "check",
            "integrity_verify",
            "integrity_boot",
            "integrity_system",
            "integrity_combined",
            "integrity_state",
            "integrity_user_ok",
            "integrity_user_fail",
            "full_boot",
            "full_system",
            "full_combined",
            "full_state",
            "state_updated",
            "network",
            "network_confirm",
            "paths",
            "paths_apply",
            "system",
            "system_more",
            "admin",
            "admin_enable",
            "admin_disable",
            "admin_new_confirm",
            "admin_new_insert",
            "admin_new_erase",
            "admin_revoke",
            "power_confirm",
            "powering_off",
            "reboot_confirm",
            "rebooting",
            "connection_reset_confirm",
            "backup_insert",
            "backup_erase",
            "spare_ready",
            "reset_warn",
            "reset_confirm",
            "remove_confirm",
            "support",
            "operation",
            "result"};
}

static State demo_state() {
    State s;
    s.boot = s.os_ok = s.wan_carrier = s.wan = s.net = s.phone_carrier = s.phone = s.ipv6 =
        s.admin_key = s.admin_ssh = true;
    s.peers = 1;
    s.time_ready = true;
    s.tor_bootstrap = 100;
    s.contacts = {{"client", 2, "CLIENT 1", std::string(64, 'a'), "10.1.2.1"},
                  {"server", 254, "SERVER 253", std::string(64, 'b'), "10.254.1.1"}};
    s.usb_model = "SanDisk Ultra USB 3.0";
    s.spare_model = s.usb_model;
    s.usb_capacity = "131072 MiB";
    s.integrity_state = "match";
    s.paths_available = s.paths_committed = vta::all();
    s.boot_sha = "06a73e1ed278123287f3e1c09fe0ae26bc7abdcbb1deac1234567890aa123456";
    s.system_sha = s.combined_sha = s.external_sha = s.boot_sha;
    s.boot_code = s.system_code = s.combined_code = s.external_code = "YZ23-4567-89AB-CDEF-GHJK";
    s.last_link_seconds = 8;
    s.spare_code = s.external_code;
    s.peer_modes["client_2"] = "tor";
    s.peer_modes["server_254"] = "down";
    s.peer_modes["server_254_state"] = "connecting";
    s.cursor = 0;
    return s;
}

static int selftest() {
    int fails = 0, cases = 0;
    State demo = demo_state(), empty = demo, max = demo, failed = demo, working = demo;
    empty.contacts.clear();
    empty.admin_key = empty.admin_ssh = false;
    max.contacts.clear();
    for (const auto& role : {"client", "server"}) {
        for (int n = 2; n <= 254; n++) {
            max.contacts.push_back({role, n, vc::connection_name(role, n), std::string(64, 'f'),
                                    vc::dial_ip(role, n)});
            max.peer_modes[std::string(role) + "_" + std::to_string(n)] = "hp6";
        }
    }
    max.spare_model = max.usb_model = std::string(128, 'W');
    max.cursor = 505;
    failed.integrity_state = "failure";
    failed.operation_state = "failed";
    failed.operation_message = "STATE SAVE FAILED";
    failed.wan = failed.phone = failed.admin_ssh = false;
    working.integrity_state = "calculating";
    working.os_progress = 99;
    working.operation_state = "working";
    working.operation_message = "SAVING CONNECTION";
    working.operation_detail = "100";
    auto check = [&](Canvas& c, const std::string& id) {
        cases++;
        if (c.clipped || !c.errors.empty()) {
            fails++;
            std::cerr << "UI_TEST " << lang_code(language) << " " << id << " clipped=" << c.clipped;
            for (auto& e : c.errors) {
                std::cerr << " [" << e << "]";
            }
            std::cerr << "\n";
        }
    };
    for (language = 0; language < 3; language++) {
        for (bool synced : {false, true}) {
            for (int progress : {-1, 0, 45, 99, 100}) {
                State v = demo;
                v.time_ready = synced;
                v.tor_bootstrap = progress;
                Canvas c;
                render(c, "home", v);
                check(c, "home-startup");
                if (c.ink.size() < 4 || c.ink[1].value != time_label(v) ||
                    c.ink[2].value != tor_label(v) || c.ink[3].y < 40) {
                    fails++;
                }
            }
        }
        for (const auto& page : page_ids()) {
            for (const State* state : {&empty, &demo, &max, &failed, &working}) {
                auto p = spec(page, *state);
                for (auto& b : p.buttons) {
                    cases++;
                    if (b.label.empty() &&
                        (b.short_action != Action::None || b.long_action != Action::None)) {
                        fails++;
                    }
                }
                Canvas c;
                render(c, page, *state);
                check(c, page);
            }
        }
        State partial = max;
        partial.peer_modes["client_2"] = "down";
        partial.last_link_seconds = 3599;
        Canvas progress;
        render(progress, "home", partial);
        check(progress, "home-progress");
        failed.integrity_phase = "STATE";
        Canvas storage;
        render(storage, "integrity_verify", failed);
        check(storage, "storage-failure");
        for (auto state : {"READY", "INSTALLING", "FAILED", "COMPLETE", "RESTARTING", "REBOOTING",
                           "LANGUAGE", "POWERING_OFF"}) {
            Canvas c;
            render_factory(c, {{"STATE", state}, {"PROGRESS", "100"}});
            check(c, std::string("factory-") + state);
        }
        for (const auto& entry : ui_factory_states) {
            const auto& state = entry.first;
            const auto& key = entry.second;
            Canvas c;
            render_factory(
                c, {{"STATE", state}, {"PHASE", key}, {"DETAIL", key}, {"PROGRESS", "100"}});
            check(c, "factory-" + key);
        }
        for (int i = 0; i < 7; i++) {
            for (bool on : {false, true}) {
                State v = demo;
                v.path_index = i;
                v.paths_available = on ? vta::all() : (i == 6 ? "lan4" : "tor");
                Canvas c;
                render(c, "paths", v);
                check(c, "path-" + std::to_string(i));
            }
        }
        for (const auto& m :
             {"lan4", "lan6", "direct4", "direct6", "holepunch4", "holepunch6", "tor"}) {
            State v = demo;
            v.peer_modes["client_2"] = m;
            Canvas c;
            render(c, "contact", v);
            check(c, std::string("method-") + m);
            cases++;
            if (!contact_connected(v, v.contacts[0])) {
                fails++;
            }
            if (std::string(m) == "lan4" && contact_method(v, v.contacts[0]) != "LAN4") {
                fails++;
            }
            if (std::string(m) == "lan6" && contact_method(v, v.contacts[0]) != "LAN6") {
                fails++;
            }
            if (std::string(m) == "direct4" && contact_method(v, v.contacts[0]) != "DIRECT4") {
                fails++;
            }
            if (std::string(m) == "direct6" && contact_method(v, v.contacts[0]) != "DIRECT6") {
                fails++;
            }
        }
        // Every operation message is checked at maximum progress, independently of live backends.
        for (auto& entry : ui_operation_keys) {
            State op = demo;
            op.operation_state = "working";
            op.operation_message = entry;
            op.operation_detail = "100";
            Canvas c;
            render(c, "operation", op);
            check(c, "operation-" + entry);
        }
        for (int issue = 0; issue < 6; issue++) {
            Canvas c;
            render(c, "support", diagnostic_fixture(demo, issue));
            check(c, "diagnostic-" + std::to_string(issue));
        }
        Canvas first, last;
        max.cursor = 0;
        render(first, "home", max);
        max.cursor = 505;
        render(last, "home", max);
        cases++;
        if (first.p.size() != last.p.size() ||
            std::memcmp(first.p.data(), last.p.data(), first.p.size() * sizeof(RGB))) {
            fails++;
        }
    }
    language = 0;
    cases += 5;
    if (!spare_erase_confirmed(3, "long", "selected", "selected") ||
        spare_erase_confirmed(3, "short", "selected", "selected") ||
        spare_erase_confirmed(3, "long", "before", "after") ||
        spare_erase_confirmed(3, "long", "", "") ||
        spare_erase_confirmed(2, "long", "selected", "selected")) {
        fails++;
    }
    cases += 6;
    auto find = spec("contacts", empty).buttons[3];
    if (find.label != "FIND" || find.short_action != Action::None ||
        find.long_action != Action::None) {
        fails++;
    }
    if (spec("contacts", demo).buttons[3].short_action != Action::ContactKinds) {
        fails++;
    }
    if (spec("system", demo).buttons[1].short_action != Action::BackupStart ||
        spec("system", demo).buttons[3].short_action != Action::SystemMore) {
        fails++;
    }
    auto admin = spec("system_more", demo).buttons;
    if (admin[1].short_action != Action::Admin || admin[2].short_action != Action::None ||
        admin[3].short_action != Action::ResetWarn) {
        fails++;
    }
    State single = demo;
    single.paths_available = "lan4";
    if (spec("paths", single).buttons[3].short_action != Action::None) {
        fails++;
    }
    single.path_index = 1;
    if (spec("paths", single).buttons[3].short_action != Action::PathsToggle) {
        fails++;
    }
    demo.spare_present = true;
    if (visible_page(demo, "backup_erase") != "backup_erase" ||
        spec("spare_ready", demo).buttons[3].short_action != Action::None) {
        fails++;
    }
    auto confirm = spec("backup_erase", demo).buttons[2];
    if (confirm.short_action != Action::None || confirm.long_action != Action::BackupRun) {
        fails++;
    }
    demo.spare_present = false;
    if (visible_page(demo, "backup_erase") != "backup_insert" ||
        spec("spare_ready", demo).buttons[3].short_action != Action::System) {
        fails++;
    }
    if (spec("backup_insert", demo).buttons[1].short_action != Action::BackupScan) {
        fails++;
    }
    cases += 5;
    if (spec("contacts", demo).buttons[1].short_action != Action::PairStart ||
        spec("contacts", demo).buttons[2].short_action != Action::AddStart) {
        fails++;
    }
    if (spec("integrity_verify", demo).buttons[3].short_action != Action::IntegrityState) {
        fails++;
    }
    if (spec("language", demo).buttons[2].short_action != Action::LanguageTry ||
        spec("language", demo).buttons[3].long_action != Action::LanguageSave) {
        fails++;
    }
    if (factory_intent("READY", 2, "short") != FactoryIntent::None ||
        factory_intent("READY", 2, "long") != FactoryIntent::Install) {
        fails++;
    }
    Canvas black;
    render_factory(black, {{"STATE", "REBOOTING"}});
    if (!std::all_of(black.p.begin(), black.p.end(), [](RGB p) {
            return !p.r && !p.g && !p.b;
        })) {
        fails++;
    }
    std::cout << "UI_TEST cases=" << cases << " pages=" << page_ids().size()
              << " languages=3 min-font-px=20 fails=" << fails << "\n";
    return fails ? 1 : 0;
}

static int render_dir(const std::string& dir) {
    int fails = 0, files = 0;
    State s = demo_state();
    for (language = 0; language < 3; language++) {
        std::string root = dir + "/" + lang_code(language);
        fs::create_directories(root);
        auto save = [&](Canvas& c, const std::string& raw) {
            std::string name = raw;
            for (char& ch : name) {
                if (!std::isalnum((unsigned char)ch) && ch != '-' && ch != '_') {
                    ch = '-';
                }
            }
            files++;
            if (c.clipped || !c.errors.empty() || !ppm(c, root + "/" + name + ".ppm")) {
                fails++;
            }
            std::ofstream f(root + "/" + name + ".txt");
            for (auto& t : c.ink) {
                f << t.x << "," << t.y << "," << t.w << "," << t.h << " " << t.value << "\n";
            }
        };
        for (auto& page : page_ids()) {
            Canvas c;
            render(c, page, s);
            save(c, page);
            State maximum = s;
            maximum.contacts.clear();
            maximum.usb_model = std::string(128, 'W');
            maximum.operation_detail = "100";
            maximum.operation_message = "SAVING CONNECTION";
            for (const auto& role : {"client", "server"}) {
                for (int n = 2; n <= 254; n++) {
                    maximum.contacts.push_back({role, n, vc::connection_name(role, n),
                                                std::string(64, 'f'), vc::dial_ip(role, n)});
                    maximum.peer_modes[std::string(role) + "_" + std::to_string(n)] = "holepunch6";
                }
            }
            maximum.cursor = 505;
            if (page == "result") {
                maximum.operation_state = "failed";
                maximum.operation_message = "STATE SAVE FAILED";
            }
            Canvas m;
            render(m, page, maximum);
            save(m, page + "-max");
        }
        for (int progress : {-1, 45}) {
            State v = s;
            v.time_ready = progress >= 0;
            v.tor_bootstrap = progress;
            Canvas c;
            render(c, "home", v);
            save(c, progress < 0 ? "home-time" : "home-tor");
        }
        State numbered = s;
        numbered.contact_role = "client";
        numbered.contact_number = 40;
        numbered.contacts.push_back({"client", 41, vc::connection_name("client", 41),
                                     std::string(64, 'f'), vc::dial_ip("client", 41)});
        numbered.cursor = (int)numbered.contacts.size() - 1;
        numbered.peer_modes["client_41"] = "direct4";
        for (auto page : {"contact_select", "contact"}) {
            Canvas c;
            render(c, page, numbered);
            save(c, std::string(page) + "-040");
        }
        for (auto state : {"READY", "INSTALLING", "FAILED", "COMPLETE", "RESTARTING", "REBOOTING",
                           "LANGUAGE", "POWERING_OFF"}) {
            Canvas c;
            render_factory(c, {{"STATE", state},
                               {"PROGRESS", "91"},
                               {"EXTERNAL_STATE_SHA256", s.external_sha},
                               {"EXTERNAL_STATE_CODE", s.external_code}});
            save(c, std::string("factory-") + state);
        }
        for (const auto& entry : ui_operation_states) {
            State v = s;
            v.operation_state = entry.first;
            v.operation_message = entry.second;
            v.operation_detail = "100";
            Canvas c;
            render(c, entry.first == "working" ? "operation" : "result", v);
            save(c, "operation-" + entry.first + "-" + entry.second);
        }
        for (int issue = 0; issue < 6; issue++) {
            Canvas c;
            render(c, "support", diagnostic_fixture(s, issue));
            save(c, "support-" + std::to_string(issue));
        }
        for (const auto& entry : ui_factory_states) {
            const auto& state = entry.first;
            const auto& key = entry.second;
            Canvas c;
            render_factory(
                c, {{"STATE", state}, {"PHASE", key}, {"DETAIL", key}, {"PROGRESS", "100"}});
            save(c, std::string("factory-") + state + "-" + key);
        }
        for (int i = 0; i < 7; i++) {
            for (bool on : {false, true}) {
                State v = s;
                v.path_index = i;
                v.paths_available = on ? vta::all() : (i == 6 ? "lan4" : "tor");
                Canvas c;
                render(c, "paths", v);
                save(c, "path-" + std::to_string(i) + (on ? "-on" : "-off"));
            }
        }
        for (const auto& m :
             {"lan4", "lan6", "direct4", "direct6", "holepunch4", "holepunch6", "tor"}) {
            State v = s;
            v.peer_modes["client_2"] = m;
            Canvas c;
            render(c, "contact", v);
            save(c, std::string("contact-") + m);
        }
        for (int variant = 0; variant < 7; variant++) {
            State v = s;
            std::string page = "contact", name;
            if (variant == 0) {
                page = "contacts";
                v.contacts.clear();
                name = "empty";
            }
            if (variant == 1) {
                v.cursor = 1;
                name = "connecting";
            }
            if (variant == 2) {
                v.wan = false;
                v.cursor = 1;
                name = "offline";
            }
            if (variant == 3) {
                page = "integrity_verify";
                v.integrity_state = "calculating";
                v.os_progress = 47;
                name = "progress";
            }
            if (variant == 4) {
                page = "integrity_verify";
                v.integrity_state = "failure";
                name = "failure";
            }
            if (variant == 5) {
                page = "result";
                v.operation_state = "failed";
                v.operation_message = "STATE SAVE FAILED";
                name = "save-failure";
            }
            if (variant == 6) {
                page = "admin";
                v.admin_key = v.admin_ssh = false;
                name = "no-key";
            }
            Canvas c;
            render(c, page, v);
            save(c, page + "-" + name);
        }
    }
    std::cout << "UI_RENDER dir=" << dir << " files=" << files << " fails=" << fails << "\n";
    return fails ? 1 : 0;
}

// Hardware verification mode: renders only, never dispatches product actions.
static int panel_test() {
    auto dev = display_device();
    if (dev.empty()) {
        return 1;
    }
    ConsoleGuard console;
    console.acquire();
    Framebuffer fb;
    if (!fb.open_panel(dev)) {
        return 1;
    }
    fb.unblank();
    State s = demo_state();
    int frames = 0, fails = 0;
    for (language = 0; language < 3; language++) {
        for (auto& page : page_ids()) {
            Canvas c;
            render(c, page, s);
            fb.show(c);
            frames++;
            if (!fb.matches(c) || c.clipped || !c.errors.empty()) {
                fails++;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        for (auto state : {"READY", "INSTALLING", "FAILED", "COMPLETE", "RESTARTING", "REBOOTING",
                           "LANGUAGE", "POWERING_OFF"}) {
            Canvas c;
            render_factory(c, {{"STATE", state},
                               {"PROGRESS", "91"},
                               {"EXTERNAL_STATE_SHA256", s.external_sha},
                               {"EXTERNAL_STATE_CODE", s.external_code}});
            fb.show(c);
            frames++;
            if (!fb.matches(c) || c.clipped || !c.errors.empty()) {
                fails++;
            }
        }
    }
    for (language = 0; language < 3; language++) {
        for (auto page : {"home", "contact"}) {
            Canvas c;
            render(c, page, s);
            fb.show(c);
            std::cout << "PANEL_SAMPLE " << lang_code(language) << " " << page << std::endl;
            std::this_thread::sleep_for(std::chrono::seconds(12));
        }
    }
    std::cout << "PANEL_TEST device=" << dev << " size=" << fb.width() << "x" << fb.height()
              << " bpp=" << fb.bpp() << " frames=" << frames << " fails=" << fails << std::endl;
    return fails ? 1 : 0;
}
