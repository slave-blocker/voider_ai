#include <array>
#include <cctype>
#include <cstdlib>
#include <ctime>
#include <chrono>
#include <thread>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/wait.h>

#include "voider_config.hpp"
#include "voider_contacts.hpp"
#include "voider_mailbox.hpp"
#include "voider_transport_allowlist.hpp"
#include "voider_util.hpp"
#include "voider_runtime.hpp"

using vu::cap;
using vu::hex64;
using vu::read1;
using vu::run;
using vu::shq;

namespace fs = std::filesystem;
static Cfg C;

static std::string fingerprint_result(const std::string& p) {
    std::ifstream f(p);
    std::string line, fp;
    while (std::getline(f, line)) {
        line = trim(line);
        if (hex64(line)) {
            fp = line;
        }
    }
    return fp;
}

static void log(const std::string& s) {
    fs::create_directories("/run/voider");
    std::ofstream("/run/voider/main-action.log", std::ios::app) << s << "\n";
}

static void operation(const std::string& state, const std::string& message,
                      const std::string& detail = "") {
    fs::create_directories("/run/voider");
    std::ostringstream f;
    f << "STATE=" << state << "\nMESSAGE=" << message << "\n";
    if (!detail.empty()) {
        f << "DETAIL=" << detail << "\n";
    }
    vr::publish("/run/voider/operation.status", f.str());
}

static int root() {
    if (geteuid() != 0) {
        std::cerr << "MAIN_ERROR root required\n";
        return 1;
    }
    return 0;
}

static void ensure() {
    for (auto d :
         {"/etc/voider/peers/clients.d", "/etc/voider/peers/servers.d",
          "/etc/voider/peers/material", "/etc/voider/certs", "/etc/voider/private",
          "/etc/voider/node", "/etc/voider/certs/mailboxes", "/var/sftp",
          "/etc/voider/certs/rejected", "/etc/voider/certs/fingerprints", "/etc/voider/imports"}) {
        fs::create_directories(d);
    }
}

static bool occupied(const std::string& role, int slot) {
    return fs::exists((role == "client" ? C.pc : C.ps) + "/" + std::to_string(slot) + ".conf");
}

static int free_slot(const std::string& role) {
    for (int i = 2; i <= 254; i++) {
        if (!occupied(role, i)) {
            return i;
        }
    }
    return 0;
}

static int persist(const std::string& reason = "") {
    return run("/usr/local/sbin/voider-integrity state-commit " + shq(reason) +
               " >/run/voider/last-state-commit 2>&1");
}

static std::string usb_error(const std::string& path, const std::string& fallback) {
    std::ifstream input(path);
    std::string line, last;
    while (std::getline(input, line)) {
        if (!trim(line).empty()) {
            last = trim(line);
        }
    }
    for (const char* message : {"USB NOT READY",       "USB DISCONNECTED",
                                "USB READ FAILED",     "USB WRITE FAILED",
                                "USB IS MOUNTED",      "USB NOT SAFE",
                                "USB CHANGED",         "USB BUSY",
                                "USB MOUNT FAILED",    "USB UNMOUNT FAILED",
                                "USB SYNC FAILED",     "USB VERIFY FAILED",
                                "USB FORMAT FAILED",   "USB PARTITION FAILED",
                                "USB TOOL TIMEOUT",    "SYSTEM DISK",
                                "STATE SAVE FAILED",   "USB CONFIRMATION REQUIRED",
                                "SOURCE CARD INVALID", "SOURCE CARD BUSY",
                                "CARD TOO SMALL"}) {
        if (last == message) {
            return message;
        }
    }
    if (last == "USB_AMBIGUOUS") {
        return "ONE USB KEY ONLY";
    }
    if (last == "USB_NONE") {
        return "USB NOT READY";
    }
    if (last.rfind("USB_INVALID", 0) == 0) {
        return "INVALID BUNDLE";
    }
    if (last == "bundle missing") {
        return "NO BUNDLE";
    }
    return fallback;
}

static int language_save(const std::string& language) {
    if (root() || (language != "en" && language != "de" && language != "bg")) {
        return 2;
    }
    const std::string path = "/etc/voider/node/language";
    bool existed = fs::exists(path);
    std::string previous = read1(path);
    fs::create_directories(fs::path(path).parent_path());
    {
        std::ofstream out(path + ".new");
        out << language << "\n";
        out.flush();
        if (!out) {
            return 72;
        }
    }
    fs::rename(path + ".new", path);
    if (persist("LANGUAGE")) {
        if (existed) {
            std::ofstream out(path + ".new");
            out << previous << "\n";
            out.close();
            fs::rename(path + ".new", path);
        } else {
            fs::remove(path);
        }
        operation("failed", "STATE SAVE FAILED");
        return 72;
    }
    std::ofstream("/run/voider/ui.language") << language << "\n";
    operation("done", "LANGUAGE SAVED");
    return 0;
}

static std::string admission_path(const std::string& role, int slot) {
    return "/run/voider/pending-" + role + "-" + std::to_string(slot);
}

static bool block_admission(const std::string& role, int slot) {
    std::ofstream out(admission_path(role, slot));
    out << "pending\n";
    out.flush();
    return (bool)out;
}

static int create_mailboxes(int slot) {
    return run("/usr/local/sbin/voider-sftp-setup slot client " + std::to_string(slot));
}

static void remove_mailboxes(int slot) {
    run("/usr/local/sbin/voider-sftp-setup slot-remove client " + std::to_string(slot) +
        " >/dev/null 2>&1 || true");
}

static int create_client(int slot) {
    if (!slot) {
        return 70;
    }
    if (run("/usr/local/sbin/voider-peerctl create client " + std::to_string(slot))) {
        return 71;
    }
    if (create_mailboxes(slot)) {
        return 72;
    }
    return 0;
}

static void rollback_client(int slot) {
    // Keep admission blocked until all unpersisted material has been removed.
    run("/usr/local/sbin/voider-peerctl remove client " + std::to_string(slot) +
        " >/dev/null 2>&1 || true");
    remove_mailboxes(slot);
    fs::remove(C.usb_fp_dir + "/client-" + std::to_string(slot) + ".sha256");
    if (!occupied("client", slot)) {
        fs::remove(admission_path("client", slot));
    }
}

static int pair_export() {
    if (root()) {
        return 1;
    }
    ensure();
    {
        std::ifstream pending("/run/voider/pairing.pending");
        std::string role;
        int oldslot = 0;
        pending >> role >> oldslot;
        if (role == "client" && oldslot >= 2 && oldslot <= 254) {
            // A crash after commit must not delete a saved relationship. Never
            // silently publish an earlier unfinished export on a later SHARE.
            std::string path = C.pc + "/" + std::to_string(oldslot) + ".conf";
            std::string saved =
                cap("tar -xOzf " + shq(C.state_tar) + " " + shq(path.substr(1)) + " 2>/dev/null");
            if (saved.empty() || saved != trim(vu::read_file(path))) {
                rollback_client(oldslot);
            } else {
                fs::remove(admission_path("client", oldslot));
            }
        }
        fs::remove("/run/voider/pairing.pending");
    }
    auto media = vu::fields("/run/voider/usb.selection");
    std::string dev = media["DEVICE"], token = media["TOKEN"];
    if (dev.empty() || token.empty()) {
        operation("failed", "USB NOT SAFE");
        return 23;
    }
    int slot = free_slot("client");
    if (!slot) {
        operation("failed", "CONNECTIONS FULL");
        return 70;
    }
    std::ofstream("/run/voider/pairing.device", std::ios::trunc) << dev << "\n";
    operation("working", "MAKING VOIDER KEY", "0");
    std::ofstream("/run/voider/pairing.pending") << "client " << slot << "\n";
    if (!block_admission("client", slot)) {
        operation("failed", "STATE SAVE FAILED");
        return 72;
    }
    const bool had_key = fs::exists("/etc/voider/private/wg0.key");
    const bool had_public = fs::exists("/etc/voider/private/wg0.pub");
    auto fail = [&](int rc, const std::string& message) {
        rollback_client(slot);
        // The first SHARE can create this shared identity. Retain any identity
        // that existed before the operation, including one used by other peers.
        if (!had_key) {
            fs::remove("/etc/voider/private/wg0.key");
        }
        if (!had_public) {
            fs::remove("/etc/voider/private/wg0.pub");
        }
        fs::remove("/run/voider/pairing.pending");
        fs::remove("/run/voider/pairing.device");
        operation("failed", message);
        return rc;
    };
    int rc = create_client(slot);
    if (rc) {
        return fail(rc, "PAIRING FAILED");
    }
    operation("working", "ERASING VOIDER KEY", "25");
    rc = run("/usr/local/sbin/voider-usb export client " + std::to_string(slot) + " " + shq(dev) +
             " " + shq(token) + " >/run/voider/last-usb-export 2>&1");
    if (rc) {
        return fail(rc, usb_error("/run/voider/last-usb-export", "USB WRITE FAILED"));
    }
    operation("working", "SAVING CONNECTION", "90");
    if (persist("PAIRING")) {
        return fail(72, "STATE SAVE FAILED");
    }
    fs::remove(admission_path("client", slot));
    std::ofstream("/run/voider/pairing.slot")
        << "client " << slot << " " << (long)time(nullptr) << "\n";
    fs::remove("/run/voider/pairing.pending");
    operation("remove", "SAFE TO REMOVE", "100");
    log("pair-export client " + std::to_string(slot));
    return 0;
}

static bool valid_admin_key(const std::string& path) {
    std::error_code ec;
    return fs::is_regular_file(path, ec) && !fs::is_symlink(path, ec) &&
           !cap("ssh-keygen -lf " + shq(path) + " 2>/dev/null").empty();
}

static bool copy_admin_key(const std::string& src, const std::string& dst) {
    // Never truncate the active key on a partial copy or permission failure.
    std::error_code ec;
    std::string next = dst + ".new";
    fs::create_directories(fs::path(dst).parent_path(), ec);
    if (ec) {
        return false;
    }
    fs::remove(next, ec);
    ec.clear();
    fs::copy_file(src, next, fs::copy_options::none, ec);
    if (!ec && chmod(next.c_str(), 0600) == 0 && valid_admin_key(next)) {
        fs::rename(next, dst, ec);
        if (!ec) {
            return true;
        }
    }
    fs::remove(next, ec);
    return false;
}

static int reload_admin_firewall() {
    return run("/usr/local/sbin/voiderctl rules admin >/run/voider/last-admin-firewall 2>&1");
}

static std::string config_path() {
    const char* p = getenv("VOIDER_CONFIG");
    return p && *p ? p : "/etc/voider/voider.conf";
}

static bool set_admin_switch(bool enabled) {
    return vu::replace_config_value(config_path(), "ADMIN_SSH_LAN", enabled ? "1" : "0");
}

static int admin_ssh_set(bool enabled) {
    if (root()) {
        return 1;
    }
    if (enabled && !valid_admin_key(C.admin_auth_keys)) {
        operation("failed", "NO ADMIN KEY");
        return 60;
    }
    bool old = C.admin_ssh_lan != 0;
    if (old == enabled) {
        operation("done", enabled ? "SSH ALREADY ON" : "SSH ALREADY OFF");
        return 0;
    }
    if (!set_admin_switch(enabled)) {
        operation("failed", "SSH SETTING FAILED");
        return 72;
    }
    auto restore = [&]() {
        set_admin_switch(old);
        reload_admin_firewall();
    };
    if (reload_admin_firewall()) {
        restore();
        operation("failed", "SSH SWITCH FAILED");
        return 73;
    }
    if (persist(enabled ? "MANAGEMENT SSH ENABLED" : "MANAGEMENT SSH DISABLED")) {
        restore();
        operation("failed", "STATE SAVE FAILED");
        return 72;
    }
    operation("done", enabled ? "MANAGEMENT SSH ON" : "MANAGEMENT SSH OFF");
    log(enabled ? "admin-ssh-enable" : "admin-ssh-disable");
    return 0;
}

static int admin_key_new() {
    if (root()) {
        return 1;
    }
    auto media = vu::fields("/run/voider/usb.selection");
    std::string dev = media["DEVICE"], token = media["TOKEN"];
    if (dev.empty() || token.empty()) {
        operation("failed", "USB NOT SAFE");
        return 23;
    }
    operation("working", "MAKING LOGIN KEY", "25");
    int rc = run("/usr/local/sbin/voider-usb admin-new " + shq(dev) + " " + shq(token) +
                 " >/run/voider/last-admin-key-new 2>&1");
    const std::string generated = "/run/voider/admin-key-new.pub";
    if (rc || !valid_admin_key(generated)) {
        fs::remove(generated);
        operation("failed", rc ? usb_error("/run/voider/last-admin-key-new", "KEY CREATION FAILED")
                               : "KEY CREATION FAILED");
        return rc ? rc : 62;
    }
    const std::string old = "/run/voider/admin-key-old.pub";
    fs::remove(old);
    bool had_old = valid_admin_key(C.admin_auth_keys);
    bool old_enabled = C.admin_ssh_lan != 0;
    if (had_old && !copy_admin_key(C.admin_auth_keys, old)) {
        fs::remove(generated);
        operation("failed", "KEY CREATION FAILED");
        return 63;
    }
    if (!copy_admin_key(generated, C.admin_auth_keys)) {
        fs::remove(generated);
        fs::remove(old);
        operation("failed", "KEY CREATION FAILED");
        return 63;
    }
    fs::remove(generated);
    if (!set_admin_switch(true)) {
        if (had_old) {
            copy_admin_key(old, C.admin_auth_keys);
        } else {
            fs::remove(C.admin_auth_keys);
        }
        fs::remove(old);
        operation("failed", "SSH SETTING FAILED");
        return 72;
    }
    auto restore = [&]() {
        if (had_old) {
            copy_admin_key(old, C.admin_auth_keys);
        } else {
            fs::remove(C.admin_auth_keys);
        }
        set_admin_switch(old_enabled);
        reload_admin_firewall();
        fs::remove(old);
    };
    if (reload_admin_firewall()) {
        restore();
        operation("failed", "SSH START FAILED");
        return 73;
    }
    if (persist("ADMIN KEY - USB SAFE")) {
        restore();
        operation("failed", "STATE SAVE FAILED");
        return 72;
    }
    fs::remove(old);
    operation("remove", "LOGIN KEY ON USB", "100");
    log("admin-key-new");
    return 0;
}

static int admin_key_revoke() {
    if (root()) {
        return 1;
    }
    bool old_enabled = C.admin_ssh_lan != 0;
    if (!fs::exists(C.admin_auth_keys)) {
        if (!old_enabled) {
            operation("done", "NO ADMIN KEY");
            return 0;
        }
        return admin_ssh_set(false);
    }
    if (!valid_admin_key(C.admin_auth_keys)) {
        operation("failed", "ADMIN KEY INVALID");
        return 60;
    }
    const std::string old = "/run/voider/admin-key-old.pub";
    fs::remove(old);
    if (!copy_admin_key(C.admin_auth_keys, old)) {
        operation("failed", "STATE SAVE FAILED");
        return 72;
    }
    fs::remove(C.admin_auth_keys);
    if (!set_admin_switch(false)) {
        copy_admin_key(old, C.admin_auth_keys);
        fs::remove(old);
        operation("failed", "SSH SETTING FAILED");
        return 72;
    }
    int rc = reload_admin_firewall() ? 73 : 0;
    if (!rc && persist("ADMIN SSH KEY REVOKED")) {
        rc = 72;
    }
    if (rc) {
        copy_admin_key(old, C.admin_auth_keys);
        set_admin_switch(old_enabled);
        reload_admin_firewall();
        fs::remove(old);
        operation("failed", rc == 73 ? "SSH STOP FAILED" : "STATE SAVE FAILED");
        return rc;
    }
    fs::remove(old);
    operation("done", "SSH KEY REMOVED");
    log("admin-key-revoke");
    return 0;
}

static bool rejected(const std::string& fp) {
    return fs::exists(C.usb_reject_dir + "/" + fp);
}

static bool duplicate_fp(const std::string& fp) {
    if (!fs::exists(C.usb_fp_dir)) {
        return false;
    }
    for (const auto& e : fs::directory_iterator(C.usb_fp_dir)) {
        if (e.is_regular_file() && read1(e.path().string()) == fp) {
            return true;
        }
    }
    return false;
}

static int import_device(const std::string& dev) {
    if (root()) {
        return 1;
    }
    ensure();
    operation("working", "CHECKING VOIDER KEY", "10");
    std::string fpfile = "/run/voider/usb.fingerprint";
    int probe = run("/usr/local/sbin/voider-usb fingerprint " + shq(dev) + " >" + shq(fpfile) +
                    " 2>/run/voider/last-usb-probe");
    if (probe) {
        operation("failed", usb_error("/run/voider/last-usb-probe", "USB READ FAILED"));
        return probe;
    }
    std::string fp = fingerprint_result(fpfile);
    if (fp.empty()) {
        operation("failed", "INVALID BUNDLE");
        return 40;
    }
    if (rejected(fp)) {
        operation("failed", "BUNDLE REVOKED");
        return 73;
    }
    if (duplicate_fp(fp)) {
        operation("remove", "ALREADY ADDED", "100");
        std::cout << "PAIR_DUPLICATE\n";
        return 10;
    }
    int slot = free_slot("server");
    if (!slot) {
        operation("failed", "CONNECTIONS FULL");
        return 70;
    }
    operation("working", "ADDING CONNECTION", "45");
    if (!block_admission("server", slot)) {
        operation("failed", "STATE SAVE FAILED");
        return 72;
    }
    auto rollback = [&] {
        run("/usr/local/sbin/voider-peerctl remove server " + std::to_string(slot) +
            " >/dev/null 2>&1 || true");
        fs::remove(C.usb_fp_dir + "/import-server-" + std::to_string(slot) + ".sha256");
        fs::remove("/etc/voider/private/sftp-server-" + std::to_string(slot) + ".key");
        fs::remove_all(C.usb_import_dir + "/" + fp);
        if (!occupied("server", slot)) {
            fs::remove(admission_path("server", slot));
        }
    };
    int rc = run("/usr/local/sbin/voider-usb import server " + std::to_string(slot) + " " +
                 shq(dev) + " " + shq(fp) + " >/run/voider/last-usb-import 2>&1");
    if (rc) {
        // A duplicate is detected before importing and belongs to an existing
        // relationship; its shared import directory must remain intact.
        if (rc == 10) {
            fs::remove(admission_path("server", slot));
        } else {
            rollback();
        }
        operation("failed", rc == 10 ? "ALREADY ADDED"
                                     : usb_error("/run/voider/last-usb-import", "USB READ FAILED"));
        return rc;
    }
    operation("working", "SAVING CONNECTION", "90");
    if (persist("IMPORT")) {
        rollback();
        operation("failed", "STATE SAVE FAILED");
        return 72;
    }
    fs::remove(admission_path("server", slot));
    std::ofstream("/run/voider/pairing.slot")
        << "server " << slot << " " << (long)time(nullptr) << "\n";
    operation("remove", "SAFE TO REMOVE", "100");
    log("pair-import server " + std::to_string(slot));
    return 0;
}

// Keep failed or interrupted RAM mutations out of the next shutdown save.
static const char* changing = "/run/voider/state-changing";

static int change_failed() {
    operation("failed", "STATE SAVE FAILED");
    return 72;
}

static bool request_peer(const std::string& role, int slot, bool stop = false) {
    fs::path directory = "/run/voider/peer-reset";
    fs::create_directories(directory);
    chmod(directory.c_str(), 0700);
    std::string token = std::to_string(getpid()) + "-" + std::to_string(vr::monotonic_ms());
    fs::path request = directory / (token + ".req"), done = request.string() + ".done";
    if (!vr::publish(request, role + ' ' + std::to_string(slot) + (stop ? " stop\n" : "\n"))) {
        return false;
    }
    for (int i = 0; i < 300; i++) {
        if (fs::exists(done)) {
            bool ok = read1(done) == "OK";
            fs::remove(done);
            return ok;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    fs::remove(request);
    fs::remove(done);
    return false;
}

static int remove_contact(const std::string& role, int slot) {
    if (root()) {
        return 1;
    }
    if ((role != "client" && role != "server") || slot < 2 || slot > 254 || !occupied(role, slot)) {
        return 2;
    }
    // Prevent reconciliation from re-admitting this contact during teardown.
    if (!block_admission(role, slot)) {
        return change_failed();
    }
    if (!request_peer(role, slot, true)) {
        fs::remove(admission_path(role, slot));
        operation("failed", "CONNECTION RESET FAILED");
        return 11;
    }
    try {
        if (!vr::publish(changing, "REMOVAL\n")) {
            throw std::runtime_error("marker");
        }
        std::string id = std::to_string(slot), fp = vc::fingerprint_for(C, role, slot);
        if (!fp.empty()) {
            if (!hex64(fp) || !vr::publish(C.usb_reject_dir + "/" + fp, "REVOKED\n")) {
                return change_failed();
            }
            if (role == "server") {
                fs::remove_all(C.usb_import_dir + "/" + fp);
            }
        }
        if (run("/usr/local/sbin/voider-peerctl remove " + role + " " + id) ||
            occupied(role, slot)) {
            return change_failed();
        }
        if (role == "client" && run("/usr/local/sbin/voider-sftp-setup slot-remove client " + id)) {
            return change_failed();
        }
        fs::remove(C.usb_fp_dir + "/" + (role == "client" ? "client-" : "import-server-") + id +
                   ".sha256");
        fs::remove(C.usb_fp_dir + "/import-" + role + "-" + id + ".sha256");
        fs::remove("/etc/voider/private/sftp-" + role + "-" + id + ".key");
        fs::remove_all(C.sync + "/" + role + "/" + id);
        if (persist("REMOVAL")) {
            return change_failed();
        }
        fs::remove(admission_path(role, slot));
        fs::remove(changing);
    } catch (const std::exception&) {
        return change_failed();
    }
    operation("done", "CONNECTION REMOVED");
    log("remove " + role + " " + std::to_string(slot));
    return 0;
}

// A runtime-only request: peerd owns teardown and restarts just this slot.
static int reset_connection(const std::string& role, const std::string& number) {
    if (root()) {
        return 1;
    }
    int slot = toi(number, 0);
    if ((role != "client" && role != "server") || slot < 2 || slot > 254 ||
        number != std::to_string(slot) || !occupied(role, slot)) {
        return 2;
    }
    if (run("/usr/local/sbin/voider-appliance-boot gate >/dev/null 2>&1")) {
        return 74;
    }
    bool ok = request_peer(role, slot);
    operation(ok ? "done" : "failed", ok ? "CONNECTION RESTARTED" : "CONNECTION RESET FAILED");
    return ok ? 0 : 11;
}

static int network_recover() {
    if (root()) {
        return 1;
    }
    operation("working", "RETRYING NETWORK", "25");
    int a = run("/usr/local/sbin/voider-wan recover");
    operation("working", "CHECKING PHONE CABLE", "70");
    int b = run("/usr/local/sbin/voider-phone recover");
    auto network = vu::fields(C.wan_status);
    bool wan = network["CARRIER"] == "up" && network["ROUTE"] == "ok";
    bool phone = vu::fields(C.phone_status)["REACHABLE"] == "yes";
    std::string msg = !phone ? "PHONE CABLE" : (!wan ? "NO INTERNET" : "NETWORK READY");
    operation((a || b || !wan || !phone) ? "failed" : "done", msg);
    log("network-recover");
    return (a || b || !wan || !phone) ? 11 : 0;
}

static int paths_apply(const std::string& value) {
    if (root()) {
        return 1;
    }
    if (!vta::valid(value)) {
        operation("failed", "ONE PATH REQUIRED");
        return 2;
    }
    std::string old = vta::canonical(cfg().transports_available);
    if (old == value) {
        operation("done", "PATHS UNCHANGED");
        return 0;
    }
    if (!vu::replace_config_value(config_path(), "TRANSPORTS_AVAILABLE", value)) {
        operation("failed", "PATH SETTING FAILED");
        return 72;
    }
    if (persist("NETWORK PATHS")) {
        vu::replace_config_value(config_path(), "TRANSPORTS_AVAILABLE", old);
        operation("failed", "STATE SAVE FAILED");
        return 72;
    }
    operation("done", "PATHS APPLIED");
    log("paths-apply " + value);
    return 0;
}

static int backup(const std::string& dev, const std::string& token) {
    if (root()) {
        return 1;
    }
    operation("working", "SAVING STATE", "20");
    if (persist("SPARE CARD")) {
        operation("failed", "STATE SAVE FAILED");
        return 72;
    }
    operation("working", "CHECKING SOURCE");
    int rc = run("/usr/local/sbin/voider-usb backup " + shq(dev) + " " + shq(token) +
                 " >/run/voider/last-backup 2>&1");
    operation(rc ? "failed" : "remove",
              rc ? usb_error("/run/voider/last-backup", "BACKUP FAILED") : "SAFE TO REMOVE",
              rc ? "" : "100");
    return rc;
}

static void empty_directory(const fs::path& dir) {
    if (!fs::is_directory(fs::symlink_status(dir))) {
        throw std::runtime_error("missing STATE directory");
    }
    for (const auto& item : fs::directory_iterator(dir)) {
        fs::remove_all(item.path());
    }
}

static int factory_reset() try {
    if (root()) {
        return 1;
    }
    operation("working", "MAKING NEW IDENTITY", "10");
    std::string stage = "/run/voider/reset.XXXXXX";
    if (!mkdtemp(stage.data())) {
        return change_failed();
    }

    struct Cleanup {
        std::string path;

        ~Cleanup() {
            std::error_code e;
            fs::remove_all(path, e);
        }
    } cleanup{stage};

    auto generate = [&](const std::string& command) {
        if (run("cd " + shq(stage) + " && (umask 077; " + command + ")")) {
            throw std::runtime_error("identity creation");
        }
    };
    generate(
        "openssl rand -hex 4 >id && openssl rand -hex 16 >machine && openssl rand -hex 32 >psk");
    for (auto type : {"ed25519", "rsa"}) {
        std::string name = type;
        generate("ssh-keygen -q -N '' -t " + name + " -f " + name + " && ssh-keygen -y -f " + name +
                 " >/dev/null");
    }
    std::string host = read1(stage + "/id"), machine = read1(stage + "/machine"),
                secret = read1(stage + "/psk");
    if (host.size() != 8 || machine.size() != 32 || !hex64(secret)) {
        return change_failed();
    }
    if (!vr::publish(changing, "FACTORY RESET\n")) {
        return change_failed();
    }
    operation("working", "ERASING CONNECTIONS", "35");
    for (auto service : {"voider", "tor", "sshd"}) {
        if (run(std::string("rc-service ") + service + " stop")) {
            return change_failed();
        }
    }
    if (!set_admin_switch(false) || reload_admin_firewall()) {
        return change_failed();
    }
    C.admin_ssh_lan = 0;
    if (run("/usr/local/sbin/voider-netns reset")) {
        return change_failed();
    }
    // These are RAM bind roots. Keep each root, including the SFTP tree
    // whose individual incoming mailboxes have their own bounded mounts.
    for (const auto& dir : {C.pc, C.ps, C.mat, C.sync, C.cert, C.usb_import_dir, C.tor_hs_dir,
                            C.tor_dot_dir, C.node_dir, std::string("/etc/voider/private")}) {
        empty_directory(dir);
    }
    ensure();
    auto write = [](std::string path, const std::string& value) {
        std::ofstream out(path, std::ios::trunc);
        out << value;
        out.close();
        if (!out || vu::read_file(path) != value) {
            throw std::runtime_error("identity write");
        }
    };
    write("/etc/hostname", "voider-" + host + "\n");
    write("/etc/machine-id", machine + "\n");
    for (auto file : {"ed25519", "rsa"}) {
        for (auto suffix : {"", ".pub"}) {
            auto key = vu::read_file(stage + "/" + file + suffix);
            if (key.empty()) {
                return change_failed();
            }
            write(std::string("/etc/ssh/ssh_host_") + file + "_key" + suffix, key);
        }
    }
    write("/etc/voider/private/tundup_psk.hex", secret + "\n");
    if (chmod("/etc/voider/private/tundup_psk.hex", 0600)) {
        return change_failed();
    }
    operation("working", "STARTING PRIVATE LINK", "55");
    if (run("/usr/local/sbin/voider-sftp-setup slots && rc-service tor start")) {
        return change_failed();
    }
    for (int i = 0; i < 45 && !fs::exists(C.tor_hs_dir + "/hostname"); i++) {
        sleep(1);
    }
    if (!fs::exists(C.tor_hs_dir + "/hostname") ||
        run("/usr/local/sbin/voider-sftp-setup publish-identity && sshd -t")) {
        return change_failed();
    }
    operation("working", "SAVING CLEAN STATE", "90");
    if (persist("FACTORY RESET")) {
        return change_failed();
    }
    fs::remove(changing);
    if (run("rc-service sshd start && rc-service voider start")) {
        operation("failed", "RESET FAILED");
        return 82;
    }
    operation("done", "RESET COMPLETE");
    return 0;
} catch (const std::exception&) {

    return change_failed();
}

static int safe_shutdown(bool reboot = false) {
    if (root()) {
        return 1;
    }
    operation("working", reboot ? "SAVING AND RESTARTING" : "SAVING AND POWERING OFF", "50");
    if (!fs::exists(changing) && !fs::exists("/run/voider/restore-pending") && persist()) {
        operation("failed", "STATE SAVE FAILED");
        return 72;
    }
    run("sync");
    // Fill the physical framebuffer with black and request panel power-down
    // immediately before shutdown. The UI has already shown POWERING OFF
    // while the curated state commit was running.
    run("/usr/local/sbin/voider-ui --blank >/dev/null 2>&1 || true");
    return run(reboot ? "/sbin/reboot" : "/sbin/poweroff");
}

static int status() {
    auto network = vu::fields(C.wan_status);
    auto contacts = vc::contacts(C);
    std::cout << "PHONE_IF " << C.phone_if << "\nWAN_IF " << C.wan_if << "\nCONNECTIONS "
              << contacts.size() << "\n";
    std::cout << "MANAGEMENT_SSH "
              << (valid_admin_key(C.admin_auth_keys) ? (C.admin_ssh_lan ? "ON" : "OFF") : "NO_KEY")
              << "\n";
    std::cout << "DHCP " << C.dhcp_enabled << "\nWAN_STATE " << network["STATE"] << "\n";
    std::cout << "PATHS_AVAILABLE " << vta::canonical(C.transports_available) << "\n";
    std::cout << "WAN_CARRIER " << network["CARRIER"] << "\nWAN_ROUTE " << network["ROUTE"] << "\n";
    std::cout << "IPV6_READY " << network["IPV6_READY"] << "\nPHONE_REACHABLE "
              << vu::fields(C.phone_status)["REACHABLE"] << "\n";
    for (const auto& x : contacts) {
        std::cout << "CONTACT " << x.role << " " << x.slot << " " << x.name << " DIAL " << x.dial_ip
                  << "\n";
    }
    std::cout << cap("/usr/local/sbin/voider-integrity stateprint 2>/dev/null") << "\n";
    return 0;
}

static int support() {
    bool os = vu::fields("/run/voider/integrity.status")["STATE"] == "match";
    auto network = vu::fields(C.wan_status);
    bool wan = network["CARRIER"] == "up" && network["ROUTE"] == "ok";
    bool phone = vu::fields(C.phone_status)["REACHABLE"] == "yes";
    int peers = atoi(vu::fields(C.status)["total_connected"].c_str());
    std::cout << "SUPPORT_CODE V2-" << (os ? 'O' : 'X') << (wan ? 'N' : 'X') << (phone ? 'P' : 'X')
              << "-" << (peers ? "C" : "W") << "\n";
    std::cout << "OS " << (os ? "OK" : "CHECK") << " NETWORK " << (wan ? "OK" : "CHECK")
              << " PHONE " << (phone ? "OK" : "CHECK") << "\n";
    return 0;
}

#ifdef VOIDER_DEVELOPMENT
#include "../dev/main.inc"
#endif

int main(int ac, char** av) {
    C = cfg();
    std::string c = ac > 1 ? av[1] : "status";
#ifdef VOIDER_DEVELOPMENT
    if (c == "selftest") {
        return selftest();
    }
#endif
    if (c == "status") {
        return status();
    }
    if (c == "support") {
        return support();
    }
    if (c == "show-onion") {
        return std::cout << read1(C.node_onion) << "\n", 0;
    }
    vr::Lock control("/run/voider/control.lock");
    if (!control.held()) {
        std::cerr << "MAIN_BUSY another action is running\n";
        return 75;
    }
    if ((fs::exists(changing) || fs::exists("/run/voider/restore-pending")) && c != "poweroff") {
        operation("failed", "STATE SAVE FAILED");
        return 74;
    }
    if (c == "usb-select" && ac >= 3) {
        return run("/usr/local/sbin/voider-usb select " + shq(av[2]));
    }
    if (c == "language-save" && ac == 3) {
        return language_save(av[2]);
    }
    if (c == "pair-export") {
        return pair_export();
    }
    if (c == "admin-key-new") {
        return admin_key_new();
    }
    if (c == "admin-key-revoke") {
        return admin_key_revoke();
    }
    if (c == "admin-ssh-enable") {
        return admin_ssh_set(true);
    }
    if (c == "admin-ssh-disable") {
        return admin_ssh_set(false);
    }
    if (c == "import-device" && ac >= 3) {
        return import_device(av[2]);
    }
    if (c == "remove" && ac >= 4) {
        return remove_contact(av[2], atoi(av[3]));
    }
    if (c == "reset-connection" && ac == 4) {
        return reset_connection(av[2], av[3]);
    }
    if (c == "network-recover") {
        return network_recover();
    }
    if (c == "paths-apply" && ac == 3) {
        return paths_apply(av[2]);
    }
    if (c == "backup" && ac >= 4) {
        return backup(av[2], av[3]);
    }
    if (c == "factory-reset") {
        return factory_reset();
    }
    if (c == "poweroff") {
        return safe_shutdown();
    }
    if (c == "reboot") {
        return safe_shutdown(true);
    }
    std::cerr
        << "usage: voider-main language-save en|de|bg|status|support|usb-select erase|read|pair-export|"
           "admin-key-new|admin-key-revoke|admin-ssh-enable|admin-ssh-disable|"
           "import-device DEVICE|remove ROLE SLOT|"
           "network-recover|paths-apply LIST|backup DEVICE TOKEN|factory-reset|poweroff|reboot|reset-connection ROLE ID\n";
    return 2;
}
