// CAP2 is the remote rendezvous protocol. LAN discovery is deliberately
// separate so a same-LAN call never waits for Tor, SFTP, DNS, or public-IP
// discovery.

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <string>
#include <thread>
#include <vector>

#include "voider_peer.hpp"
#include "voider_config.hpp"
#include "voider_util.hpp"
#include "voider_runtime.hpp"

#include "voider_mailbox.hpp"
#include "voider_transport_allowlist.hpp"
#include "voider_transport_protocol.hpp"
#include "voider_wan_ipv6.hpp"

using vu::read1;

namespace fs = std::filesystem;
using vtp::Record;
static Cfg C;

static std::string pair_secret(const std::string& role, int id) {
    return read1(PeerConfig(C, role, id).secret_path(C, role, id));
}

static std::string record_mac(const Record& record, const std::string& secret) {
    Record unsigned_record = record;
    unsigned_record.fields.erase("AUTH");
    return vtp::hmac256(secret, "voider-cap2-v2|" + vtp::serialize(unsigned_record));
}

static bool authenticate(const Record& record, const std::string& secret) {
    return !secret.empty() && vtp::same_mac(record.get("AUTH"), record_mac(record, secret));
}

static void sign(Record& record, const std::string& role, int id) {
    std::string secret = pair_secret(role, id);
    if (secret.empty()) {
        record.error = "missing pair secret";
    } else {
        record.fields["AUTH"] = record_mac(record, secret);
    }
}

static std::string node_onion() {
    auto onion = read1(C.node_onion);
    return onion.empty() ? read1(C.sync_onion) : onion;
}

static Record local_record(const std::string& type, const std::string& role, int id,
                           const std::string& xid) {
    Record out;
    std::string p4 = read1(C.pubip_file);
    std::string p6 = vwan6::current(C);
    PeerConfig peer(C, role, id);
    int cert_slot = peer.certificate_slot(role, id);
    auto wg = peer.wg_port(role, id);
    auto hp = role == "client" ? 20000 + cert_slot : wg;
    auto onion = node_onion();
    std::string available = vta::canonical(C.transports_available);

    // Fixed compatibility descriptors for wire-v8 peers, never configuration.
    out.fields = {
        {"AEAD", "none"},
        {"AVAILABLE", available},
        {"CERT_SLOT", std::to_string(cert_slot)},
        {"HP4_PORT", std::to_string(hp)},
        {"HP6_PORT", std::to_string(hp)},
        {"MAILBOX_USER", vmb::user("client", cert_slot)},
        {"PUB4", vu::ipv4(p4) ? p4 : ""},
        {"PUB6", p6},
        {"SCHED", "dup"},
        {"SFTP_ONION", onion},
        {"TUNMODE", "fp-only"},
        {"TUNPORT", peer.get("TORPORT", std::to_string(C.tundup_torport_base + cert_slot))},
        {"TUN_ONION", onion},
        {"TYPE", type},
        {"V", "2"},
        {"WG4", std::to_string(wg)},
        {"WG6", std::to_string(wg)},
        {"XID", xid}};
    auto key = peer.get("SERVER_PUBLIC_KEY");
    if (role == "client" && key.empty()) {
        key = read1("/etc/voider/private/wg0.pub");
    }
    out.fields["SERVER_PUBLIC_KEY"] = key;
    return out;
}

static std::string plan(const Record& offer, const Record& answer) {
    std::string out;
    auto add = [&](const std::string& method) {
        if (!out.empty()) {
            out += ',';
        }
        out += method;
    };
    std::string a = offer.get("AVAILABLE"), b = answer.get("AVAILABLE");
    for (size_t i = 2; i < vta::TOKENS.size(); i++) {
        if (vta::common(a, b, vta::TOKENS[i])) {
            add(vta::TOKENS[i]);
        }
    }
    return out;
}

static Record make_offer(const std::string& role, int id) {
    Record offer = local_record("OFFER", role, id, vtp::random_hex(16));
    sign(offer, role, id);
    return offer;
}

static Record make_answer(const std::string& role, int id, const Record& offer) {
    Record answer = local_record("ANSWER", role, id, offer.get("XID"));
    answer.fields["OFFER_HASH"] = vtp::sha256(vtp::serialize(offer));
    answer.fields["PLAN"] = plan(offer, answer);
    sign(answer, role, id);
    return answer;
}

static Record make_ready(const std::string& role, int id, const Record& offer,
                         const Record& answer) {
    Record ready;
    ready.fields = {{"ANSWER_HASH", vtp::sha256(vtp::serialize(answer))},
                    {"CERT_SLOT", offer.get("CERT_SLOT")},
                    {"OFFER_HASH", vtp::sha256(vtp::serialize(offer))},
                    {"TYPE", "READY"},
                    {"V", "2"},
                    {"XID", offer.get("XID")}};
    sign(ready, role, id);
    return ready;
}

static int sync_command(const std::string& action, const std::string& role, int id,
                        const std::string& kind, const std::string& xid,
                        const std::string& payload = "") {
    pid_t child = fork();
    if (child < 0) {
        return 125;
    }
    if (child == 0) {
        int nullfd = open("/dev/null", O_WRONLY);
        if (nullfd >= 0) {
            dup2(nullfd, STDOUT_FILENO);
            close(nullfd);
        }
        std::string sid = std::to_string(id);
        if (payload.empty()) {
            execl("/usr/local/sbin/voider-sync", "voider-sync", action.c_str(), role.c_str(),
                  sid.c_str(), kind.c_str(), xid.c_str(), (char*)nullptr);
        } else {
            execl("/usr/local/sbin/voider-sync", "voider-sync", action.c_str(), role.c_str(),
                  sid.c_str(), kind.c_str(), xid.c_str(), payload.c_str(), (char*)nullptr);
        }
        _exit(127);
    }
    int status = 0;
    pid_t waited;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited != child) {
        return 126;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : 126;
}

static fs::path local_sync_file(const std::string& role, int id, const std::string& kind,
                                const std::string& xid) {
    return fs::path(C.sync) / role / std::to_string(id) / (xid + '.' + kind + ".remote");
}

static fs::path mailbox(const std::string& role, const std::string& kind, int cert_slot,
                        const std::string& xid) {
    return vmb::record(C, role, cert_slot, kind == "answer" ? "out" : "in", xid, kind);
}

static bool already_consumed(const Record& offer, const Record& previous) {
    return offer.ok() && previous.ok() && offer.get("TYPE") == "OFFER" &&
           previous.get("TYPE") == "OFFER" && offer.get("XID") == previous.get("XID");
}

static bool old_file(const fs::path& path, int seconds) {
    std::error_code error;
    auto changed = fs::last_write_time(path, error);
    return error || fs::file_time_type::clock::now() - changed > std::chrono::seconds(seconds);
}

static bool temporary_name(const std::string& name) {
    if (name.size() < 57 || name.front() != '.' || name.rfind(".tmp") != name.size() - 4) {
        return false;
    }
    size_t first = name.find('.', 1), second = name.find('.', first + 1),
           third = name.find('.', second + 1);
    if (first != 33 || second == std::string::npos || third == std::string::npos) {
        return false;
    }
    std::string kind = name.substr(first + 1, second - first - 1);
    return vmb::xid(name.substr(1, 32)) && (kind == "offer" || kind == "ready") &&
           third == name.size() - 4 && second + 1 < third;
}

static Record read_mailbox(const fs::path& path, const std::string& kind, int slot,
                           const std::string& xid) {
    Record invalid;
    invalid.error = "invalid mailbox record";
    if (!vmb::valid_file(C, path, vmb::FileState::Complete) ||
        path.filename() != xid + '.' + kind) {
        return invalid;
    }
    Record record = vtp::parse_record(read1(path));
    if (!vtp::matches_record(record, kind, xid, slot)) {
        return invalid;
    }
    return record;
}

static void remove_transaction(const std::string& role, int slot, const std::string& xid) {
    for (const auto& kind : {std::string("offer"), std::string("ready"), std::string("answer")}) {
        std::error_code error;
        fs::remove(mailbox(role, kind, slot, xid), error);
    }
}

static std::vector<std::string> pending_offers(const std::string& role, int slot) {
    std::vector<std::pair<fs::file_time_type, std::string>> found;
    std::vector<std::pair<fs::file_time_type, fs::path>> uploads;
    fs::path root = vmb::root(C, role, slot), incoming = root / "in", outgoing = root / "out";
    std::error_code error;
    if (!fs::is_directory(incoming, error) || !fs::is_directory(outgoing, error)) {
        return {};
    }
    for (const auto& entry : fs::directory_iterator(incoming, error)) {
        if (error) {
            break;
        }
        fs::path path = entry.path();
        std::string name = path.filename().string();
        if (temporary_name(name)) {
            // A fresh zero-byte temporary is a normal SFTP upload between
            // open(2) and write(2).  Keep it until the atomic rename, while
            // still rejecting links, oversized files, stale uploads, and a
            // flood beyond the bounded temporary allowance.
            if (!vmb::valid_file(C, path, vmb::FileState::Uploading) || old_file(path, 30)) {
                error.clear();
                fs::remove_all(path, error);
            } else {
                uploads.push_back({fs::last_write_time(path, error), path});
            }
            continue;
        }
        size_t dot = name.find('.');
        std::string xid = dot == std::string::npos ? "" : name.substr(0, dot);
        std::string kind = dot == std::string::npos ? "" : name.substr(dot + 1);
        if (!vmb::xid(xid) || (kind != "offer" && kind != "ready") ||
            old_file(path, C.mailbox_ttl_sec) || !read_mailbox(path, kind, slot, xid).ok()) {
            error.clear();
            fs::remove_all(path, error);
            if (vmb::xid(xid)) {
                remove_transaction(role, slot, xid);
            }
            continue;
        }
        if (kind == "ready" &&
            !read_mailbox(mailbox(role, "offer", slot, xid), "offer", slot, xid).ok()) {
            error.clear();
            fs::remove(path, error);
            continue;
        }
        if (kind == "offer") {
            found.push_back({fs::last_write_time(path, error), xid});
        }
    }
    // Retain the newest uploads, rather than directory iteration order: an
    // interrupted old upload must not displace the currently arriving one.
    std::sort(uploads.begin(), uploads.end(), [](const auto& a, const auto& b) {
        return a.first > b.first;
    });
    while (uploads.size() > (size_t)C.mailbox_max_pending * 2) {
        error.clear();
        fs::remove(uploads.back().second, error);
        uploads.pop_back();
    }
    error.clear();
    for (const auto& entry : fs::directory_iterator(outgoing, error)) {
        if (error) {
            break;
        }
        fs::path path = entry.path();
        std::string name = path.filename().string();
        size_t dot = name.find('.');
        std::string xid = dot == std::string::npos ? "" : name.substr(0, dot);
        if (!vmb::xid(xid) || name.substr(dot + 1) != "answer" ||
            old_file(path, C.mailbox_ttl_sec) || !read_mailbox(path, "answer", slot, xid).ok() ||
            !read_mailbox(mailbox(role, "offer", slot, xid), "offer", slot, xid).ok()) {
            error.clear();
            fs::remove_all(path, error);
        }
    }
    std::sort(found.begin(), found.end(), [](const auto& a, const auto& b) {
        return a.first > b.first;
    });
    while (found.size() > (size_t)C.mailbox_max_pending) {
        remove_transaction(role, slot, found.back().second);
        found.pop_back();
    }
    std::vector<std::string> out;
    for (const auto& item : found) {
        out.push_back(item.second);
    }
    return out;
}

static bool write_mailbox(const fs::path& path, const std::string& line) {
    if (line.empty() || line.size() + 1 > (size_t)C.mailbox_record_bytes) {
        return false;
    }
    std::error_code error;
    if (!fs::is_directory(path.parent_path(), error) || error) {
        return false;
    }
    std::string nonce = vtp::random_hex(8);
    if (nonce.empty()) {
        return false;
    }
    fs::path temporary =
        path.parent_path() / ("." + path.filename().string() + '.' + nonce + ".tmp");
    std::ofstream out(temporary, std::ios::trunc);
    out << line << '\n';
    out.close();
    if (!out) {
        return false;
    }
    if (chmod(temporary.c_str(), 0444)) {
        fs::remove(temporary);
        return false;
    }
    fs::rename(temporary, path, error);
    if (error) {
        fs::remove(temporary);
        return false;
    }
    return true;
}

static int exchange(const std::string& role, int id) {
    Record offer = make_offer(role, id);
    if (!offer.ok() || offer.get("XID").empty()) {
        std::cerr << "CAP2_ERROR random exchange id unavailable\n";
        return 10;
    }
    fs::create_directories(fs::path(C.sync) / role / std::to_string(id));
    std::ofstream(fs::path(C.sync) / role / std::to_string(id) / "last.offer")
        << vtp::serialize(offer) << '\n';
    std::string xid = offer.get("XID");
    int offer_delivery = sync_command("cap2-put", role, id, "offer", xid, vtp::serialize(offer));
    // A bounded SFTP client can time out while its already-delivered record is
    // closing over Tor.  Only a correlated, authenticated ANSWER can advance
    // this exchange, so it is both safer and faster to let that proof decide.
    if (offer_delivery) {
        std::cerr << "CAP2_NOTICE offer SFTP exit=" << offer_delivery
                  << "; awaiting authenticated answer\n";
    }
    for (int attempt = 0; attempt < 3; attempt++) {
        std::this_thread::sleep_for(std::chrono::milliseconds(350));
        if (sync_command("cap2-get", role, id, "answer", xid)) {
            continue;
        }
        fs::path downloaded = local_sync_file(role, id, "answer", xid);
        Record answer = vtp::parse_record(read1(downloaded));
        fs::remove(downloaded);
        if (vtp::correlated(offer, answer) && authenticate(answer, pair_secret(role, id))) {
            Record ready = make_ready(role, id, offer, answer);
            if (!ready.ok()) {
                return 13;
            }
            int ready_delivery =
                sync_command("cap2-put", role, id, "ready", xid, vtp::serialize(ready));
            // The responder authenticates READY before trying a transport and
            // this side still requires a real WG/Tor proof before selection.
            // Therefore a late SFTP exit cannot create a false Up state.
            if (ready_delivery) {
                std::cerr << "CAP2_NOTICE ready SFTP exit=" << ready_delivery
                          << "; deferring confirmation to transport proof\n";
            }
            std::cout << vtp::serialize(answer) << '\n';
            return 0;
        }
    }
    std::cerr << "CAP2_ERROR no correlated answer for xid=" << offer.get("XID") << "\n";
    return 12;
}

static int respond(const std::string& role, int id) {
    int cert_slot = PeerConfig(C, role, id).certificate_slot(role, id);
    fs::create_directories("/run/voider/cap2");
    fs::path accepted = "/run/voider/cap2/" + role + '-' + std::to_string(id) + ".remote";
    Record previous = vtp::parse_record(read1(accepted));
    std::string secret = pair_secret(role, id);
    for (const auto& xid : pending_offers(role, cert_slot)) {
        Record offer =
            read_mailbox(mailbox(role, "offer", cert_slot, xid), "offer", cert_slot, xid);
        if (!offer.ok()) {
            continue;
        }
        if (!authenticate(offer, secret) || already_consumed(offer, previous)) {
            remove_transaction(role, cert_slot, xid);
            continue;
        }
        Record answer =
            read_mailbox(mailbox(role, "answer", cert_slot, xid), "answer", cert_slot, xid);
        if (!vtp::correlated(offer, answer) || !authenticate(answer, secret)) {
            answer = make_answer(role, id, offer);
            if (!write_mailbox(mailbox(role, "answer", cert_slot, xid), vtp::serialize(answer))) {
                std::cerr << "CAP2_ERROR answer mailbox write failed\n";
                return 2;
            }
        }
        Record ready =
            read_mailbox(mailbox(role, "ready", cert_slot, xid), "ready", cert_slot, xid);
        if (!vtp::acknowledged(offer, answer, ready) || !authenticate(ready, secret)) {
            continue;
        }
        Record peer = offer;
        peer.fields["PLAN"] = answer.get("PLAN");
        if (!vr::publish(accepted, vtp::serialize(peer) + "\n")) {
            return 2;
        }
        remove_transaction(role, cert_slot, xid);
        std::cout << vtp::serialize(peer) << '\n';
        return 0;
    }
    return 1;
}

#ifdef VOIDER_DEVELOPMENT
#include "../dev/cap2.inc"
#endif

int main(int argc, char** argv) {
    C = cfg();
    if (!vr::guard_parent()) {
        return 1;
    }
#ifdef VOIDER_DEVELOPMENT
    if (argc == 2 && std::string(argv[1]) == "selftest") {
        return selftest();
    }
#endif
    if (argc < 4) {
        std::cerr << "usage: voider-cap2 exchange|respond|print ROLE ID\n";
        return 2;
    }
    std::string action = argv[1], role = argv[2];
    int id = toi(argv[3], 0);
    if ((role != "client" && role != "server") || id < 2 || id > 254) {
        return 2;
    }
    if (action == "exchange") {
        return exchange(role, id);
    }
    if (action == "respond") {
        return role == "client" ? respond(role, id) : 2;
    }
    if (action == "print") {
        Record offer = make_offer(role, id);
        std::cout << vtp::serialize(offer) << '\n';
        return offer.ok() && !offer.get("XID").empty() ? 0 : 1;
    }
    return 2;
}
