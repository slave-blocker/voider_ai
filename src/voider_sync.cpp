// Strict, bounded SFTP client for CAP2's per-XID mailbox records.

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "voider_peer.hpp"
#include "voider_config.hpp"
#include "voider_util.hpp"
#include "voider_runtime.hpp"

#include "voider_mailbox.hpp"
#include "voider_transport_protocol.hpp"

using vu::shq;

namespace fs = std::filesystem;

static bool regular_private_key(const fs::path& path) {
    struct stat status{};
    return lstat(path.c_str(), &status) == 0 && S_ISREG(status.st_mode) && status.st_nlink == 1;
}

static int transfer(const Cfg& c, const PeerConfig& peer, const std::string& role, int id, int slot,
                    const std::string& batch) {
    auto onion = peer.get("SFTP_ONION"), key = peer.get("SFTP_KEY");
    auto hosts = peer.get("KNOWN_HOSTS"), user = peer.get("SFTP_USER");
    std::string expected = vmb::user("client", slot);
    if (onion.empty() || !vmb::slot_ok(slot) || user != expected || !regular_private_key(key) ||
        hosts.empty()) {
        std::cerr << "SYNC_ERROR incomplete pairing-bound SFTP identity for " << role << '/' << id
                  << '\n';
        return 5;
    }
    fs::path directory = fs::path(c.sync) / role / std::to_string(id);
    fs::create_directories(directory);
    vmb::prune_sync(c, role, id);
    fs::path batch_file = directory / (".batch-" + std::to_string(getpid()));
    std::ofstream script(batch_file, std::ios::trunc);
    script << batch;
    script.close();
    if (!script) {
        fs::remove(batch_file);
        return 5;
    }
    // A Tor onion SFTP round trip can exceed 20 seconds even after the
    // transfer succeeds. Keep the operation bounded without discarding it.
    std::string command =
        "timeout 35 sftp -q -b " + shq(batch_file.string()) +
        " -oBatchMode=yes -oConnectTimeout=10 -oConnectionAttempts=1" + " -oProxyCommand=" +
        shq("nc -x " + c.socks_host + ":" + std::to_string(c.socks_port) + " -X 5 %h %p") +
        " -oStrictHostKeyChecking=yes -oUserKnownHostsFile=" + shq(hosts) + " -i " + shq(key) +
        ' ' + user + '@' + shq(onion);
    int status = std::system(command.c_str());
    fs::remove(batch_file);
    int rc = status >= 0 && WIFEXITED(status) ? WEXITSTATUS(status) : 126;
    if (rc) {
        std::cerr << "SYNC_ERROR SFTP transfer failed for " << role << '/' << id << '\n';
    }
    return rc;
}

static fs::path local_path(const Cfg& c, const std::string& role, int id, const std::string& xid,
                           const std::string& kind, const std::string& suffix) {
    return fs::path(c.sync) / role / std::to_string(id) / (xid + '.' + kind + suffix);
}

static bool validated_record(const Cfg& c, const fs::path& path, const std::string& kind,
                             const std::string& xid, int slot) {
    if (!vmb::valid_file(c, path, vmb::FileState::Complete)) {
        return false;
    }
    std::ifstream file(path, std::ios::binary);
    std::string body{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
    const auto record = vtp::parse_record(trim(body));
    return vtp::matches_record(record, kind, xid, slot);
}

static int cap2(const Cfg& c, const std::string& action, const std::string& role, int id,
                const std::string& kind, const std::string& xid, const std::string& payload) {
    bool put = action == "cap2-put";
    if (!vmb::xid(xid) || (put && (kind != "offer" && kind != "ready")) ||
        (!put && kind != "answer")) {
        return 2;
    }
    PeerConfig peer(c, role, id);
    int slot = peer.certificate_slot(role, id);
    if (!vmb::slot_ok(slot)) {
        return 2;
    }
    fs::path directory = fs::path(c.sync) / role / std::to_string(id);
    fs::create_directories(directory);
    std::string remote = std::string(put ? "/in/" : "/out/") + xid + '.' + kind;
    if (put) {
        if (payload.empty() || payload.size() + 1 > (size_t)c.mailbox_record_bytes ||
            payload.find('\n') != std::string::npos) {
            return 2;
        }
        fs::path local = local_path(c, role, id, xid, kind, ".local");
        std::ofstream out(local, std::ios::trunc);
        out << payload << '\n';
        out.close();
        chmod(local.c_str(), 0600);
        if (!out || !validated_record(c, local, kind, xid, slot)) {
            fs::remove(local);
            return 2;
        }
        std::string nonce = vtp::random_hex(8);
        if (nonce.empty()) {
            return 2;
        }
        std::string temporary = "/in/." + xid + '.' + kind + '.' + nonce + ".tmp";
        int rc = transfer(c, peer, role, id, slot,
                          "put " + local.string() + ' ' + temporary + "\nrename " + temporary +
                              ' ' + remote + "\n");
        fs::remove(local);
        return rc;
    }
    fs::path final = local_path(c, role, id, xid, kind, ".remote");
    fs::path temporary = local_path(c, role, id, xid, kind, ".partial");
    fs::remove(final);
    fs::remove(temporary);
    int rc = transfer(c, peer, role, id, slot, "get " + remote + ' ' + temporary.string() + "\n");
    // A complete, authenticated-shape record can arrive just before the
    // bounded SSH process times out while closing. CAP2 still verifies HMAC
    // and offer/answer correlation before it can advance.
    if (!validated_record(c, temporary, kind, xid, slot)) {
        fs::remove(temporary);
        return rc ? rc : 6;
    }
    std::error_code error;
    fs::rename(temporary, final, error);
    if (error) {
        fs::remove(temporary);
        return 6;
    }
    if (rc) {
        std::cerr << "SYNC_NOTICE validated record survived late SFTP failure for " << role << '/'
                  << id << '\n';
    }
    return 0;
}

#ifdef VOIDER_DEVELOPMENT
#include "../dev/sync.inc"
#endif

int main(int argc, char** argv) {
    umask(0077);
    if (!vr::guard_parent()) {
        return 1;
    }
#ifdef VOIDER_DEVELOPMENT
    if (argc == 2 && std::string(argv[1]) == "selftest") {
        return selftest();
    }
#endif
    if (argc < 6) {
        return 2;
    }
    Cfg c = cfg();
    std::string action = argv[1], role = argv[2], kind = argv[4], xid = argv[5];
    int id = toi(argv[3], 0);
    if ((role != "client" && role != "server") || id < 2 || id > 254) {
        return 2;
    }
    if (action == "cap2-put") {
        return argc == 7 ? cap2(c, action, role, id, kind, xid, argv[6]) : 2;
    }
    if (action == "cap2-get") {
        return argc == 6 ? cap2(c, action, role, id, kind, xid, "") : 2;
    }
    return 2;
}
