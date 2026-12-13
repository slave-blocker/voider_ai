#pragma once
#include <arpa/inet.h>
#include <cstring>
#include <chrono>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <string>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>

// A socket retains its creation namespace. Switch only this worker thread,
// restore it before doing any other work and close the socket after the proof.
inline int proof_socket(const std::string& ns) {
    int home = -1;
    if (!ns.empty()) {
        home = open("/proc/thread-self/ns/net", O_RDONLY | O_CLOEXEC);
        int target = open(ns.c_str(), O_RDONLY | O_CLOEXEC);
        bool entered = home >= 0 && target >= 0 && setns(target, CLONE_NEWNET) == 0;
        if (target >= 0) {
            close(target);
        }
        if (!entered) {
            if (home >= 0) {
                close(home);
            }
            return -1;
        }
    }
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_ICMP);
    if (home >= 0) {
        if (setns(home, CLONE_NEWNET)) {
            _exit(1); // OpenRC restarts in the original namespace
        }
        close(home);
    }
    return fd;
}

inline bool echo_probe(const std::string& ns, const std::string& iface, const std::string& ip,
                       int seconds) {
    using Time = std::chrono::steady_clock;
    int fd = proof_socket(ns);
    if (fd < 0) {
        return false;
    }

    struct Close {
        int fd;

        ~Close() {
            close(fd);
        }
    } close_fd{fd};

    sockaddr_in peer{};
    peer.sin_family = AF_INET;
    unsigned char request[16] = {8}, reply[17];
    if (inet_pton(AF_INET, ip.c_str(), &peer.sin_addr) != 1 ||
        setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, iface.c_str(), iface.size() + 1) ||
        connect(fd, (sockaddr*)&peer, sizeof peer) || getrandom(request + 6, 10, 0) != 10 ||
        send(fd, request, sizeof request, 0) != sizeof request) {
        return false;
    }
    auto end = Time::now() + std::chrono::seconds(seconds);
    pollfd input{fd, POLLIN, 0};
    for (;;) {
        auto left =
            std::chrono::duration_cast<std::chrono::milliseconds>(end - Time::now()).count();
        if (left <= 0) {
            return false;
        }
        int n = poll(&input, 1, left);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0 || !(input.revents & POLLIN)) {
            return false;
        }
        if (recv(fd, reply, sizeof reply, 0) == sizeof request && !reply[0] && !reply[1] &&
            !memcmp(request + 6, reply + 6, 10)) {
            return true;
        }
    }
}
