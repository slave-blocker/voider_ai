/* One NETLINK_NETFILTER socket per network namespace. Linux UAPI only. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <grp.h>
#include <linux/capability.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <linux/netlink.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <string.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <time.h>
#include "voider_addresses.h"
#include "voider_sip.h"

#define QUEUE_MSG(op) ((NFNL_SUBSYS_QUEUE << 8) | (op))
#define MAX_COPY (UINT16_MAX - NLA_HDRLEN)
static struct sip_routes routes;
static volatile sig_atomic_t running = 1;

static void stop(int sig) {
    (void)sig;
    running = 0;
}

static int subscribe(int fd, unsigned queue, unsigned seq) {
    struct {
        struct nlmsghdr nl;
        struct nfgenmsg nf;
        struct nlattr command;
        struct nfqnl_msg_config_cmd bind;
        struct nlattr settings;
        struct nfqnl_msg_config_params params;
        uint8_t pad[3];
    } msg = {.nl = {sizeof msg, QUEUE_MSG(NFQNL_MSG_CONFIG), NLM_F_REQUEST | NLM_F_ACK, seq, 0},
             .nf = {AF_UNSPEC, NFNETLINK_V0, htons(queue)},
             .command = {NLA_HDRLEN + sizeof msg.bind, NFQA_CFG_CMD},
             .bind = {.command = NFQNL_CFG_CMD_BIND},
             .settings = {NLA_HDRLEN + sizeof msg.params, NFQA_CFG_PARAMS},
             .params = {htonl(MAX_COPY), NFQNL_COPY_PACKET}};

    return send(fd, &msg, sizeof msg, 0) == sizeof msg;
}

/* Write the replacement directly into the verdict. nla_len includes its header. */
static struct verdict {
    struct nlmsghdr nl;
    struct nfgenmsg nf;
    struct nlattr header;
    struct nfqnl_msg_verdict_hdr verdict;
    struct nlattr data;
    uint8_t bytes[65536];
} reply;

static int packet(const struct nlmsghdr* nl) {
    if (nl->nlmsg_type != QUEUE_MSG(NFQNL_MSG_PACKET) ||
        nl->nlmsg_len < NLMSG_LENGTH(sizeof(struct nfgenmsg))) {
        return 0;
    }
    struct nfgenmsg nf;
    memcpy(&nf, NLMSG_DATA(nl), sizeof nf);
    if (nf.nfgen_family != AF_INET || nf.version != NFNETLINK_V0) {
        return 0;
    }
    unsigned queue = ntohs(nf.res_id);
    enum sip_path path;
    if (routes.slot) {
        if (queue != SERVER_QUEUE_BASE + (unsigned)routes.slot) {
            return 0;
        }
        path = IMPORTED;
    } else if (queue == CLIENT_QUEUE) {
        path = FROM_CLIENT;
    } else if (queue == PHONE_QUEUE) {
        path = FROM_PHONE;
    } else {
        return 0;
    }

    const uint8_t *p = (const uint8_t*)NLMSG_DATA(nl) + sizeof nf, *payload = NULL;
    size_t left = nl->nlmsg_len - NLMSG_LENGTH(sizeof nf), len = 0;
    uint32_t id = 0, original = 0;
    int seen = 0;
    while (left) {
        struct nlattr a;
        if (left < NLA_HDRLEN) {
            return 0;
        }
        memcpy(&a, p, sizeof a);
        /* Linux can omit alignment bytes at the very end of a packet. */
        size_t step = a.nla_len == left ? left : NLA_ALIGN((unsigned)a.nla_len);
        if (a.nla_len < NLA_HDRLEN || step > left) {
            return 0;
        }
        size_t size = a.nla_len - NLA_HDRLEN;
        const uint8_t* value = p + NLA_HDRLEN;
        switch (a.nla_type & NLA_TYPE_MASK) {
            case NFQA_PACKET_HDR:
                if (seen || size != sizeof(struct nfqnl_msg_packet_hdr)) {
                    return 0;
                }
                memcpy(&id, value, sizeof id); /* already in network order */
                seen = 1;
                break;
            case NFQA_PAYLOAD:
                if (payload) {
                    return 0;
                }
                payload = value;
                len = size;
                break;
            case NFQA_CAP_LEN:
                if (original || size != sizeof original) {
                    return 0;
                }
                memcpy(&original, value, sizeof original);
                original = ntohl(original);
                if (!original) {
                    return 0;
                }
                break;
        }
        p += step;
        left -= step;
    }
    if (!seen) {
        return 0;
    }
    int n = -1;
    if (payload && (!original || original == len)) {
        n = sip_packet(&routes, path, payload, len, reply.bytes);
    }
    if (n > MAX_COPY) {
        n = -1;
    }
    size_t total = offsetof(struct verdict, data);
    if (n > 0) {
        size_t padded = NLA_ALIGN(n);
        memset(reply.bytes + n, 0, padded - n);
        reply.data = (struct nlattr){NLA_HDRLEN + n, NFQA_PAYLOAD};
        total += NLA_HDRLEN + padded;
    }
    reply.nl = (struct nlmsghdr){total, QUEUE_MSG(NFQNL_MSG_VERDICT), NLM_F_REQUEST, 0, 0};
    reply.nf = nf;
    reply.header = (struct nlattr){NLA_HDRLEN + sizeof reply.verdict, NFQA_VERDICT_HDR};
    reply.verdict = (struct nfqnl_msg_verdict_hdr){htonl(n < 0 ? NF_DROP : NF_ACCEPT), id};
    return 1;
}

/* Packets can arrive between the two setup acknowledgements. */
static int receive_messages(int fd, unsigned* pending) {
    static union {
        struct nlmsghdr nl;
        uint8_t bytes[65536 + 8192];
    } buf;
    struct sockaddr_nl from = {0};
    socklen_t size = sizeof from;
    ssize_t n = recvfrom(fd, buf.bytes, sizeof buf, MSG_TRUNC, (struct sockaddr*)&from, &size);
    if (n < 0) {
        return errno == EINTR || errno == EAGAIN;
    }
    if (size != sizeof from || from.nl_family != AF_NETLINK || from.nl_pid != 0) {
        return 1;
    }
    if (n <= 0 || (size_t)n > sizeof buf) {
        return 0;
    }
    const struct nlmsghdr* nl = &buf.nl;
    while (n) {
        if (!NLMSG_OK(nl, n)) {
            return 0;
        }
        if (nl->nlmsg_len != n && NLMSG_ALIGN(nl->nlmsg_len) > (size_t)n) {
            return 0;
        }
        if (nl->nlmsg_type == NLMSG_ERROR) {
            struct nlmsgerr ack;
            if (nl->nlmsg_len < NLMSG_LENGTH(sizeof ack)) {
                return 0;
            }
            memcpy(&ack, NLMSG_DATA(nl), sizeof ack);
            unsigned seq = nl->nlmsg_seq;
            if (ack.error || seq < 1 || seq > 2 || !(*pending & seq) || ack.msg.nlmsg_seq != seq ||
                ack.msg.nlmsg_type != QUEUE_MSG(NFQNL_MSG_CONFIG)) {
                return 0;
            }
            *pending &= ~seq;
        } else if (!packet(nl) || send(fd, &reply, reply.nl.nlmsg_len, 0) != reply.nl.nlmsg_len) {
            return 0;
        }
        if (nl->nlmsg_len == n) {
            break;
        }
        nl = NLMSG_NEXT(nl, n);
    }
    return 1;
}

static int restrict_worker(pid_t parent) {
    struct passwd* user = getpwnam("nobody");
    if (!user || !user->pw_uid || !user->pw_gid) {
        return 0;
    }
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct caps[2] = {0};
    caps[0].permitted = caps[0].effective = 1u << CAP_NET_ADMIN;
    return !prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) && !prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) &&
           !setgroups(0, NULL) && !setgid(user->pw_gid) && !setuid(user->pw_uid) &&
           !syscall(SYS_capset, &h, caps) && !prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) &&
           (!parent || (parent > 1 && !prctl(PR_SET_PDEATHSIG, SIGTERM) && getppid() == parent));
}

static long long now_ms(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) {
        return -1;
    }
    return t.tv_sec * 1000LL + t.tv_nsec / 1000000;
}

static int healthy(void) {
    FILE* f = fopen("/run/voider/nfqd.status", "r");
    if (!f) {
        return 0;
    }
    long long t = 0, now = now_ms();
    int ok =
        fscanf(f, "updated_monotonic_ms=%lld", &t) == 1 && t > 0 && t <= now && now - t <= 5000;
    fclose(f);
    return ok;
}

static int slot(const char* text) {
    if (!*text || strlen(text) > 3 || strspn(text, "0123456789") != strlen(text)) {
        return 0;
    }
    int i = atoi(text);
    return i >= 2 && i <= 254 ? i : 0;
}

int main(int argc, char** argv) {
    if (argc == 2 && !strcmp(argv[1], "--healthcheck")) {
        return !healthy();
    }
    if (argc == 2 && !strcmp(argv[1], "--self-test")) {
        uint8_t truncated[20] = {0};
        return sip_packet(&routes, FROM_PHONE, truncated, sizeof truncated, reply.bytes) != -1;
    }
    pid_t parent = getenv("VOIDER_OWNED_CHILD") ? getppid() : 0;
    char suffix[24] = "", path[96];
    if (argc == 4 && !strcmp(argv[1], "--netns-server")) {
        routes.slot = slot(argv[2]);
        routes.certificate = slot(argv[3]);
        if (!routes.slot || !routes.certificate) {
            return 2;
        }
        snprintf(suffix, sizeof suffix, "-server-%d", routes.slot);
    } else if (argc != 1) {
        return 2;
    }
    snprintf(path, sizeof path, "/run/voider/nfqd%s.lock", suffix);
    int lock = open(path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (lock < 0 || flock(lock, LOCK_EX | LOCK_NB)) {
        return 1;
    }
    snprintf(path, sizeof path, "/run/voider/nfqd%s.status", suffix);
    int status = open(path, O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (status < 0) {
        return 1;
    }
    uint32_t seed = boot_seed();
    if (!seed) {
        return 1;
    }
    for (int i = 2; i <= 254; i++) {
        routes.client[i] = alias_ip(seed, 0, i);
        routes.server[i] = alias_ip(seed, 1, i);
    }
    signal(SIGTERM, stop);
    signal(SIGINT, stop);
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_NETFILTER);
    struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
    if (fd < 0 || connect(fd, (struct sockaddr*)&kernel, sizeof kernel)) {
        return 1;
    }
    if (!restrict_worker(parent)) {
        return 3;
    }
    unsigned pending = routes.slot ? 1 : 3;
    if (!subscribe(fd, routes.slot ? SERVER_QUEUE_BASE + routes.slot : CLIENT_QUEUE, 1) ||
        (!routes.slot && !subscribe(fd, PHONE_QUEUE, 2))) {
        return 2;
    }
    long long deadline = now_ms() + 3000, next = 0;
    while (running) {
        long long now = now_ms();
        if (now < 0 || (pending && now >= deadline)) {
            break;
        }
        if (!pending && now >= next) {
            char stamp[64];
            int len = snprintf(stamp, sizeof stamp, "updated_monotonic_ms=%lld\n", now);
            if (pwrite(status, stamp, len, 0) != len) {
                break;
            }
            next = now + 1000;
        }
        struct pollfd input = {fd, POLLIN, 0};
        int ready = poll(&input, 1, 1000);
        if (ready < 0 && errno == EINTR) {
            continue;
        }
        if (ready < 0 || (input.revents & (POLLERR | POLLHUP | POLLNVAL))) {
            break;
        }
        if (ready && !receive_messages(fd, &pending)) {
            break;
        }
    }
    return ftruncate(status, 0) || running;
}
