#pragma once
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/random.h>
#include <unistd.h>

#define VOIDER_SEED "/run/voider/fakeip.seed"

enum { CLIENT_QUEUE = 10, PHONE_QUEUE = 12, SERVER_QUEUE_BASE = 1000 };

/* Publish a complete, private seed once per boot, even on concurrent starts. */
static inline uint32_t boot_seed(void) {
    int fd = open(VOIDER_SEED, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0 && errno == ENOENT) {
        uint32_t seed;
        if (getrandom(&seed, sizeof seed, 0) != sizeof seed || !seed) {
            return 0;
        }
        char tmp[] = VOIDER_SEED ".XXXXXX";
        fd = mkstemp(tmp);
        if (fd < 0) {
            return 0;
        }
        int ok = dprintf(fd, "%u\n", seed) > 0;
        if (close(fd)) {
            ok = 0;
        }
        if (ok) {
            ok = !link(tmp, VOIDER_SEED) || errno == EEXIST;
        }
        unlink(tmp);
        if (!ok) {
            return 0;
        }
        fd = open(VOIDER_SEED, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    }
    if (fd < 0) {
        return 0;
    }
    char text[12];
    ssize_t n = read(fd, text, sizeof text);
    close(fd);
    if (n < 2 || n > 11 || text[n - 1] != '\n') {
        return 0;
    }
    uint64_t value = 0;
    for (int i = 0; i < n - 1; i++) {
        if (text[i] < '0' || text[i] > '9') {
            return 0;
        }
        value = value * 10 + text[i] - '0';
    }
    return value <= UINT32_MAX ? (uint32_t)value : 0;
}

/* 253 = 11 * 23. Enumerate the 220 units modulo 253, all invertible. */
static inline int multiplier(unsigned n) {
    n %= 220;
    for (int a = 1;; ++a) {
        if (a % 11 && a % 23 && n-- == 0) {
            return a;
        }
    }
}

static inline uint32_t alias_ip(uint32_t seed, int server, int slot) {
    unsigned s = seed ^ (server ? 0x9e3779b9u : 0x51f15eedu);
    int index = (multiplier(s) * (slot - 2) + s / 220 % 253) % 253;
    int base = server ? 10 : 40;
    return 0xac100000u + ((base + index / 10) << 8) + 10 + index % 10;
}
