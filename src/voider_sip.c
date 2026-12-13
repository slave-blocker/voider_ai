// Stateless IPv4/UDP SIP translation. The queue owner supplies private buffers.
#include "voider_sip.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#define PHONE 0xac101355u
#define MASTER 0xac1d0101u
#define CLIENT(x) (0xac1d0001u | ((unsigned)(x) << 8))
#define SERVER(x) (0x0a000101u | ((unsigned)(x) << 16))

static unsigned get16(const uint8_t* p) {
    return (p[0] << 8) | p[1];
}

static void put16(uint8_t* p, unsigned n) {
    p[0] = n >> 8;
    p[1] = n;
}

static uint32_t get32(const uint8_t* p) {
    return get16(p) * 65536u + get16(p + 2);
}

static void put32(uint8_t* p, uint32_t n) {
    put16(p, n >> 16);
    put16(p + 2, n);
}

static unsigned sum(unsigned s, const uint8_t* p, size_t n) {
    for (; n >= 2; n -= 2, p += 2) {
        s += get16(p);
    }
    if (n) {
        s += *p << 8;
    }
    while (s >> 16) {
        s = (s & 65535) + (s >> 16);
    }
    return s;
}

struct pair {
    char from[16], to[16];
};

struct edit {
    uint32_t src, dst;
    struct pair ip[3];
    int count;
};

static void replace(struct edit* e, uint32_t from, uint32_t to) {
    struct pair* p = &e->ip[e->count++];
    from = htonl(from);
    to = htonl(to);
    inet_ntop(AF_INET, &from, p->from, 16);
    inet_ntop(AF_INET, &to, p->to, 16);
}

static int route(const struct sip_routes* r, enum sip_path path, uint32_t src, uint32_t dst,
                 struct edit* e) {
    if (path == IMPORTED) {
        int x = r->slot, s = r->certificate;
        if (x < 2 || x > 254 || s < 2 || s > 254) {
            return -1;
        }
        if (src == PHONE && dst == SERVER(x)) {
            e->src = CLIENT(s);
            e->dst = MASTER;
            replace(e, PHONE, e->src);
            replace(e, r->server[x], MASTER);
            replace(e, dst, MASTER);
        } else if (src == MASTER && dst == CLIENT(s)) {
            // Keep the called identity at the remote certificate index.
            e->src = r->server[x];
            e->dst = PHONE;
            replace(e, MASTER, e->src);
            replace(e, SERVER(x), e->src);
        } else {
            return -1;
        }
        return 1;
    }
    for (int x = 2; x <= 254; x++) {
        if (path == FROM_CLIENT) {
            if (src != CLIENT(x) && src != SERVER(x)) {
                continue;
            }
            e->src = src == CLIENT(x) ? r->client[x] : r->server[x];
            e->dst = PHONE;
            replace(e, src, e->src);
            replace(e, PHONE, e->src);
        } else if (src != PHONE) {
            return -1;
        } else if (dst == r->client[x] || dst == (0x0a010001u | ((unsigned)x << 8))) {
            e->src = MASTER;
            e->dst = CLIENT(x);
            replace(e, PHONE, MASTER);
            replace(e, dst, e->dst);
        } else if (dst == r->server[x]) {
            e->src = PHONE;
            e->dst = SERVER(x); // final edits happen in netnsX
        } else {
            continue;
        }
        return 1;
    }
    return 0; // includes direct 10.X.1.1 handoff
}

struct buffer {
    uint8_t* p;
    size_t n;
};

static int append(struct buffer* b, const void* p, size_t n) {
    if (n > 65535 - b->n) {
        return 0;
    }
    memcpy(b->p + b->n, p, n);
    b->n += n;
    return 1;
}

static int field(const uint8_t* p, size_t n, const char* name) {
    return n == strlen(name) && !strncasecmp((const char*)p, name, n);
}

static int address_field(const uint8_t* p, size_t n) {
    static const char* names[] = {
        "Via",      "v",       "From",     "f",           "To",
        "t",        "Contact", "m",        "Route",       "Record-Route",
        "Refer-To", "r",       "Reply-To", "Referred-By", "P-Asserted-Identity"};
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
        if (field(p, n, names[i])) {
            return 1;
        }
    }
    return 0;
}

static int addr_char(uint8_t c) {
    return isalnum(c) || c == '.' || c == '-' || c == '_';
}

static int edit_line(struct buffer* b, const uint8_t* p, size_t n, const struct edit* e) {
    size_t last = 0;
    for (size_t i = 0; i < n; i++) {
        if (!isdigit(p[i]) || (i && addr_char(p[i - 1]))) {
            continue;
        }
        for (int j = 0; j < e->count; j++) {
            const struct pair* pair = &e->ip[j];
            size_t k = strlen(pair->from);
            if (k > n - i || memcmp(p + i, pair->from, k) || (i + k < n && addr_char(p[i + k]))) {
                continue;
            }
            if (!append(b, p + last, i - last) || !append(b, pair->to, strlen(pair->to))) {
                return 0;
            }
            last = i + k;
            i = last - 1;
            break;
        }
    }
    return append(b, p + last, n - last);
}

// Never edit opaque headers such as Call-ID or arbitrary message bodies.
static int message(struct buffer* b, const uint8_t* p, size_t n, const struct edit* e) {
    int first = 1, body = 0, sdp = 0, edit = 0;
    size_t digits = 0, width = 0, start = 0, declared = 0;
    while (n) {
        const uint8_t* end = memchr(p, '\n', n);
        size_t span = end ? (size_t)(end - p) + 1 : n, len = span - (end != NULL);
        if (len && p[len - 1] == '\r') {
            len--;
        }
        if (body) {
            edit = sdp && len >= 2 && p[1] == '=' && strchr("ocam", p[0]);
        } else if (first) {
            first = 0;
            if (len < 8 || (memcmp(p, "SIP/2.0 ", 8) && memcmp(p + len - 8, " SIP/2.0", 8))) {
                return 0;
            }
            edit = memcmp(p, "SIP/2.0 ", 8) != 0;
        } else if (!len) {
            body = 1;
            edit = 0;
            start = b->n + span;
            if (digits && declared != n - span) {
                return -1;
            }
            if (n - span >= 2 && !memcmp(p + span, "v=", 2)) {
                sdp = 1;
            }
        } else if (p[0] != ' ' && p[0] != '\t') {
            const uint8_t* colon = memchr(p, ':', len);
            if (!colon) {
                return -1;
            }
            size_t key = colon - p, i = key + 1;
            while (key && isblank(p[key - 1])) {
                key--;
            }
            while (i < len && isblank(p[i])) {
                i++;
            }
            edit = address_field(p, key);
            if (field(p, key, "Content-Length") || field(p, key, "l")) {
                if (digits) {
                    return -1;
                }
                digits = b->n + i;
                while (i < len && isdigit(p[i])) {
                    declared = 10 * declared + p[i++] - '0';
                    if (declared > 65535) {
                        return -1;
                    }
                    width++;
                }
                while (i < len && isblank(p[i])) {
                    i++;
                }
                if (!width || i != len) {
                    return -1;
                }
            }
            if (field(p, key, "Content-Type") || field(p, key, "c")) {
                sdp = len - i >= 15 && field(p + i, 15, "application/sdp");
            }
        }
        if (!(edit ? edit_line(b, p, span, e) : append(b, p, span))) {
            return -1;
        }
        p += span;
        n -= span;
    }
    if (!body) {
        return -1;
    }
    if (digits) {
        char text[16];
        size_t used = snprintf(text, sizeof text, "%zu", b->n - start);
        if (used >= sizeof text || b->n - width + used > 65535) {
            return -1;
        }
        memmove(b->p + digits + used, b->p + digits + width, b->n - digits - width);
        memcpy(b->p + digits, text, used);
        b->n = b->n - width + used;
    }
    return 1;
}

int sip_packet(const struct sip_routes* r, enum sip_path path, const uint8_t* p, size_t n,
               uint8_t* out) {
    if (n < 28 || n > 65535 || p[0] >> 4 != 4 || p[9] != 17 || get16(p + 2) != n ||
        (get16(p + 6) & 0x3fff)) {
        return -1;
    }
    size_t h = (p[0] & 15) * 4;
    if (h < 20 || h + 8 > n || get16(p + h + 4) != n - h) {
        return -1;
    }
    if (get16(p + h) != 5060 && get16(p + h + 2) != 5060) {
        return 0;
    }
    struct edit e = {0};
    int rc = route(r, path, get32(p + 12), get32(p + 16), &e);
    if (rc <= 0) {
        return rc;
    }
    memcpy(out, p, h + 8);
    struct buffer b = {out, h + 8};
    rc = message(&b, p + h + 8, n - h - 8, &e);
    if (rc <= 0) {
        return rc;
    }
    put32(out + 12, e.src);
    put32(out + 16, e.dst);
    put16(out + 2, b.n);
    put16(out + 10, 0);
    put16(out + 10, 65535 - sum(0, out, h));
    unsigned udp = b.n - h;
    put16(out + h + 4, udp);
    put16(out + h + 6, 0);
    unsigned check = 65535 - sum(sum(17 + udp, out + 12, 8), out + h, udp);
    put16(out + h + 6, check ? check : 65535);
    return (int)b.n;
}
