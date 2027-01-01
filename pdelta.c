/*
 * PairIP Patcher — on-device PairIP/IdentityCrisis workflow and portable builder
 * Copyright (C) 2026-2027 itsnomy and PairIP Patcher contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * This file is part of PairIP Patcher. It is licensed under the GNU AGPL v3
 * or later; see LICENSE and NOTICE. AGPL Section 7 terms for bundled Reseam
 * and Identity Crisis material apply to that upstream material and are
 * reproduced in NOTICE and THIRD_PARTY_NOTICES.md.
 */

// pdelta.c — portable GDIFF delta maker (compatible with com.nothome.delta.GDiffPatcher)
// build: cc -O2 -o pdelta pdelta.c
// usage: pdelta make <sourceFile> <sourceLimit> <targetFile> <rawGdiffOut>
//
// Source is read from offset 0 up to sourceLimit (the installed APK prefix).
// Output is the raw GDIFF stream (magic + commands + EOF); gzip + header are
// added by gdiff.py so the result matches DeltaTool's .reseam asset format.

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define WINDOW 64
#define STRIDE 64
#define BASE UINT64_C(1099511628211)

typedef struct {
    uint64_t hash;
    uint32_t pos; // UINT32_MAX = empty
} Slot;

typedef struct {
    FILE *f;
    uint8_t buf[1 << 16];
    size_t n;
} Writer;

static void w_flush(Writer *w) {
    if (w->n) {
        if (fwrite(w->buf, 1, w->n, w->f) != w->n) {
            perror("fwrite");
            exit(1);
        }
        w->n = 0;
    }
}

static void w_bytes(Writer *w, const uint8_t *p, size_t n) {
    while (n) {
        size_t room = sizeof(w->buf) - w->n;
        size_t take = n < room ? n : room;
        memcpy(w->buf + w->n, p, take);
        w->n += take;
        p += take;
        n -= take;
        if (w->n == sizeof(w->buf)) w_flush(w);
    }
}

static void w_u8(Writer *w, uint8_t v) { w_bytes(w, &v, 1); }
static void w_u16be(Writer *w, uint16_t v) {
    uint8_t b[2] = {(uint8_t)(v >> 8), (uint8_t)v};
    w_bytes(w, b, 2);
}
static void w_u32be(Writer *w, uint32_t v) {
    uint8_t b[4] = {(uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v};
    w_bytes(w, b, 4);
}

static void emit_literal(Writer *w, const uint8_t *p, size_t n) {
    while (n) {
        size_t chunk = n > 65535 ? 65535 : n;
        if (chunk <= 246) {
            w_u8(w, (uint8_t)chunk);
        } else {
            w_u8(w, 247);
            w_u16be(w, (uint16_t)chunk);
        }
        w_bytes(w, p, chunk);
        p += chunk;
        n -= chunk;
    }
}

static void emit_copy(Writer *w, uint32_t pos, size_t len) {
    while (len) {
        uint32_t chunk = len > 65535 ? 65535 : (uint32_t)len;
        if (pos < 65536 && chunk <= 255) {
            w_u8(w, 249);
            w_u16be(w, (uint16_t)pos);
            w_u8(w, (uint8_t)chunk);
        } else if (pos < 65536) {
            w_u8(w, 250);
            w_u16be(w, (uint16_t)pos);
            w_u16be(w, (uint16_t)chunk);
        } else if (chunk <= 255) {
            w_u8(w, 252);
            w_u32be(w, pos);
            w_u8(w, (uint8_t)chunk);
        } else {
            w_u8(w, 253);
            w_u32be(w, pos);
            w_u16be(w, (uint16_t)chunk);
        }
        pos += chunk;
        len -= chunk;
    }
}

static uint64_t pow_base(size_t exp) {
    uint64_t r = 1, b = BASE;
    while (exp) {
        if (exp & 1) r *= b;
        b *= b;
        exp >>= 1;
    }
    return r;
}

static inline uint64_t mix64(uint64_t x) {
    x ^= x >> 30;
    x *= UINT64_C(0xbf58476d1ce4e5b9);
    x ^= x >> 27;
    x *= UINT64_C(0x94d049bb133111eb);
    x ^= x >> 31;
    return x;
}

static size_t extend_match(const uint8_t *a, const uint8_t *b, size_t max) {
    size_t n = 0;
    while (max - n >= 4096) {
        if (memcmp(a + n, b + n, 4096) != 0) break;
        n += 4096;
    }
    while (n < max && a[n] == b[n]) n++;
    return n;
}

static uint8_t *map_file(const char *path, size_t *out_len, int *out_fd) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "open %s: %s\n", path, strerror(errno));
        exit(1);
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        fprintf(stderr, "fstat %s: %s\n", path, strerror(errno));
        exit(1);
    }
    size_t len = (size_t)st.st_size;
    uint8_t *p = NULL;
    if (len) {
        p = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, 0);
        if (p == MAP_FAILED) {
            fprintf(stderr, "mmap %s: %s\n", path, strerror(errno));
            exit(1);
        }
    }
    *out_len = len;
    *out_fd = fd;
    return p;
}

int main(int argc, char **argv) {
    if (argc != 6 || strcmp(argv[1], "make") != 0) {
        fprintf(stderr, "usage: %s make <source> <limit> <target> <raw-gdiff-out>\n", argv[0]);
        return 2;
    }
    const char *src_path = argv[2];
    long long limit_ll = atoll(argv[3]);
    const char *tgt_path = argv[4];
    const char *out_path = argv[5];
    if (limit_ll < 0) {
        fprintf(stderr, "invalid limit\n");
        return 2;
    }

    size_t src_len = 0, tgt_len = 0;
    int src_fd = -1, tgt_fd = -1;
    uint8_t *src = map_file(src_path, &src_len, &src_fd);
    if ((size_t)limit_ll > src_len) {
        fprintf(stderr, "limit %lld exceeds source size %zu\n", limit_ll, src_len);
        return 1;
    }
    size_t limit = (size_t)limit_ll;

    uint8_t *tgt = map_file(tgt_path, &tgt_len, &tgt_fd);

    // Index source blocks of WINDOW bytes at every STRIDE boundary.
    size_t nblocks = 0;
    if (limit >= WINDOW) nblocks = (limit - WINDOW) / STRIDE + 1;
    size_t table_size = 16;
    while (table_size < nblocks * 2 + 16) table_size <<= 1;
    Slot *table = malloc(table_size * sizeof(Slot));
    if (!table) {
        fprintf(stderr, "out of memory\n");
        return 1;
    }
    for (size_t i = 0; i < table_size; i++) {
        table[i].hash = 0;
        table[i].pos = UINT32_MAX;
    }
    uint64_t powB = pow_base(WINDOW - 1);
    uint64_t mask = (uint64_t)(table_size - 1);
    for (size_t b = 0; b < nblocks; b++) {
        size_t off = b * STRIDE;
        uint64_t h = 0;
        for (size_t i = 0; i < WINDOW; i++) h = h * BASE + src[off + i];
        size_t slot = (size_t)(mix64(h) & mask);
        while (table[slot].pos != UINT32_MAX) slot = (slot + 1) & mask;
        table[slot].hash = h;
        table[slot].pos = (uint32_t)off;
    }

    Writer w;
    w.f = fopen(out_path, "wb");
    if (!w.f) {
        fprintf(stderr, "open %s: %s\n", out_path, strerror(errno));
        return 1;
    }
    w.n = 0;
    static const uint8_t magic[5] = {0xD1, 0xFF, 0xD1, 0xFF, 0x04};
    w_bytes(&w, magic, sizeof(magic));

    size_t t = 0, lit_start = 0;
    uint64_t h = 0;
    int have_hash = 0;
    if (tgt_len >= WINDOW) {
        for (size_t i = 0; i < WINDOW; i++) h = h * BASE + tgt[i];
        have_hash = 1;
    }
    while (have_hash && t + WINDOW <= tgt_len) {
        size_t slot = (size_t)(mix64(h) & mask);
        int matched = 0;
        uint32_t best_pos = 0;
        while (table[slot].pos != UINT32_MAX) {
            if (table[slot].hash == h) {
                uint32_t cand = table[slot].pos;
                if (memcmp(src + cand, tgt + t, WINDOW) == 0) {
                    best_pos = cand;
                    matched = 1;
                    break;
                }
            }
            slot = (slot + 1) & mask;
        }
        if (matched) {
            size_t spos = best_pos;
            // extend backwards into pending literals
            while (t > lit_start && spos > 0 && src[spos - 1] == tgt[t - 1]) {
                t--;
                spos--;
            }
            size_t maxlen = tgt_len - t;
            if (limit - spos < maxlen) maxlen = limit - spos;
            size_t mlen = extend_match(src + spos, tgt + t, maxlen);
            if (mlen < WINDOW) mlen = WINDOW; // cannot happen after window check
            if (t > lit_start) emit_literal(&w, tgt + lit_start, t - lit_start);
            emit_copy(&w, (uint32_t)spos, mlen);
            t += mlen;
            lit_start = t;
            if (t + WINDOW <= tgt_len) {
                h = 0;
                for (size_t i = 0; i < WINDOW; i++) h = h * BASE + tgt[t + i];
            } else {
                have_hash = 0;
            }
            continue;
        }
        if (t + WINDOW >= tgt_len) {
            have_hash = 0;
            break;
        }
        uint8_t old = tgt[t];
        uint8_t nw = tgt[t + WINDOW];
        h = (h - (uint64_t)old * powB) * BASE + nw;
        t++;
    }
    if (tgt_len > lit_start) emit_literal(&w, tgt + lit_start, tgt_len - lit_start);
    w_u8(&w, 0); // EOF
    w_flush(&w);
    if (fclose(w.f) != 0) {
        perror("fclose");
        return 1;
    }

    free(table);
    if (src && src != MAP_FAILED) munmap(src, src_len);
    if (tgt && tgt != MAP_FAILED) munmap(tgt, tgt_len);
    if (src_fd >= 0) close(src_fd);
    if (tgt_fd >= 0) close(tgt_fd);
    return 0;
}
