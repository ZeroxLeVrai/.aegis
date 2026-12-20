#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>

uint64_t aegis_hash64(uint64_t x);
uint64_t aegis_pack_token(uint64_t is_match, uint64_t len, uint64_t offset);
uint64_t aegis_unpack_is_match(uint64_t token);
uint64_t aegis_unpack_len(uint64_t token);
uint64_t aegis_unpack_offset(uint64_t token);
uint64_t aegis_bswap64(uint64_t x);
uint64_t aegis_first_diff_byte(uint64_t a, uint64_t b);

#define AEGIS_MAGIC 0x534947454189ULL
#define AEGIS_VERSION 1ULL
#define AEGIS_RAW_FLAG 1ULL
#define AEGIS_MAGIC_MASK 0x0000ffffffffffffULL
#define AEGIS_HEADER_SIZE 24u
#define AEGIS_HASH_SIZE (1u << 20)
#define AEGIS_MIN_MATCH 3u
#define AEGIS_MAX_MATCH (1u << 20)
#define AEGIS_MAX_LITERAL 65536u
#define AEGIS_TOKEN_OFFSET_MASK 0x7ffffffffffULL
#define AEGIS_SKIP_TRIGGER 12

#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
#define AEGIS_BIG_ENDIAN 1
#else
#define AEGIS_BIG_ENDIAN 0
#endif

typedef struct {
    uint8_t *data;
    size_t size;
    size_t cap;
} Buffer;

static uint64_t load_u64_le(const uint8_t *p) {
    uint64_t v;
    memcpy(&v, p, sizeof(v));
#if AEGIS_BIG_ENDIAN
    return aegis_bswap64(v);
#else
    return v;
#endif
}

static void store_u64_le(uint8_t *p, uint64_t v) {
#if AEGIS_BIG_ENDIAN
    v = aegis_bswap64(v);
#endif
    memcpy(p, &v, sizeof(v));
}

static void copy_packets(uint8_t *dst, const uint8_t *src, size_t len) {
    while (len >= 128u) {
        memcpy(dst, src, 64u);
        memcpy(dst + 64u, src + 64u, 64u);
        dst += 128u;
        src += 128u;
        len -= 128u;
    }
    while (len >= 64u) {
        memcpy(dst, src, 64u);
        dst += 64u;
        src += 64u;
        len -= 64u;
    }
    if (len >= 32u) {
        memcpy(dst, src, 32u);
        dst += 32u;
        src += 32u;
        len -= 32u;
    }
    if (len >= 16u) {
        memcpy(dst, src, 16u);
        dst += 16u;
        src += 16u;
        len -= 16u;
    }
    if (len >= 8u) {
        memcpy(dst, src, 8u);
        dst += 8u;
        src += 8u;
        len -= 8u;
    }
    if (len) memcpy(dst, src, len);
}

static int copy_match_overlap(uint8_t *dst, const uint8_t *src, size_t len, size_t offset) {
    if (offset == 0) return -1;
    if (offset >= 8u) {
        while (len >= 8u) {
            memcpy(dst, src, 8u);
            dst += 8u;
            src += 8u;
            len -= 8u;
        }
        if (len) memcpy(dst, src, len);
        return 0;
    }
    {
        uint8_t pattern[256];
        size_t pattern_len = offset * ((64u + offset - 1u) / offset);
        size_t i;
        if (pattern_len > sizeof(pattern)) return -1;
        memcpy(pattern, src, offset);
        for (i = offset; i < pattern_len; i++) pattern[i] = pattern[i - offset];
        while (len >= pattern_len) {
            memcpy(dst, pattern, pattern_len);
            dst += pattern_len;
            len -= pattern_len;
        }
        if (len) memcpy(dst, pattern, len);
    }
    return 0;
}

static int buffer_reserve(Buffer *b, size_t extra) {
    size_t need;
    size_t cap;
    uint8_t *p;
    if (extra > SIZE_MAX - b->size) return -1;
    need = b->size + extra;
    if (need <= b->cap) return 0;
    cap = b->cap ? b->cap : 4096u;
    while (cap < need) {
        if (cap > SIZE_MAX / 2u) {
            cap = need;
            break;
        }
        cap *= 2u;
    }
    p = realloc(b->data, cap);
    if (!p) return -1;
    b->data = p;
    b->cap = cap;
    return 0;
}

static int buffer_append(Buffer *b, const void *data, size_t len) {
    if (len == 0) return 0;
    if (buffer_reserve(b, len) != 0) return -1;
    memcpy(b->data + b->size, data, len);
    b->size += len;
    return 0;
}

static int buffer_append_u64(Buffer *b, uint64_t v) {
    uint8_t tmp[8];
    store_u64_le(tmp, v);
    return buffer_append(b, tmp, sizeof(tmp));
}

static int flush_literals(Buffer *b, const uint8_t *lit, size_t len) {
    if (len == 0) return 0;
    if (len > AEGIS_MAX_LITERAL) return -1;
    if (buffer_append_u64(b, aegis_pack_token(0, len, 0)) != 0) return -1;
    return buffer_append(b, lit, len);
}

static int aegis_compress(const uint8_t *src, size_t src_size,
                          uint8_t **out, size_t *out_size) {
    Buffer b = {0};
    uint32_t *table32 = NULL;
    uint64_t *table64 = NULL;
    size_t hash_size = 4096u;
    unsigned hash_log = 12;
    size_t search_step = 1;
    uint64_t search_counter = 1ULL << AEGIS_SKIP_TRIGGER;
    int wide = src_size > UINT32_MAX;
    uint8_t literals[AEGIS_MAX_LITERAL];
    size_t lit_len = 0;
    size_t ip = 0;
    uint8_t header[AEGIS_HEADER_SIZE] = {0};
    uint64_t orig64 = (uint64_t)src_size;
    uint64_t comp64;
    if (!out || !out_size || (src_size && !src)) return -1;
    *out = NULL;
    *out_size = 0;
    if ((size_t)orig64 != src_size) return -1;
    if (src_size > SIZE_MAX - AEGIS_HEADER_SIZE) return -1;
    store_u64_le(header, AEGIS_MAGIC | (AEGIS_VERSION << 48));
    store_u64_le(header + 8, orig64);
    store_u64_le(header + 16, AEGIS_HEADER_SIZE);
    if (buffer_append(&b, header, sizeof(header)) != 0) goto fail;
    if (src_size) {
        while (hash_size < AEGIS_HASH_SIZE && hash_size < src_size / 8u) {
            hash_size <<= 1;
            hash_log++;
        }
        if (wide) {
            table64 = calloc(hash_size, sizeof(*table64));
            if (!table64) goto fail;
        } else {
            table32 = calloc(hash_size, sizeof(*table32));
            if (!table32) goto fail;
        }
    }
    while (ip < src_size) {
        size_t remaining = src_size - ip;
        size_t key_len = remaining < 8u ? remaining : 8u;
        uint64_t key = 0;
        size_t slot;
        uint64_t entry;
        size_t match_len = 0;
        size_t match_offset = 0;
        memcpy(&key, src + ip, key_len);
        slot = (size_t)(aegis_hash64(key) >> (64u - hash_log));
        if (wide) {
            entry = table64[slot];
            table64[slot] = (uint64_t)ip + 1u;
        } else {
            entry = table32[slot];
            table32[slot] = (uint32_t)ip + 1u;
        }
        if (entry && remaining >= AEGIS_MIN_MATCH) {
            size_t candidate = (size_t)(entry - 1u);
            if (candidate < ip) {
                size_t offset = ip - candidate;
                if (src[candidate] == src[ip] &&
                    src[candidate + 1u] == src[ip + 1u] &&
                    src[candidate + 2u] == src[ip + 2u] &&
                    offset <= AEGIS_TOKEN_OFFSET_MASK) {
                    size_t max_len = remaining < AEGIS_MAX_MATCH ? remaining : AEGIS_MAX_MATCH;
                    match_offset = offset;
                    if (max_len >= 4096u &&
                        memcmp(src + candidate, src + ip, max_len) == 0) {
                        match_len = max_len;
                    }
                    while (max_len - match_len >= 64u) {
                        if (memcmp(src + candidate + match_len,
                                   src + ip + match_len, 64u) != 0) break;
                        match_len += 64u;
                    }
                    while (max_len - match_len >= 16u) {
                        uint64_t a0;
                        uint64_t a1;
                        uint64_t b0;
                        uint64_t b1;
                        memcpy(&a0, src + candidate + match_len, 8u);
                        memcpy(&a1, src + candidate + match_len + 8u, 8u);
                        memcpy(&b0, src + ip + match_len, 8u);
                        memcpy(&b1, src + ip + match_len + 8u, 8u);
                        if (a0 != b0) {
                            match_len += aegis_first_diff_byte(a0, b0);
                            break;
                        }
                        if (a1 != b1) {
                            match_len += 8u + aegis_first_diff_byte(a1, b1);
                            break;
                        }
                        match_len += 16u;
                    }
                    while (match_len < max_len &&
                           src[candidate + match_len] == src[ip + match_len]) {
                        match_len++;
                    }
                }
            }
        }
        if (match_len >= AEGIS_MIN_MATCH) {
            if (flush_literals(&b, literals, lit_len) != 0) goto fail;
            lit_len = 0;
            if (buffer_append_u64(&b, aegis_pack_token(1, match_len, match_offset)) != 0) goto fail;
            ip += match_len;
            search_step = 1;
            search_counter = 1ULL << AEGIS_SKIP_TRIGGER;
        } else {
            size_t advance = search_step;
            size_t j;
            if (advance > remaining) advance = remaining;
            search_step = (size_t)(search_counter++ >> AEGIS_SKIP_TRIGGER);
            for (j = 0; j < advance; j++) {
                literals[lit_len++] = src[ip++];
                if (lit_len == sizeof(literals)) {
                    if (flush_literals(&b, literals, lit_len) != 0) goto fail;
                    lit_len = 0;
                }
            }
        }
    }
    if (flush_literals(&b, literals, lit_len) != 0) goto fail;
    if (src_size && b.size >= src_size + AEGIS_HEADER_SIZE) {
        b.size = AEGIS_HEADER_SIZE;
        if (buffer_append(&b, src, src_size) != 0) goto fail;
        store_u64_le(b.data, AEGIS_MAGIC | (AEGIS_VERSION << 48) | (AEGIS_RAW_FLAG << 56));
    } else {
        store_u64_le(b.data, AEGIS_MAGIC | (AEGIS_VERSION << 48));
    }
    comp64 = (uint64_t)b.size;
    if ((size_t)comp64 != b.size) goto fail;
    store_u64_le(b.data + 16, comp64);
    free(table32);
    free(table64);
    *out = b.data;
    *out_size = b.size;
    return 0;
fail:
    free(table32);
    free(table64);
    free(b.data);
    return -1;
}

static int aegis_header_size(const uint8_t *src, size_t src_size, size_t *orig_size, int *raw) {
    uint64_t magic_version;
    uint64_t orig64;
    uint64_t comp64;
    uint64_t version;
    uint64_t flags;
    if (!src || !orig_size || !raw || src_size < AEGIS_HEADER_SIZE) return -1;
    magic_version = load_u64_le(src);
    if ((magic_version & AEGIS_MAGIC_MASK) != AEGIS_MAGIC) return -1;
    version = (magic_version >> 48) & 0xffULL;
    flags = (magic_version >> 56) & 0xffULL;
    if (version != AEGIS_VERSION) return -1;
    if (flags != 0 && flags != AEGIS_RAW_FLAG) return -1;
    orig64 = load_u64_le(src + 8);
    comp64 = load_u64_le(src + 16);
    if (orig64 > (uint64_t)SIZE_MAX || comp64 > (uint64_t)SIZE_MAX) return -1;
    if ((size_t)comp64 != src_size) return -1;
    *orig_size = (size_t)orig64;
    *raw = (int)flags;
    return 0;
}

static int aegis_decompress_into(const uint8_t *src, size_t src_size,
                                 uint8_t *dst, size_t dst_capacity,
                                 size_t *out_size) {
    size_t orig_size;
    int raw;
    const uint8_t *ip;
    const uint8_t *src_end;
    uint8_t *op;
    uint8_t *dst_end;
    if (!out_size) return -1;
    *out_size = 0;
    if (!dst || aegis_header_size(src, src_size, &orig_size, &raw) != 0) return -1;
    if (orig_size > dst_capacity) return -1;
    ip = src + AEGIS_HEADER_SIZE;
    src_end = src + src_size;
    op = dst;
    dst_end = dst + orig_size;
    if (raw) {
        if (src_size - AEGIS_HEADER_SIZE != orig_size) return -1;
        memcpy(dst, ip, orig_size);
        *out_size = orig_size;
        return 0;
    }
    while (ip < src_end) {
        uint64_t token;
        unsigned is_match;
        size_t len;
        uint64_t offset64;
        if ((size_t)(src_end - ip) < 8u) return -1;
        token = load_u64_le(ip);
        ip += 8u;
        is_match = (unsigned)aegis_unpack_is_match(token);
        len = (size_t)aegis_unpack_len(token);
        offset64 = aegis_unpack_offset(token);
        if (!is_match) {
            if (offset64 != 0) return -1;
            if ((size_t)(src_end - ip) < len || (size_t)(dst_end - op) < len) return -1;
            memcpy(op, ip, len);
            op += len;
            ip += len;
        } else {
            size_t offset;
            uint8_t *ref;
            if (len < AEGIS_MIN_MATCH || offset64 == 0 ||
                offset64 > (uint64_t)(op - dst)) return -1;
            if ((size_t)(dst_end - op) < len) return -1;
            offset = (size_t)offset64;
            ref = op - offset;
            if (offset >= 64u) {
                if (len <= offset) {
                    memcpy(op, ref, len);
                } else {
                    copy_packets(op, ref, len);
                }
            } else {
                if (copy_match_overlap(op, ref, len, offset) != 0) return -1;
            }
            op += len;
        }
    }
    if (op != dst_end || ip != src_end) return -1;
    *out_size = orig_size;
    return 0;
}

static int aegis_decompress(const uint8_t *src, size_t src_size,
                            uint8_t **out, size_t *out_size) {
    size_t orig_size;
    int raw;
    uint8_t *dst;
    if (!out || !out_size || (src_size && !src)) return -1;
    *out = NULL;
    *out_size = 0;
    if (aegis_header_size(src, src_size, &orig_size, &raw) != 0) return -1;
    dst = malloc(orig_size ? orig_size : 1u);
    if (!dst) return -1;
    if (aegis_decompress_into(src, src_size, dst, orig_size, out_size) != 0) {
        free(dst);
        return -1;
    }
    *out = dst;
    return 0;
}

static int read_file(const char *path, uint8_t **data, size_t *size) {
    FILE *f = fopen(path, "rb");
    off_t end;
    size_t n;
    uint8_t *p;
    if (!f) return -1;
    if (fseeko(f, 0, SEEK_END) != 0) goto fail;
    end = ftello(f);
    if (end < 0 || (uint64_t)end > (uint64_t)SIZE_MAX) goto fail;
    if (fseeko(f, 0, SEEK_SET) != 0) goto fail;
    n = (size_t)end;
    p = malloc(n ? n : 1u);
    if (!p) goto fail;
    if (n && fread(p, 1, n, f) != n) {
        free(p);
        goto fail;
    }
    if (fclose(f) != 0) {
        free(p);
        return -1;
    }
    *data = p;
    *size = n;
    return 0;
fail:
    fclose(f);
    return -1;
}

static int write_file(const char *path, const uint8_t *data, size_t size) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    if (size && fwrite(data, 1, size, f) != size) {
        fclose(f);
        return -1;
    }
    return fclose(f) == 0 ? 0 : -1;
}

static int transform_file(const char *input, const char *output, int decompress) {
    uint8_t *src = NULL;
    uint8_t *dst = NULL;
    size_t src_size = 0;
    size_t dst_size = 0;
    int rc = -1;
    if (read_file(input, &src, &src_size) != 0) return -1;
    if (decompress) {
        if (aegis_decompress(src, src_size, &dst, &dst_size) != 0) goto done;
    } else {
        if (aegis_compress(src, src_size, &dst, &dst_size) != 0) goto done;
    }
    if (write_file(output, dst, dst_size) != 0) goto done;
    rc = 0;
done:
    free(src);
    free(dst);
    return rc;
}

static double now_seconds(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0.0;
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1000000000.0;
}

static int benchmark(void) {
    const size_t n = 128u * 1024u * 1024u;
    uint8_t *src = malloc(n);
    uint8_t *comp = NULL;
    uint8_t *dst = malloc(n);
    size_t comp_size = 0;
    size_t dst_size = 0;
    double t0;
    double t1;
    double t2;
    double t3;
    double compress_time;
    double decompress_time;
    int ok = 0;
    int rc = 1;
    size_t i;
    if (!src || !dst) {
        free(src);
        free(dst);
        return 1;
    }
    for (i = 0; i < n; i++) src[i] = (uint8_t)(i & 0xffu);
    memset(dst, 0, n);
    t0 = now_seconds();
    if (aegis_compress(src, n, &comp, &comp_size) != 0) goto done;
    t1 = now_seconds();
    if (aegis_decompress_into(comp, comp_size, dst, n, &dst_size) != 0) goto done;
    t2 = now_seconds();
    if (aegis_decompress_into(comp, comp_size, dst, n, &dst_size) != 0) goto done;
    t3 = now_seconds();
    ok = dst_size == n && memcmp(src, dst, n) == 0;
    compress_time = t1 - t0;
    decompress_time = t3 - t2;
    if (compress_time <= 0.0) compress_time = 1e-9;
    if (decompress_time <= 0.0) decompress_time = 1e-9;
    printf("size: %zu bytes\n", n);
    printf("ratio: %.2f:1\n", (double)n / (double)comp_size);
    printf("compression: %.3f Go/s\n", (double)n / compress_time / 1e9);
    printf("decompression: %.3f Go/s\n", (double)n / decompress_time / 1e9);
    printf("memcmp: %s\n", ok ? "OK" : "FAIL");
    rc = ok ? 0 : 1;
done:
    free(src);
    free(comp);
    free(dst);
    return rc;
}

static void fill_mixed_corpus(uint8_t *buf, size_t n, int profile) {
    uint64_t rng = 0x9e3779b97f4a7c15ULL;
    size_t i = 0;
    if (profile == 0) {
        const char *tpl = "{\"ts\":1734709200,\"lvl\":\"INFO\",\"svc\":\"aegis-core\",\"msg\":\"block proved\",\"cycles\":42}\n";
        size_t tlen = strlen(tpl);
        while (i < n) {
            size_t c = (n - i < tlen) ? (n - i) : tlen;
            memcpy(buf + i, tpl, c);
            i += c;
        }
    } else if (profile == 1) {
        const char *words[] = {
            "define ", "i64 ", "@aegis_", "entry:\n  ", "add ", "sub ", "mul ",
            "xor ", "and ", "or ", "shl ", "lshr ", "ret ", "%x, ", "%y, ",
            "const ", "uint64_t ", "size_t ", "return ", "if (", "else ",
            "while ", "memcpy(", "dst, ", "src, ", "len);\n", "0xff51afd7 ",
            "PROVED ", "FAILED ", "BitVec ", "bv_decide\n", "omega\n"
        };
        while (i < n) {
            const char *w;
            size_t wlen;
            size_t c;
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            w = words[rng & 31u];
            wlen = strlen(w);
            c = (n - i < wlen) ? (n - i) : wlen;
            memcpy(buf + i, w, c);
            i += c;
        }
    } else if (profile == 2) {
        while (i < n) {
            size_t blk;
            size_t k;
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            blk = (n - i < 64u) ? (n - i) : 64u;
            if ((rng & 1u) == 0) {
                memset(buf + i, (int)(rng & 0x0fu), blk);
            } else {
                for (k = 0; k < blk; k++) {
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    buf[i + k] = (uint8_t)rng;
                }
            }
            i += blk;
        }
    } else {
        while (i < n) {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            buf[i++] = (uint8_t)rng;
        }
    }
}

static int benchmark_mixed(void) {
    const size_t n = 32u * 1024u * 1024u;
    const char *names[4] = {
        "1. Logs JSON",
        "2. Code/Texte",
        "3. Binaire mixte",
        "4. Incompressible"
    };
    uint8_t *src = malloc(n);
    uint8_t *dst = malloc(n);
    int all_ok = 1;
    int p;
    if (!src || !dst) {
        free(src);
        free(dst);
        return 1;
    }
    printf("%-18s | %-10s | %-12s | %-14s | %s\n",
           "Profil (32 Mo)", "Ratio", "Compression", "Decompression", "Check");
    printf("-------------------+------------+--------------+----------------+------\n");
    for (p = 0; p < 4; p++) {
        uint8_t *comp = NULL;
        size_t comp_size = 0;
        size_t dst_size = 0;
        double t0;
        double t1;
        double t2;
        double c_dt;
        double d_dt;
        int decomp_ok = 1;
        int r;
        int ok;
        fill_mixed_corpus(src, n, p);
        memset(dst, 0, n);
        t0 = now_seconds();
        if (aegis_compress(src, n, &comp, &comp_size) != 0) {
            free(comp);
            free(src);
            free(dst);
            return 1;
        }
        t1 = now_seconds();
        for (r = 0; r < 5; r++) {
            if (aegis_decompress_into(comp, comp_size, dst, n, &dst_size) != 0) {
                decomp_ok = 0;
                break;
            }
        }
        t2 = now_seconds();
        ok = decomp_ok && (dst_size == n) && (memcmp(src, dst, n) == 0);
        if (!ok) all_ok = 0;
        c_dt = (t1 - t0 > 0.0) ? (t1 - t0) : 1e-9;
        d_dt = (t2 - t1 > 0.0) ? (t2 - t1) : 1e-9;
        printf("%-18s | %7.2f:1  | %7.3f Go/s | %9.3f Go/s | %s\n",
               names[p],
               (double)n / (double)comp_size,
               (double)n / c_dt / 1e9,
               ((double)n * 5.0) / d_dt / 1e9,
               ok ? "OK" : "FAIL");
        free(comp);
    }
    free(src);
    free(dst);
    return all_ok ? 0 : 1;
}

static void usage(const char *prog) {
    fprintf(stderr, "usage: %s compress <input> <output> | decompress <input> <output> | --bench | --bench-mixed\n", prog);
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--bench") == 0) return benchmark();
    if (argc == 2 && strcmp(argv[1], "--bench-mixed") == 0) return benchmark_mixed();
    if (argc == 4 && (strcmp(argv[1], "compress") == 0 || strcmp(argv[1], "-c") == 0)) {
        if (transform_file(argv[2], argv[3], 0) == 0) return 0;
        fprintf(stderr, "compression failed\n");
        return 1;
    }
    if (argc == 4 && (strcmp(argv[1], "decompress") == 0 || strcmp(argv[1], "-d") == 0)) {
        if (transform_file(argv[2], argv[3], 1) == 0) return 0;
        fprintf(stderr, "decompression failed\n");
        return 1;
    }
    usage(argv[0]);
    return 2;
}
