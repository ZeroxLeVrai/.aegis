#include <stdint.h>

uint64_t aegis_hash64(uint64_t x) {
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    x *= 0xc4ceb9fe1a85ec53ULL;
    x ^= x >> 33;
    return x;
}

uint64_t aegis_pack_token(uint64_t is_match, uint64_t len, uint64_t offset) {
    return ((offset & 0x7ffffffffffULL) << 21) |
           (((len - 1) & 0xfffffULL) << 1) |
           (is_match & 1ULL);
}

uint64_t aegis_unpack_is_match(uint64_t token) {
    return token & 1ULL;
}

uint64_t aegis_unpack_len(uint64_t token) {
    return ((token >> 1) & 0xfffffULL) + 1ULL;
}

uint64_t aegis_unpack_offset(uint64_t token) {
    return token >> 21;
}

uint64_t aegis_bswap64(uint64_t x) {
    return ((x & 0x00000000000000ffULL) << 56) |
           ((x & 0x000000000000ff00ULL) << 40) |
           ((x & 0x0000000000ff0000ULL) << 24) |
           ((x & 0x00000000ff000000ULL) << 8) |
           ((x & 0x000000ff00000000ULL) >> 8) |
           ((x & 0x0000ff0000000000ULL) >> 24) |
           ((x & 0x00ff000000000000ULL) >> 40) |
           ((x & 0xff00000000000000ULL) >> 56);
}

uint64_t aegis_first_diff_byte(uint64_t a, uint64_t b) {
    uint64_t x = a ^ b;
    if (x == 0) return 8;
#if defined(__GNUC__) || defined(__clang__)
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
    return (uint64_t)(__builtin_clzll(x) >> 3);
#else
    return (uint64_t)(__builtin_ctzll(x) >> 3);
#endif
#else
    {
        unsigned i;
        for (i = 0; i < 8; i++) {
            unsigned shift;
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
            shift = 56u - i * 8u;
#else
            shift = i * 8u;
#endif
            if (((a >> shift) & 0xffULL) != ((b >> shift) & 0xffULL)) return (uint64_t)i;
        }
    }
    return 8;
#endif
}
