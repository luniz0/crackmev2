// path: crackme/crypto/blake2b.cpp
#include "blake2b.hpp"

namespace rg6::crypto {

namespace {

constexpr uint64_t kIV[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL,
    0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
    0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
};

constexpr uint8_t kSigma[12][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
    {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
    {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
    {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
};

inline uint64_t rotr64(uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }

struct Blake2b {
    uint64_t h[8];
    uint64_t t[2] = {0, 0};
    uint8_t buf[128];
    size_t buflen = 0;
    size_t outlen = 0;

    void compress(const uint8_t* block, bool last) {
        uint64_t v[16], m[16];
        for (int i = 0; i < 8; ++i) v[i] = h[i];
        for (int i = 0; i < 8; ++i) v[8 + i] = kIV[i];
        v[12] ^= t[0];
        v[13] ^= t[1];
        if (last) v[14] ^= 0xFFFFFFFFFFFFFFFFULL;
        for (int i = 0; i < 16; ++i) {
            uint64_t w = 0;
            for (int b = 7; b >= 0; --b) w = (w << 8) | block[i * 8 + b];
            m[i] = w;
        }
        auto G = [&](int a, int b, int c, int d, uint64_t x, uint64_t y) {
            v[a] = v[a] + v[b] + x;
            v[d] = rotr64(v[d] ^ v[a], 32);
            v[c] = v[c] + v[d];
            v[b] = rotr64(v[b] ^ v[c], 24);
            v[a] = v[a] + v[b] + y;
            v[d] = rotr64(v[d] ^ v[a], 16);
            v[c] = v[c] + v[d];
            v[b] = rotr64(v[b] ^ v[c], 63);
        };
        for (int r = 0; r < 12; ++r) {
            const uint8_t* s = kSigma[r];
            G(0, 4, 8, 12, m[s[0]], m[s[1]]);
            G(1, 5, 9, 13, m[s[2]], m[s[3]]);
            G(2, 6, 10, 14, m[s[4]], m[s[5]]);
            G(3, 7, 11, 15, m[s[6]], m[s[7]]);
            G(0, 5, 10, 15, m[s[8]], m[s[9]]);
            G(1, 6, 11, 12, m[s[10]], m[s[11]]);
            G(2, 7, 8, 13, m[s[12]], m[s[13]]);
            G(3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for (int i = 0; i < 8; ++i) h[i] ^= v[i] ^ v[8 + i];
    }

    void inc(uint64_t n) {
        t[0] += n;
        if (t[0] < n) t[1]++;
    }

    void init(size_t out, size_t keylen) {
        outlen = out;
        for (int i = 0; i < 8; ++i) h[i] = kIV[i];
        h[0] ^= 0x01010000ULL ^ (static_cast<uint64_t>(keylen) << 8) ^ out;
    }

    void update(const uint8_t* in, size_t inlen) {
        for (size_t i = 0; i < inlen; ++i) {
            if (buflen == 128) {
                inc(128);
                compress(buf, false);
                buflen = 0;
            }
            buf[buflen++] = in[i];
        }
    }

    void final(uint8_t* out) {
        inc(buflen);
        while (buflen < 128) buf[buflen++] = 0;
        compress(buf, true);
        for (size_t i = 0; i < outlen; ++i)
            out[i] = static_cast<uint8_t>(h[i / 8] >> (8 * (i % 8)));
    }
};

}  // namespace

Bytes blake2b(const Bytes& data, const Bytes& key, size_t out_len) {
    if (out_len < 1 || out_len > 64) throw std::runtime_error("blake2b out_len");
    if (key.size() > 64) throw std::runtime_error("blake2b key too long");
    Blake2b st;
    st.init(out_len, key.size());
    if (!key.empty()) {
        uint8_t block[128] = {0};
        std::memcpy(block, key.data(), key.size());
        st.update(block, 128);
    }
    if (!data.empty()) st.update(data.data(), data.size());
    Bytes out(out_len);
    st.final(out.data());
    return out;
}

}  // namespace rg6::crypto
