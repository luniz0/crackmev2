// path: crackme/crypto/aead.cpp
#include "aead.hpp"

namespace rg6::crypto {

namespace {

inline uint32_t load32_le(const uint8_t* p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) |
           (uint32_t(p[3]) << 24);
}
inline void store32_le(uint8_t* p, uint32_t v) {
    p[0] = uint8_t(v);
    p[1] = uint8_t(v >> 8);
    p[2] = uint8_t(v >> 16);
    p[3] = uint8_t(v >> 24);
}
inline uint32_t rotl32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

#define QR(a, b, c, d)                       \
    a += b; d ^= a; d = rotl32(d, 16);       \
    c += d; b ^= c; b = rotl32(b, 12);       \
    a += b; d ^= a; d = rotl32(d, 8);        \
    c += d; b ^= c; b = rotl32(b, 7);

void chacha20_rounds(uint32_t x[16]) {
    for (int i = 0; i < 10; ++i) {
        QR(x[0], x[4], x[8], x[12]);
        QR(x[1], x[5], x[9], x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8], x[13]);
        QR(x[3], x[4], x[9], x[14]);
    }
}

const uint8_t kSigma[16] = {'e', 'x', 'p', 'a', 'n', 'd', ' ', '3',
                            '2', '-', 'b', 'y', 't', 'e', ' ', 'k'};

// HChaCha20: derive a 32-byte subkey from a 32-byte key and 16-byte nonce.
void hchacha20(const uint8_t key[32], const uint8_t nonce16[16], uint8_t out[32]) {
    uint32_t x[16];
    for (int i = 0; i < 4; ++i) x[i] = load32_le(kSigma + i * 4);
    for (int i = 0; i < 8; ++i) x[4 + i] = load32_le(key + i * 4);
    for (int i = 0; i < 4; ++i) x[12 + i] = load32_le(nonce16 + i * 4);
    chacha20_rounds(x);
    for (int i = 0; i < 4; ++i) store32_le(out + i * 4, x[i]);
    for (int i = 0; i < 4; ++i) store32_le(out + 16 + i * 4, x[12 + i]);
}

// ChaCha20 (IETF) keystream block for a given 32-bit counter + 96-bit nonce.
void chacha20_block(const uint8_t key[32], uint32_t counter,
                    const uint8_t nonce12[12], uint8_t out[64]) {
    uint32_t in[16], x[16];
    for (int i = 0; i < 4; ++i) in[i] = load32_le(kSigma + i * 4);
    for (int i = 0; i < 8; ++i) in[4 + i] = load32_le(key + i * 4);
    in[12] = counter;
    for (int i = 0; i < 3; ++i) in[13 + i] = load32_le(nonce12 + i * 4);
    for (int i = 0; i < 16; ++i) x[i] = in[i];
    chacha20_rounds(x);
    for (int i = 0; i < 16; ++i) store32_le(out + i * 4, x[i] + in[i]);
}

// XOR ChaCha20 keystream (IETF, 32-bit counter) over data, in place.
void chacha20_xor(const uint8_t key[32], uint32_t counter,
                  const uint8_t nonce12[12], uint8_t* data, size_t len) {
    uint8_t block[64];
    size_t off = 0;
    while (off < len) {
        chacha20_block(key, counter++, nonce12, block);
        size_t n = len - off;
        if (n > 64) n = 64;
        for (size_t i = 0; i < n; ++i) data[off + i] ^= block[i];
        off += n;
    }
}

// ---- Poly1305 (poly1305-donna, 32-bit) ------------------------------------
void poly1305(const uint8_t key[32], const uint8_t* m, size_t bytes,
              uint8_t mac[16]) {
    uint32_t r0, r1, r2, r3, r4, s1, s2, s3, s4;
    uint32_t h0 = 0, h1 = 0, h2 = 0, h3 = 0, h4 = 0;
    uint32_t pad0, pad1, pad2, pad3;

    r0 = (load32_le(key + 0)) & 0x3ffffff;
    r1 = (load32_le(key + 3) >> 2) & 0x3ffff03;
    r2 = (load32_le(key + 6) >> 4) & 0x3ffc0ff;
    r3 = (load32_le(key + 9) >> 6) & 0x3f03fff;
    r4 = (load32_le(key + 12) >> 8) & 0x00fffff;
    s1 = r1 * 5; s2 = r2 * 5; s3 = r3 * 5; s4 = r4 * 5;
    pad0 = load32_le(key + 16);
    pad1 = load32_le(key + 20);
    pad2 = load32_le(key + 24);
    pad3 = load32_le(key + 28);

    auto block = [&](const uint8_t* p, uint32_t hibit) {
        uint64_t d0, d1, d2, d3, d4;
        uint32_t c;
        h0 += (load32_le(p + 0)) & 0x3ffffff;
        h1 += (load32_le(p + 3) >> 2) & 0x3ffffff;
        h2 += (load32_le(p + 6) >> 4) & 0x3ffffff;
        h3 += (load32_le(p + 9) >> 6) & 0x3ffffff;
        h4 += (load32_le(p + 12) >> 8) | hibit;

        d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 +
             (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
        d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 +
             (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
        d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 +
             (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
        d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 +
             (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
        d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 +
             (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffff;
        d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffff;
        d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffff;
        d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffff;
        d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffff;
        h0 += c * 5; c = (h0 >> 26); h0 = h0 & 0x3ffffff;
        h1 += c;
    };

    while (bytes >= 16) {
        block(m, 1 << 24);
        m += 16;
        bytes -= 16;
    }
    if (bytes) {
        uint8_t buf[16] = {0};
        for (size_t i = 0; i < bytes; ++i) buf[i] = m[i];
        buf[bytes] = 1;
        block(buf, 0);
    }

    uint32_t c;
    c = h1 >> 26; h1 &= 0x3ffffff;
    h2 += c; c = h2 >> 26; h2 &= 0x3ffffff;
    h3 += c; c = h3 >> 26; h3 &= 0x3ffffff;
    h4 += c; c = h4 >> 26; h4 &= 0x3ffffff;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
    h1 += c;

    uint32_t g0, g1, g2, g3, g4;
    g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
    g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
    g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
    g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
    g4 = h4 + c - (1u << 26);

    uint32_t mask = (g4 >> 31) - 1;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    h0 = (h0) | (h1 << 26);
    h1 = (h1 >> 6) | (h2 << 20);
    h2 = (h2 >> 12) | (h3 << 14);
    h3 = (h3 >> 18) | (h4 << 8);

    uint64_t f;
    f = (uint64_t)h0 + pad0; h0 = (uint32_t)f;
    f = (uint64_t)h1 + pad1 + (f >> 32); h1 = (uint32_t)f;
    f = (uint64_t)h2 + pad2 + (f >> 32); h2 = (uint32_t)f;
    f = (uint64_t)h3 + pad3 + (f >> 32); h3 = (uint32_t)f;

    store32_le(mac + 0, h0);
    store32_le(mac + 4, h1);
    store32_le(mac + 8, h2);
    store32_le(mac + 12, h3);
}

// AEAD tag over: aad || pad16 || ct || pad16 || le64(aad_len) || le64(ct_len)
void aead_tag(const uint8_t poly_key[32], const Bytes& aad, const Bytes& ct,
              uint8_t tag[16]) {
    Bytes mac_data;
    append(mac_data, aad);
    while (mac_data.size() % 16) mac_data.push_back(0);
    append(mac_data, ct);
    while (mac_data.size() % 16) mac_data.push_back(0);
    auto le64 = [&](uint64_t v) {
        for (int i = 0; i < 8; ++i) mac_data.push_back(uint8_t(v >> (8 * i)));
    };
    le64(aad.size());
    le64(ct.size());
    poly1305(poly_key, mac_data.data(), mac_data.size(), tag);
}

// Build the 12-byte IETF nonce and 32-byte subkey for an XChaCha 24-byte nonce.
void xchacha_subkey_nonce(const Bytes& key, const Bytes& nonce,
                          uint8_t subkey[32], uint8_t nonce12[12]) {
    hchacha20(key.data(), nonce.data(), subkey);
    nonce12[0] = nonce12[1] = nonce12[2] = nonce12[3] = 0;
    for (int i = 0; i < 8; ++i) nonce12[4 + i] = nonce[16 + i];
}

inline bool ct_eq16(const uint8_t* a, const uint8_t* b) {
    uint8_t d = 0;
    for (int i = 0; i < 16; ++i) d |= a[i] ^ b[i];
    return d == 0;
}

}  // namespace

Bytes xchacha20poly1305_encrypt(const Bytes& key, const Bytes& nonce,
                                const Bytes& plaintext, const Bytes& aad) {
    if (key.size() != kAeadKeyBytes || nonce.size() != kAeadNonceBytes)
        throw std::runtime_error("aead encrypt: bad key/nonce size");
    uint8_t subkey[32], nonce12[12];
    xchacha_subkey_nonce(key, nonce, subkey, nonce12);

    uint8_t poly_block[64];
    chacha20_block(subkey, 0, nonce12, poly_block);  // counter 0 -> poly key

    Bytes ct = plaintext;
    chacha20_xor(subkey, 1, nonce12, ct.data(), ct.size());  // counter from 1

    uint8_t tag[16];
    aead_tag(poly_block, aad, ct, tag);

    Bytes out = ct;
    out.insert(out.end(), tag, tag + 16);
    secure_wipe(subkey, sizeof subkey);
    secure_wipe(poly_block, sizeof poly_block);
    return out;
}

bool xchacha20poly1305_decrypt(const Bytes& key, const Bytes& nonce,
                               const Bytes& combined, const Bytes& aad,
                               Bytes& out) {
    out.clear();
    if (key.size() != kAeadKeyBytes || nonce.size() != kAeadNonceBytes ||
        combined.size() < kAeadTagBytes)
        return false;
    uint8_t subkey[32], nonce12[12];
    xchacha_subkey_nonce(key, nonce, subkey, nonce12);

    uint8_t poly_block[64];
    chacha20_block(subkey, 0, nonce12, poly_block);

    size_t ct_len = combined.size() - kAeadTagBytes;
    Bytes ct(combined.begin(), combined.begin() + ct_len);

    uint8_t tag[16];
    aead_tag(poly_block, aad, ct, tag);

    bool ok = ct_eq16(tag, combined.data() + ct_len);
    if (ok) {
        chacha20_xor(subkey, 1, nonce12, ct.data(), ct.size());
        out = std::move(ct);
    }
    secure_wipe(subkey, sizeof subkey);
    secure_wipe(poly_block, sizeof poly_block);
    return ok;
}

}  // namespace rg6::crypto
