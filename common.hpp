// path: crackme/common.hpp
//
// RankGate Insane 6 (RG6) standalone crackme -- shared types and helpers.
//
// This is a legal, local-only, educational CTF/crackme. Everything here operates
// strictly inside the program's own process and is harmless.
#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

namespace rg6 {

using Bytes = std::vector<uint8_t>;

inline void append(Bytes& dst, const Bytes& src) {
    dst.insert(dst.end(), src.begin(), src.end());
}

inline Bytes from_str(const std::string& s) {
    return Bytes(s.begin(), s.end());
}

inline std::string to_str(const Bytes& b) {
    return std::string(b.begin(), b.end());
}

// Big-endian 64-bit encode (used by counter/keystream helpers).
inline Bytes be64(uint64_t v) {
    Bytes o(8);
    for (int i = 0; i < 8; ++i) o[7 - i] = static_cast<uint8_t>(v >> (8 * i));
    return o;
}

inline std::string to_hex(const Bytes& b) {
    static const char* h = "0123456789abcdef";
    std::string o;
    o.reserve(b.size() * 2);
    for (uint8_t c : b) {
        o.push_back(h[c >> 4]);
        o.push_back(h[c & 0x0f]);
    }
    return o;
}

// Best-effort wipe that the optimizer is not allowed to elide.
inline void secure_wipe(void* p, size_t n) {
    volatile uint8_t* q = static_cast<volatile uint8_t*>(p);
    while (n--) *q++ = 0;
}
inline void secure_wipe(Bytes& b) {
    if (!b.empty()) secure_wipe(b.data(), b.size());
}
inline void secure_wipe(std::string& s) {
    if (!s.empty()) secure_wipe(&s[0], s.size());
}

}  // namespace rg6
