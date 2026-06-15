// path: crackme/crypto/blake2b.hpp
//
// Self-contained keyed, variable-length BLAKE2b (RFC 7693). Byte-identical to
// Python's hashlib.blake2b(data, key=..., digest_size=out_len). The digest
// length is folded into the parameter block, so a short digest is NOT a
// truncation of a long one.
#pragma once

#include "../common.hpp"

namespace rg6::crypto {

Bytes blake2b(const Bytes& data, const Bytes& key, size_t out_len);

inline Bytes blake2b(const Bytes& data, size_t out_len) {
    return blake2b(data, Bytes{}, out_len);
}

}  // namespace rg6::crypto
