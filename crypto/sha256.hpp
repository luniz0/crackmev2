// path: crackme/crypto/sha256.hpp
//
// Self-contained SHA-256, HMAC-SHA256 and HKDF-SHA256 (RFC 5869).
// Byte-identical to Python's hashlib.sha256 / hmac / a hand-rolled HKDF so the
// author-side generator (tools/generate_flag_blob.py) and the C++ crackme agree
// on the final flag key.
#pragma once

#include "../common.hpp"

namespace rg6::crypto {

// 32-byte SHA-256 digest.
Bytes sha256(const Bytes& data);

// HMAC-SHA256, any key length.
Bytes hmac_sha256(const Bytes& key, const Bytes& data);

// HKDF-SHA256 (extract + expand), RFC 5869. salt may be empty.
Bytes hkdf_sha256(const Bytes& salt, const Bytes& ikm, const Bytes& info,
                  size_t length);

}  // namespace rg6::crypto
