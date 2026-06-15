// path: crackme/crypto/aead.hpp
//
// Self-contained XChaCha20-Poly1305-IETF AEAD (24-byte nonce), byte-identical
// to libsodium crypto_aead_xchacha20poly1305_ietf_* and therefore to PyNaCl
// (nacl.bindings.crypto_aead_xchacha20poly1305_ietf_*). Used to seal the flag.
#pragma once

#include "../common.hpp"

namespace rg6::crypto {

constexpr size_t kAeadKeyBytes = 32;
constexpr size_t kAeadNonceBytes = 24;
constexpr size_t kAeadTagBytes = 16;

// Returns nonce-independent ciphertext with the 16-byte tag appended.
Bytes xchacha20poly1305_encrypt(const Bytes& key, const Bytes& nonce,
                                const Bytes& plaintext, const Bytes& aad);

// combined = ciphertext || tag. Returns true and fills out on success; returns
// false (out cleared) on authentication failure -- no exception, so the caller's
// success/fail path cannot be told apart by a thrown/not-thrown side effect.
bool xchacha20poly1305_decrypt(const Bytes& key, const Bytes& nonce,
                               const Bytes& combined, const Bytes& aad,
                               Bytes& out);

}  // namespace rg6::crypto
