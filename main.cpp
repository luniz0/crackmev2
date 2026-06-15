// path: crackme/main.cpp
//
// RankGate Insane 6 (RG6) -- standalone, local-only, educational crackme.
//
// Phase A: the flag is sealed with XChaCha20-Poly1305 under a key derived solely
// from the player's password. There is no success branch to patch -- if the
// password is wrong, the AEAD tag fails and nothing decrypts. The real flag and
// real password never appear in the binary; every UI string is reconstructed on
// demand from the string splicer.
//
// Later phases (B..H) fold the VM digest, anti-tamper state, SIMD mix, nanomite
// state, SMC result and a kernel-derived halo_salt into the same key schedule.
#include <iostream>
#include <string>

#include "common.hpp"
#include "crypto/aead.hpp"
#include "crypto/keyschedule.hpp"
#include "protection/contributions.hpp"
#include "protection/encrypted_flag.hpp"
#include "protection/string_splicer.hpp"

namespace {

bool has_flag(int argc, char** argv, const char* name) {
    for (int i = 1; i < argc; ++i)
        if (std::string(argv[i]) == name) return true;
    return false;
}

void say(rg6::splice::Id id, bool newline = true) {
    std::string s = rg6::reveal(id);
    std::cout << s;
    if (newline) std::cout << '\n';
    rg6::secure_wipe(s);
}

}  // namespace

int main(int argc, char** argv) {
    using namespace rg6;
    if (has_flag(argc, argv, "--rg6-dump-halo")) {
        Bytes halo = live_halo_salt();
        std::cout << to_hex(halo) << '\n';
        secure_wipe(halo);
        return 0;
    }

    const bool no_protection = has_flag(argc, argv, "--no-protection");

    say(splice::Banner);
    if (no_protection) say(splice::DevMode);

    say(splice::Prompt, false);
    std::cout.flush();
    std::string raw;
    if (!std::getline(std::cin, raw)) {
        say(splice::ErrInput);
        say(splice::Denied);
        return 1;
    }

    Bytes npw = normalize_password(raw);
    secure_wipe(raw);
    if (npw.empty()) {
        say(splice::ErrInput);
        say(splice::Denied);
        return 1;
    }

    Bytes key = derive_final_key(npw, no_protection);
    secure_wipe(npw);

    // Blob layout: nonce(24) || ciphertext || tag(16).
    Bytes blob(kFlagBlob, kFlagBlob + kFlagBlobLen);
    Bytes nonce(blob.begin(), blob.begin() + crypto::kAeadNonceBytes);
    Bytes combined(blob.begin() + crypto::kAeadNonceBytes, blob.end());

    Bytes flag;
    bool ok = crypto::xchacha20poly1305_decrypt(key, nonce, combined,
                                                from_str(kFlagAad), flag);
    secure_wipe(key);

    if (!ok) {
        say(splice::Denied);
        return 1;
    }

    say(splice::Granted);
    say(splice::FlagPrefix, false);
    std::string flag_str = to_str(flag);
    std::cout << flag_str << '\n';
    secure_wipe(flag_str);
    secure_wipe(flag);
    return 0;
}
