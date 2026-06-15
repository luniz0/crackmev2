// path: crackme/crypto/keyschedule.hpp
//
// Final flag key schedule (RG6). The flag is sealed with a key derived purely
// from the player-supplied password -- there is no "if (correct) print flag"
// branch to patch. A wrong password yields a wrong key, the AEAD tag fails to
// verify, and nothing decrypts.
//
// Phase A derives the key from the password alone. Later phases (B..H) extend
// `final_key_material` with the VM digest, anti-tamper hash, SIMD mix, nanomite
// state, SMC result and halo_salt, and switch the HKDF salt to vm_digest. The
// author-side generator tools/generate_flag_blob.py mirrors this exactly.
#pragma once

#include "../common.hpp"

namespace rg6 {

// Domain constants -- MUST stay identical to tools/generate_flag_blob.py.
inline constexpr char kPwNormKey[] = "RG6-pwd-norm-v1";
inline constexpr char kDomainSeparator[] = "RG6|standalone|final-flag-seal|v2";
inline constexpr char kHkdfInfo[] = "RG6 final flag seal v2";
inline constexpr char kFlagAad[] = "RG6-flag-aad-v2";

// Per-layer domain-separation labels for the staged accumulator (section 1).
inline constexpr char kLabelVm[] = "RG6|LABEL|VM|v1";    // Phase B
inline constexpr char kLabelSmc[] = "RG6|LABEL|SMC|v1";    // Phase C
inline constexpr char kLabelNano[] = "RG6|LABEL|NANO|v1";  // Phase D
inline constexpr char kLabelHwbp[] = "RG6|LABEL|HWBP|v1";  // Phase E
inline constexpr char kLabelSimd[] = "RG6|LABEL|SIMD|v1";      // Phase F
inline constexpr char kLabelTiming[] = "RG6|LABEL|TIMING|v1";  // Phase G
inline constexpr char kLabelHalo[] = "RG6|LABEL|HALO|v1";      // Phase H

// Strip leading/trailing ASCII whitespace; case-sensitive otherwise.
Bytes normalize_password(const std::string& raw);

// 32-byte AEAD key for the sealed flag, derived from the normalized password.
// When `no_protection` is set, each layer contributes its baked expected_*()
// constant instead of the live runtime value, so the dev build still decrypts.
Bytes derive_final_key(const Bytes& normalized_password, bool no_protection);

}  // namespace rg6
