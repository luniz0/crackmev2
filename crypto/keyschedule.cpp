// path: crackme/crypto/keyschedule.cpp
#include "keyschedule.hpp"

#include "../protection/contributions.hpp"
#include "aead.hpp"
#include "blake2b.hpp"
#include "sha256.hpp"

namespace rg6 {

namespace {
inline Bytes lit(const char* s) {
    return Bytes(reinterpret_cast<const uint8_t*>(s),
                 reinterpret_cast<const uint8_t*>(s) + std::strlen(s));
}
inline bool is_ws(uint8_t c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}
}  // namespace

Bytes normalize_password(const std::string& raw) {
    size_t b = 0, e = raw.size();
    while (b < e && is_ws(static_cast<uint8_t>(raw[b]))) ++b;
    while (e > b && is_ws(static_cast<uint8_t>(raw[e - 1]))) --e;
    return Bytes(raw.begin() + b, raw.begin() + e);
}

Bytes derive_final_key(const Bytes& normalized_password, bool no_protection) {
    Bytes npw_hash = crypto::blake2b(normalized_password, lit(kPwNormKey), 32);

    // Phase A: key material from the password alone.
    Bytes km = npw_hash;
    append(km, lit(kDomainSeparator));
    km = crypto::blake2b(km, 64);

    // Each layer folds its 32-byte contribution into `km` under a unique label.
    // The value is fed straight in, never compared -- a perturbed layer corrupts
    // the key, never trips an `if`.
    auto fold = [&](const char* label, const Bytes& contrib) {
        Bytes stage = km;
        append(stage, lit(label));
        append(stage, contrib);
        km = crypto::blake2b(stage, 64);
        secure_wipe(stage);
    };

    // Phase B: VM digest. Its first 16 bytes also become the HKDF salt.
    Bytes vmd = no_protection ? expected_vm_digest() : live_vm_digest(npw_hash);
    fold(kLabelVm, vmd);

    // Phase C: SMC sliding-window result (code integrity + execution proof).
    Bytes smc = no_protection ? expected_smc_result() : live_smc_result();
    fold(kLabelSmc, smc);

    // Phase D: nanomite state accumulated inside the VEH/VCH.
    Bytes nano = no_protection ? expected_nanomite_state() : live_nanomite_state();
    fold(kLabelNano, nano);

    // Phase E: hardware-breakpoint / debug-register digest.
    Bytes hwbp = no_protection ? expected_hwbp_digest() : live_hwbp_digest();
    fold(kLabelHwbp, hwbp);

    // Phase F: SIMD mix over the password material (AES-NI/PCLMULQDQ/SSSE3).
    Bytes simd = no_protection ? expected_simd_mix() : live_simd_mix(npw_hash);
    fold(kLabelSimd, simd);

    // Phase G: CPUID-latency bucket + trap-flag accumulator.
    Bytes timing = no_protection ? expected_timing_bucket() : live_timing_bucket();
    fold(kLabelTiming, timing);

    // Phase H: loaded ntdll syscall-stub state + OS-version salt.
    Bytes halo = no_protection ? expected_halo_salt() : live_halo_salt();
    fold(kLabelHalo, halo);

    Bytes salt(vmd.begin(), vmd.begin() + 16);
    Bytes key = crypto::hkdf_sha256(salt, km, lit(kHkdfInfo), crypto::kAeadKeyBytes);

    secure_wipe(npw_hash);
    secure_wipe(km);
    secure_wipe(vmd);
    secure_wipe(smc);
    secure_wipe(nano);
    secure_wipe(hwbp);
    secure_wipe(simd);
    secure_wipe(timing);
    secure_wipe(halo);
    return key;
}

}  // namespace rg6
