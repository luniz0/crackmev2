// path: crackme/protection/contributions.hpp
//
// Clean interface between the key schedule (keyschedule.cpp) and the protection
// layers. Each layer exposes a pair:
//   live_*()     -- computed at runtime; deterministic on a clean, un-instrumented
//                   machine, different under analysis/emulation/tampering.
//   expected_*() -- the baked clean-run constant, used by the `--no-protection`
//                   dev path so the flag still decrypts (rule 0.4).
//
// The key schedule folds whichever value it is given straight into the material
// (never compares it to its expected value), so a perturbed layer corrupts the
// derived key and the AEAD silently fails. No boolean gate exists to patch.
//
// Layers B..H add their declarations here as they land.
#pragma once

#include "../common.hpp"

namespace rg6 {

// Layer B -- custom register VM. 32-byte digest binding bytecode integrity, the
// 64-bit ALU semantics, and an opaque branch path-fold. Input = npw_hash.
Bytes live_vm_digest(const Bytes& npw_hash);
Bytes expected_vm_digest();

// Layer C -- self-modifying code sliding-window shifter. 32-byte result binding
// the decrypted window bytes, the executed stub value, and an anti-tamper
// checksum over the baked code/const tables. No password input (integrity only).
Bytes live_smc_result();
Bytes expected_smc_result();

// Layer D -- VEH/VCH nanomites. 32-byte state accumulated inside the exception
// handlers across N resolved software breakpoints. A debugger that swallows the
// breakpoints perturbs it. No password input (anti-debug coupling only).
Bytes live_nanomite_state();
Bytes expected_nanomite_state();

// Layer E -- hardware-breakpoint / debug-register coupling. 32-byte digest over
// Dr0..Dr3 and the Dr7 enable bits (read three ways). Clean machine = all zero.
Bytes live_hwbp_digest();
Bytes expected_hwbp_digest();

// Layer F -- SIMD mix (AES-NI/PCLMULQDQ/AVX2) over the password material plus the
// CPUID capability vector. Input = npw_hash. Anti-emulation surface.
Bytes live_simd_mix(const Bytes& npw_hash);
Bytes expected_simd_mix();

// Layer G -- CPUID VM-exit latency bucket + trap-flag single-step accumulator.
// 32-byte digest. Clean machine = bucket 0 + deterministic accumulator. No
// password input (anti-VM / anti-debug coupling only).
Bytes live_timing_bucket();
Bytes expected_timing_bucket();

// Layer H -- Halo's Gate-style salt over the loaded ntdll syscall stubs and the
// KUSER_SHARED_DATA OS version. Clean value is tied to the reference Windows
// build; userland hooks or a different build perturb the final key.
Bytes live_halo_salt();
Bytes expected_halo_salt();

}  // namespace rg6
