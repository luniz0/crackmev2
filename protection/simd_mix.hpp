// path: crackme/protection/simd_mix.hpp
//
// Layer F -- SIMD hijacking / SSE-AVX mix.
//
// Legal / local-only / harmless: ordinary arithmetic expressed in vector
// registers. No external effect.
//
// simd_mix() runs entirely in XMM registers using AES-NI (_mm_aesenc_si128),
// PCLMULQDQ (_mm_clmulepi64_si128) and SSSE3 byte shuffles, with the CPUID
// capability vector folded in. The data-flow living in vector lanes is the
// primary anti-emulation / anti-symbolic-execution surface -- an emulator that
// mismodels these instructions computes different bytes, so the derived key is
// wrong and the AEAD fails. The required baseline is AES-NI + PCLMULQDQ + SSSE3
// (Ivy-Bridge class); on a CPU lacking them, use --no-protection (which
// substitutes the baked baseline constant). Folded under LABEL_SIMD.
#pragma once

#include "../common.hpp"

namespace rg6 {

// 32-byte SIMD mix of the password material. Deterministic on a baseline CPU.
Bytes live_simd_mix(const Bytes& npw_hash);

}  // namespace rg6
