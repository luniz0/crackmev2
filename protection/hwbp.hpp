// path: crackme/protection/hwbp.hpp
//
// Layer E -- hardware-breakpoint / debug-register coupling.
//
// Legal / local-only / harmless: it only reads this process's OWN thread debug
// registers. No anti-debug boolean to patch -- a hardware breakpoint just
// corrupts the derived key.
//
// hwbp.cpp reads Dr0..Dr3 and the Dr7 enable bits three ways (current thread, a
// spawned suspended worker thread, and inside a single-step VEH that defeats
// GetThreadContext hooking) and hashes them into hwbp_digest() (32 bytes), folded
// under LABEL_HWBP. On a clean machine all debug registers are zero, giving the
// fixed baked constant; an analyst's hardware breakpoint makes a register
// non-zero, so the digest differs, the key is wrong, and the AEAD fails.
#pragma once

#include "../common.hpp"

namespace rg6 {

// Read the debug registers and return the 32-byte hwbp_digest. Deterministic on
// a clean machine (all reads zero).
Bytes live_hwbp_digest();

}  // namespace rg6
