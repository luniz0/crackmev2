// path: crackme/protection/nanomite.hpp
//
// Layer D -- VEH/VCH nanomites.
//
// Legal / local-only / harmless: this installs a Vectored Exception Handler over
// the program's OWN software breakpoints, in its own process. No injection, no
// anti-debug boolean to patch.
//
// nanomite.cpp raises a sequence of software breakpoints (INT3). A Vectored
// Exception Handler decrypts the matching descriptor (protection/nanomite_blob.hpp),
// performs the intended arithmetic, folds it into a 4-lane accumulator, and steps
// the instruction pointer past the breakpoint; a Vectored Continue Handler folds
// the post-resolution order. nanomite_state() (32 bytes) hashes that accumulator
// and is folded into the key schedule under LABEL_NANO. If a debugger catches the
// INT3 first, the handler never runs, the accumulator differs, and the AEAD fails.
#pragma once

#include "../common.hpp"

namespace rg6 {

// Run the nanomite sequence and return the 32-byte nanomite_state. Deterministic
// on a clean machine where every breakpoint reaches our handler.
Bytes live_nanomite_state();

}  // namespace rg6
