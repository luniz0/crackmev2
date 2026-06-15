// path: crackme/vm/vm.hpp
//
// Layer B register+stack virtual machine. It loads the password-derived material
// (npw_hash) as input memory, runs the encrypted-at-rest bytecode, and returns a
// 32-byte vm_digest that binds the final register/memory state and an opaque
// FNV path-fold over every taken/not-taken branch.
//
// The digest is folded into the flag key schedule. Tampering with the bytecode,
// or running under an emulator that mismodels the 64-bit ALU/rotates, changes the
// digest -> wrong key -> AEAD fails. No boolean gate exists to patch. The VM is
// ordinary in-process arithmetic and is harmless.
#pragma once

#include "../common.hpp"

namespace rg6::vm {

// Decrypt the baked bytecode, run it with `npw_hash` (>=32 bytes) as input
// memory, and return the 32-byte vm_digest. Deterministic on a clean machine.
Bytes run_vm_digest(const Bytes& npw_hash);

}  // namespace rg6::vm
