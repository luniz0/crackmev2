#!/usr/bin/env python3
"""Author-side generator for RG6 Layer C -- self-modifying code (SMC).

Legal / local-only / harmless: this operates strictly on a small block of the
program's OWN bytes, in its own process. No injection, no external target.

What it produces (protection/smc_blob.hpp):
  * kSmcRegionEnc[] -- N fixed-size code windows, each a tiny x64 stub
      uint64_t f(uint64_t acc) { return rotl64(acc ^ K_i, r_i) + C_i; }
    stored ENCRYPTED at rest (per-window XOR keystream). The cleartext of the
    whole region never sits in the binary, and at runtime only ONE window is
    ever decrypted at a time (vm/.. style sliding-window shifter in smc.cpp).
  * kSmcExpected[32] -- the clean-run smc_result() the C++ runtime computes when
    the region is intact and actually executed via SMC. Used by --no-protection.

How it enters the key schedule: smc.cpp returns smc_result() (32 bytes) =
  BLAKE2b(RESULT_LABEL || window_hash_chain || LE64(executed_acc))
  XOR LE64(fnv1a64(kSmcRegionEnc || kVmBytecodeEnc))   # anti-tamper checksum
folded under LABEL_SMC in keyschedule.cpp. Patching the encrypted region or the
VM bytecode, or skipping the SMC execution path, changes smc_result -> wrong
final key -> AEAD silently fails. There is no boolean gate to patch.
"""
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, ROOT)

import rg6_vm  # for the VM bytecode bytes folded into the tamper checksum

MASK64 = (1 << 64) - 1

# Domain labels -- MUST match protection/smc.cpp.
SMC_REGION_LABEL = b"RG6|smc|window|v1"   # per-window keystream base
SMC_CONST_LABEL = b"RG6|smc|const|v1"     # per-window (K,r,C) derivation
SMC_CHAIN_LABEL = b"RG6|smc|chain|v1"     # decrypted-window hash chain seed
SMC_RESULT_LABEL = b"RG6|smc|result|v1"   # final digest domain

N_WINDOWS = 8
WINDOW = 32          # bytes per window (one BLAKE2b-32 keystream block)

FNV_OFFSET = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3


def le64(v: int) -> bytes:
    return (v & MASK64).to_bytes(8, "little")


def rotl64(x: int, r: int) -> int:
    r &= 63
    if r == 0:
        return x & MASK64
    return ((x << r) | (x >> (64 - r))) & MASK64


def fnv1a64(data: bytes) -> int:
    h = FNV_OFFSET
    for b in data:
        h ^= b
        h = (h * FNV_PRIME) & MASK64
    return h


def window_consts(i: int):
    """Deterministic (K, r, C) for window i."""
    key = hashlib.blake2b(SMC_CONST_LABEL, digest_size=32).digest()
    cb = hashlib.blake2b(le64(i), key=key, digest_size=32).digest()
    K = int.from_bytes(cb[0:8], "little")
    C = int.from_bytes(cb[8:16], "little")
    r = (cb[16] % 63) + 1
    return K, r, C


def stub_bytes(K: int, r: int, C: int) -> bytes:
    """x64 machine code: f(acc in RCX) -> RAX = rotl64(acc ^ K, r) + C.

    48 B8 <K>      mov rax, K
    48 31 C8       xor rax, rcx
    48 C1 C0 <r>   rol rax, r
    48 B9 <C>      mov rcx, C
    48 01 C8       add rax, rcx
    C3             ret
    (padded to WINDOW with 0xCC int3 -- never executed, acts as decoy)
    """
    b = bytearray()
    b += b"\x48\xb8" + le64(K)
    b += b"\x48\x31\xc8"
    b += b"\x48\xc1\xc0" + bytes([r])
    b += b"\x48\xb9" + le64(C)
    b += b"\x48\x01\xc8"
    b += b"\xc3"
    assert len(b) <= WINDOW, len(b)
    b += b"\xcc" * (WINDOW - len(b))
    return bytes(b)


def window_keystream(i: int) -> bytes:
    base = hashlib.blake2b(SMC_REGION_LABEL, digest_size=32).digest()
    return hashlib.blake2b(le64(i), key=base, digest_size=32).digest()


def compute():
    """Return (enc_region, expected_smc_result, acc) for the clean image."""
    plains = []
    enc = bytearray()
    for i in range(N_WINDOWS):
        K, r, C = window_consts(i)
        p = stub_bytes(K, r, C)
        plains.append(p)
        ks = window_keystream(i)
        enc += bytes(pb ^ kb for pb, kb in zip(p, ks))

    # Emulate the SMC execution + decrypted-window hash chain (clean image).
    acc = 0
    h = hashlib.blake2b(SMC_CHAIN_LABEL, digest_size=32).digest()
    for i in range(N_WINDOWS):
        K, r, C = window_consts(i)
        wh = hashlib.blake2b(plains[i], digest_size=32).digest()
        h = hashlib.blake2b(h + wh, digest_size=32).digest()
        acc = rotl64(acc ^ K, r)
        acc = (acc + C) & MASK64

    core = hashlib.blake2b(SMC_RESULT_LABEL + h + le64(acc), digest_size=32).digest()

    # Anti-tamper: fold a checksum over the encrypted SMC region and the VM
    # bytecode blob (both baked, both fixed) into the result.
    vmenc = rg6_vm.encrypt_bytecode(rg6_vm.program_bytecode())
    chk = fnv1a64(bytes(enc) + vmenc)
    res = bytearray(core)
    cx = le64(chk)
    for j in range(8):
        res[j] ^= cx[j]
    return bytes(enc), bytes(res), acc


def smc_result_bytes() -> bytes:
    return compute()[1]


def emit_header(enc: bytes, expected: bytes) -> str:
    def rows(data):
        out = []
        for i in range(0, len(data), 12):
            out.append("    " + ", ".join(f"0x{b:02x}" for b in data[i:i + 12]) + ",")
        return "\n".join(out)

    return f"""// path: crackme/protection/smc_blob.hpp
//
// GENERATED by tools/generate_smc.py -- do not edit by hand.
//
// Layer C self-modifying-code region, stored ENCRYPTED at rest (per-window XOR
// keystream from BLAKE2b). smc.cpp decrypts/executes/re-encrypts one window at a
// time, so a static dump never holds the cleartext and a single memory snapshot
// exposes at most one window. `kSmcExpected` is the clean-run smc_result() used
// by the --no-protection dev path (see contributions.hpp).
#pragma once

#include <cstddef>
#include <cstdint>

namespace rg6 {{

inline constexpr std::size_t kSmcWindow = {WINDOW};
inline constexpr std::size_t kSmcWindows = {N_WINDOWS};
inline constexpr std::size_t kSmcRegionLen = {len(enc)};
inline constexpr unsigned char kSmcRegionEnc[kSmcRegionLen] = {{
{rows(enc)}
}};

inline constexpr unsigned char kSmcExpected[32] = {{
{rows(expected)}
}};

}}  // namespace rg6
"""


def main() -> None:
    enc, expected, acc = compute()
    out = os.path.join(ROOT, "protection", "smc_blob.hpp")
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write(emit_header(enc, expected))
    print(f"wrote {out} ({len(enc)} bytes, {N_WINDOWS} windows)")
    print(f"executed acc = {acc:#018x}")
    print(f"expected smc_result = {expected.hex()}")


if __name__ == "__main__":
    main()
