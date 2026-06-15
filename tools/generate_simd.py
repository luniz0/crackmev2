#!/usr/bin/env python3
"""Author-side generator + software reference for RG6 Layer F -- SIMD mix.

Legal / local-only / harmless: ordinary arithmetic, just expressed in vector
registers at runtime.

simd_mix() does its work entirely in XMM/YMM registers via AES-NI
(_mm_aesenc_si128), PCLMULQDQ (_mm_clmulepi64_si128), byte shuffles
(_mm_shuffle_epi8) and AVX2 (_mm256_*). The data-flow living in vector lanes is
the primary anti-emulation / anti-symbolic-execution surface: an emulator that
mismodels AVX2/AES-NI/PCLMULQDQ computes different bytes -> wrong key -> AEAD
fails. The CPUID capability vector (AES-NI|PCLMUL|AVX|AVX2) is folded in too, so
the documented baseline (all four present) is part of the determinism contract.

This module re-implements the exact same mix in pure-Python software so the
baked expected_simd_mix() (default password) and the sealed flag agree with the
clean C++ runtime. Folded under LABEL_SIMD.
"""
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, ROOT)

import generate_flag_blob as gfb

MASK64 = (1 << 64) - 1

SIMD_LABEL = b"RG6|simd|mix|v1"            # MUST match protection/simd_mix.cpp
K0 = bytes.fromhex("9e3779b97f4a7c15bf58476d1ce4e5b9")
SHUF = [3, 6, 9, 12, 15, 2, 5, 8, 11, 14, 1, 4, 7, 10, 13, 0]
CONST256 = [0x0123456789ABCDEF, 0xFEDCBA9876543210,
            0x1111111111111111, 0x2222222222222222]
ROUNDS = 4
# Baseline CPU = AES-NI + PCLMULQDQ + AVX (Ivy Bridge class); AVX2 not required.
# cap = AES-NI | PCLMUL<<1 | AVX<<2 | AVX2<<3 -> 1 | 2 | 4 | 0 = 7. The vector
# stage uses only 128-bit SSE/AES/PCLMUL/SSSE3 so it runs on the baseline; the
# capability vector is folded in so a different feature set shifts the key.
CAP_BASELINE = 0x7

# --- AES round (== _mm_aesenc_si128: SubBytes,ShiftRows,MixColumns, ^roundkey) -
SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16")


def _xtime(a: int) -> int:
    a <<= 1
    if a & 0x100:
        a ^= 0x11B
    return a & 0xFF


def _mul3(a: int) -> int:
    return _xtime(a) ^ a


def aes_round(state: bytes, key: bytes) -> bytes:
    # byte index = col*4 + row (AES-NI column-major layout)
    s = [SBOX[b] for b in state]
    sr = [0] * 16
    for col in range(4):
        for row in range(4):
            sr[col * 4 + row] = s[((col + row) % 4) * 4 + row]
    mc = [0] * 16
    for col in range(4):
        c0, c1, c2, c3 = (sr[col * 4 + r] for r in range(4))
        mc[col * 4 + 0] = _xtime(c0) ^ _mul3(c1) ^ c2 ^ c3
        mc[col * 4 + 1] = c0 ^ _xtime(c1) ^ _mul3(c2) ^ c3
        mc[col * 4 + 2] = c0 ^ c1 ^ _xtime(c2) ^ _mul3(c3)
        mc[col * 4 + 3] = _mul3(c0) ^ c1 ^ c2 ^ _xtime(c3)
    return bytes(mc[i] ^ key[i] for i in range(16))


def xor16(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def clmul128le(x: int, y: int) -> bytes:
    """Carryless multiply of two 64-bit values -> 16 bytes (little-endian)."""
    r = 0
    for i in range(64):
        if (y >> i) & 1:
            r ^= x << i
    return (r & ((1 << 128) - 1)).to_bytes(16, "little")


def shuffle(a: bytes, mask) -> bytes:
    return bytes(0 if (m & 0x80) else a[m & 0x0F] for m in mask)


def u64(b: bytes) -> int:
    return int.from_bytes(b, "little")


def le8(v: int) -> bytes:
    return (v & MASK64).to_bytes(8, "little")


def simd_mix_bytes(npw_hash: bytes, cap: int = CAP_BASELINE) -> bytes:
    m0 = npw_hash[0:16]
    m1 = npw_hash[16:32]
    rk = K0
    for _ in range(ROUNDS):
        m0 = aes_round(m0, xor16(m1, rk))
        m1 = aes_round(m1, m0)
        t = clmul128le(u64(m0[0:8]), u64(m1[0:8]))
        t = shuffle(t, SHUF)
        m0 = xor16(m0, t)
        rk = aes_round(rk, m1)

    # Vector stage on the four 64-bit lanes [m0lo, m0hi, m1lo, m1hi]. The C++ side
    # implements this with 128-bit SSE (half-swap + add_epi64 + shuffle_epi8).
    lanes = [u64(m0[0:8]), u64(m0[8:16]), u64(m1[0:8]), u64(m1[8:16])]
    perm = [lanes[3], lanes[2], lanes[1], lanes[0]]              # reverse 4 lanes
    perm = [(perm[j] + CONST256[j]) & MASK64 for j in range(4)]  # add_epi64
    low = shuffle(le8(perm[0]) + le8(perm[1]), SHUF)             # shuffle_epi8 lane0
    high = shuffle(le8(perm[2]) + le8(perm[3]), SHUF)            # shuffle_epi8 lane1

    capb = le8(cap)
    m0f = xor16(low, capb + capb)                               # set1_epi64(cap)
    out = m0f + high
    return hashlib.blake2b(SIMD_LABEL + out + le8(cap), digest_size=32).digest()


def default_npw_hash() -> bytes:
    npw = gfb.normalize_password(gfb.DEFAULT_PASSWORD)
    return hashlib.blake2b(npw, key=gfb.PW_NORM_KEY, digest_size=32).digest()


def emit_header(expected: bytes) -> str:
    rows = "\n".join(
        "    " + ", ".join(f"0x{b:02x}" for b in expected[i:i + 12]) + ","
        for i in range(0, len(expected), 12))
    return f"""// path: crackme/protection/simd_blob.hpp
//
// GENERATED by tools/generate_simd.py -- do not edit by hand.
//
// Layer F clean-run simd_mix() over the default password material on the baseline
// CPU (AES-NI + PCLMULQDQ + AVX + AVX2). Used by the --no-protection dev path.
#pragma once

#include <cstdint>

namespace rg6 {{

inline constexpr unsigned char kSimdExpected[32] = {{
{rows}
}};

}}  // namespace rg6
"""


def main() -> None:
    expected = simd_mix_bytes(default_npw_hash())
    out = os.path.join(ROOT, "protection", "simd_blob.hpp")
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write(emit_header(expected))
    print(f"wrote {out}")
    print(f"expected simd_mix = {expected.hex()}")


if __name__ == "__main__":
    main()
