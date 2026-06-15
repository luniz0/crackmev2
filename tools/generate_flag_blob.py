#!/usr/bin/env python3
"""Author-side generator for the RG6 standalone crackme sealed flag.

Mirrors crackme/crypto/keyschedule.cpp exactly, encrypts the real flag with the
password-derived key, and emits crackme/protection/encrypted_flag.hpp. The real
flag and real password never appear in the compiled binary -- only the AEAD
blob (nonce || ciphertext || tag) does, and it only decrypts under the correct
password-derived key.

Phase A: the key depends on the password alone. Later phases extend the IKM and
switch the HKDF salt to the VM digest; update the matching constants in both
this file and keyschedule.cpp together, then regenerate.

Usage:
    python tools/generate_flag_blob.py            # use built-in defaults
    python tools/generate_flag_blob.py --password "..." --flag "FLAG{...}"
"""
import argparse
import hashlib
import hmac
import os
import re
import sys

from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_encrypt as aead_encrypt

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rg6_vm import vm_digest  # Layer B reference VM (folded into the key below)
import generate_smc           # Layer C reference (folded into the key below)
import generate_nanomites     # Layer D reference (folded into the key below)
import generate_hwbp          # Layer E reference (folded into the key below)
import generate_simd          # Layer F reference (folded into the key below)
import generate_timing        # Layer G reference (folded into the key below)

# --- domain constants: MUST match crackme/crypto/keyschedule.hpp -------------
PW_NORM_KEY = b"RG6-pwd-norm-v1"
DOMAIN_SEPARATOR = b"RG6|standalone|final-flag-seal|v2"
LABEL_VM = b"RG6|LABEL|VM|v1"          # Phase B domain-separation label
LABEL_SMC = b"RG6|LABEL|SMC|v1"        # Phase C domain-separation label
LABEL_NANO = b"RG6|LABEL|NANO|v1"      # Phase D domain-separation label
LABEL_HWBP = b"RG6|LABEL|HWBP|v1"      # Phase E domain-separation label
LABEL_SIMD = b"RG6|LABEL|SIMD|v1"      # Phase F domain-separation label
LABEL_TIMING = b"RG6|LABEL|TIMING|v1"  # Phase G domain-separation label
LABEL_HALO = b"RG6|LABEL|HALO|v1"      # Phase H domain-separation label
HKDF_INFO = b"RG6 final flag seal v2"
FLAG_AAD = b"RG6-flag-aad-v2"

# Author defaults. The password is the secret later phases will hide; for now it
# is simply the seed of the flag-encryption key and is NOT stored in the binary.
DEFAULT_PASSWORD = "flaxcanavarlari-crackerlar"
DEFAULT_FLAG = "dehset_crackme_ıkntjhgg_asdhjsad"

WS = b" \t\r\n\x0b\x0c"


def load_halo_expected() -> bytes:
    header = os.path.join(os.path.dirname(__file__), "..", "protection", "halo_blob.hpp")
    with open(header, "r", encoding="utf-8") as f:
        text = f.read()
    match = re.search(r"kHaloExpected\[32\]\s*=\s*\{(.*?)\};", text, re.S)
    if not match:
        raise RuntimeError("kHaloExpected not found in protection/halo_blob.hpp")
    values = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", match.group(1)))
    if len(values) != 32:
        raise RuntimeError(f"kHaloExpected must contain 32 bytes, got {len(values)}")
    return values


def normalize_password(raw: str) -> bytes:
    return raw.encode("utf-8").strip(WS)


def hkdf_sha256(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, t, c = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([c]), hashlib.sha256).digest()
        okm += t
        c += 1
    return okm[:length]


def derive_final_key(normalized_password: bytes) -> bytes:
    npw_hash = hashlib.blake2b(normalized_password, key=PW_NORM_KEY, digest_size=32).digest()
    # Phase A: key material from the password alone.
    km = hashlib.blake2b(npw_hash + DOMAIN_SEPARATOR, digest_size=64).digest()
    # Phase B: fold the VM digest, then switch the HKDF salt to vm_digest[:16].
    vmd = vm_digest(npw_hash)
    km = hashlib.blake2b(km + LABEL_VM + vmd, digest_size=64).digest()
    # Phase C: fold the SMC sliding-window result.
    smc = generate_smc.smc_result_bytes()
    km = hashlib.blake2b(km + LABEL_SMC + smc, digest_size=64).digest()
    # Phase D: fold the nanomite state.
    nano = generate_nanomites.nanomite_state_bytes()
    km = hashlib.blake2b(km + LABEL_NANO + nano, digest_size=64).digest()
    # Phase E: fold the hardware-breakpoint / debug-register digest.
    hwbp = generate_hwbp.hwbp_digest_bytes()
    km = hashlib.blake2b(km + LABEL_HWBP + hwbp, digest_size=64).digest()
    # Phase F: fold the SIMD mix over the password material.
    simd = generate_simd.simd_mix_bytes(npw_hash)
    km = hashlib.blake2b(km + LABEL_SIMD + simd, digest_size=64).digest()
    # Phase G: fold the CPUID-latency bucket + trap-flag accumulator.
    timing = generate_timing.timing_bucket_bytes()
    km = hashlib.blake2b(km + LABEL_TIMING + timing, digest_size=64).digest()
    # Phase H: fold the captured clean ntdll/OS salt.
    halo = load_halo_expected()
    km = hashlib.blake2b(km + LABEL_HALO + halo, digest_size=64).digest()
    return hkdf_sha256(vmd[:16], km, HKDF_INFO, 32)


def emit_header(blob: bytes) -> str:
    rows = []
    for i in range(0, len(blob), 12):
        rows.append("    " + ", ".join(f"0x{b:02x}" for b in blob[i:i + 12]) + ",")
    body = "\n".join(rows)
    return f"""// path: crackme/protection/encrypted_flag.hpp
//
// GENERATED by tools/generate_flag_blob.py -- do not edit by hand.
// Layout: nonce(24) || ciphertext || Poly1305 tag(16).
// Decrypts only under the correct password-derived key (see keyschedule.cpp).
#pragma once

#include <cstddef>
#include <cstdint>

namespace rg6 {{

inline constexpr std::size_t kFlagBlobLen = {len(blob)};
inline constexpr unsigned char kFlagBlob[kFlagBlobLen] = {{
{body}
}};

}}  // namespace rg6
"""


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--password", default=DEFAULT_PASSWORD)
    ap.add_argument("--flag", default=DEFAULT_FLAG)
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    default_out = os.path.join(here, "protection", "encrypted_flag.hpp")
    ap.add_argument("--out", default=default_out)
    args = ap.parse_args()

    key = derive_final_key(normalize_password(args.password))
    nonce = os.urandom(24)
    combined = aead_encrypt(args.flag.encode("utf-8"), FLAG_AAD, nonce, key)
    blob = nonce + combined

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        f.write(emit_header(blob))
    print(f"wrote {args.out} ({len(blob)} bytes; flag={len(args.flag)} chars)")


if __name__ == "__main__":
    main()
