// path: crackme/protection/halo_gate.hpp
//
// Layer H -- "Halo's Gate"-style in-process salt.
//
// Legal / local-only / harmless: this reads ONLY our own process's loaded ntdll
// image, in our own address space. No other process, no injection, no hooking of
// anything, no direct syscall is executed, nothing leaves the process. It is
// functionally a read of a constant from the program's own memory; it merely
// walks the export stubs so that constant is annoying to spoof from userland.
//
// halo_gate.cpp walks ntdll's export table, reads a few Nt* stub prologue bytes
// and recovers their syscall numbers (SSNs) the Halo's Gate way (parse the
// `mov r10,rcx; mov eax,<ssn>` prologue; neighbor-walk if a stub is hooked), and
// reads one benign stable field (KUSER_SHARED_DATA OS version). halo_salt() =
// BLAKE2b(LABEL_HALO || stub_bytes || ssns || version), folded under LABEL_HALO.
// If an analyst userland-hooks ntdll, the prologue bytes / resolution differ, so
// the salt differs, the key is wrong, and the AEAD fails. No boolean gate.
#pragma once

#include "../common.hpp"

namespace rg6 {

// Read our own ntdll image and return the 32-byte halo_salt. Deterministic on a
// clean (un-hooked) machine for a given OS/ntdll build.
Bytes live_halo_salt();

}  // namespace rg6
