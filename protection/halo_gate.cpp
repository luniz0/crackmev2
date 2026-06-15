// path: crackme/protection/halo_gate.cpp
//
// Layer H runtime -- see halo_gate.hpp. Reads only our own loaded ntdll image and
// a benign read-only OS field; folds them into halo_salt(). On a clean machine
// the value is stable for the OS/ntdll build, so the author captures it once
// (--rg6-dump-halo) and bakes it as kHaloExpected for the --no-protection path.
// Harmless, in-process; no syscall is executed and nothing leaves the process.
#include "halo_gate.hpp"

#include <windows.h>

#include "../crypto/blake2b.hpp"
#include "contributions.hpp"
#include "halo_blob.hpp"

namespace rg6 {
namespace {

inline constexpr char kHaloLabel[] = "RG6|halo|salt|v1";

// The Nt* stubs whose prologues we read. Stable, benign exports.
const char* const kStubNames[] = {
    "NtClose",
    "NtQueryInformationProcess",
    "NtAllocateVirtualMemory",
};
inline constexpr int kStubCount = 3;
inline constexpr int kPrologueBytes = 8;   // 4C 8B D1 B8 <ssn:4>
inline constexpr size_t kStubStride = 0x20;  // typical ntdll syscall-stub spacing

Bytes lit(const char* s) {
    return Bytes(reinterpret_cast<const uint8_t*>(s),
                 reinterpret_cast<const uint8_t*>(s) + std::strlen(s));
}
Bytes le32b(uint32_t v) {
    Bytes o(4);
    for (int i = 0; i < 4; ++i) o[i] = static_cast<uint8_t>(v >> (8 * i));
    return o;
}

// Manually resolve an export by name (no GetProcAddress -- walk the table so an
// IAT/GetProcAddress hook cannot quietly redirect us).
uint8_t* resolve_export(uint8_t* base, const char* name) {
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    DWORD exp_rva =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (!exp_rva) return nullptr;
    auto* exp = reinterpret_cast<IMAGE_EXPORT_DIRECTORY*>(base + exp_rva);
    auto* names = reinterpret_cast<DWORD*>(base + exp->AddressOfNames);
    auto* ords = reinterpret_cast<WORD*>(base + exp->AddressOfNameOrdinals);
    auto* funcs = reinterpret_cast<DWORD*>(base + exp->AddressOfFunctions);
    for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
        const char* fn = reinterpret_cast<const char*>(base + names[i]);
        if (std::strcmp(fn, name) == 0)
            return base + funcs[ords[i]];
    }
    return nullptr;
}

// A clean x64 ntdll syscall stub starts with: 4C 8B D1 B8 <ssn:dword>
//   mov r10, rcx ; mov eax, ssn
bool is_clean_stub(const uint8_t* p) {
    return p && p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8;
}
uint32_t ssn_at(const uint8_t* p) {
    return static_cast<uint32_t>(p[4]) | (static_cast<uint32_t>(p[5]) << 8) |
           (static_cast<uint32_t>(p[6]) << 16) | (static_cast<uint32_t>(p[7]) << 24);
}

// Recover the SSN even if THIS stub is hooked: walk neighboring stubs (laid out in
// SSN order, ~0x20 apart) to a clean one and recover by offset (Halo's Gate).
uint32_t recover_ssn(const uint8_t* stub) {
    if (is_clean_stub(stub)) return ssn_at(stub);
    for (size_t d = 1; d <= 32; ++d) {
        const uint8_t* up = stub + d * kStubStride;
        if (is_clean_stub(up)) return ssn_at(up) - static_cast<uint32_t>(d);
        const uint8_t* dn = stub - d * kStubStride;
        if (is_clean_stub(dn)) return ssn_at(dn) + static_cast<uint32_t>(d);
    }
    return 0xFFFFFFFFu;  // could not resolve (heavily hooked) -> perturbs the salt
}

}  // namespace

Bytes live_halo_salt() {
    Bytes msg = lit(kHaloLabel);

    uint8_t* ntdll = reinterpret_cast<uint8_t*>(GetModuleHandleW(L"ntdll.dll"));
    if (ntdll) {
        for (int i = 0; i < kStubCount; ++i) {
            uint8_t* stub = resolve_export(ntdll, kStubNames[i]);
            uint8_t prologue[kPrologueBytes] = {};
            uint32_t ssn = 0xFFFFFFFFu;
            if (stub) {
                std::memcpy(prologue, stub, kPrologueBytes);
                ssn = recover_ssn(stub);
            }
            append(msg, Bytes(prologue, prologue + kPrologueBytes));
            append(msg, le32b(ssn));
        }
    } else {
        // No ntdll handle (shouldn't happen) -> deterministic "absent" marker.
        for (int i = 0; i < kStubCount; ++i) {
            append(msg, Bytes(kPrologueBytes, 0));
            append(msg, le32b(0xFFFFFFFFu));
        }
    }

    // One benign, stable, read-only field: KUSER_SHARED_DATA OS version. It lives
    // at the fixed user-mode address 0x7FFE0000 in every process.
    const uint8_t* kusd = reinterpret_cast<const uint8_t*>(0x7FFE0000ULL);
    uint32_t major = *reinterpret_cast<const uint32_t*>(kusd + 0x26C);
    uint32_t minor = *reinterpret_cast<const uint32_t*>(kusd + 0x270);
    append(msg, le32b(major));
    append(msg, le32b(minor));

    Bytes res = crypto::blake2b(msg, 32);
    secure_wipe(msg);
    return res;
}

// Layer H contributions (declared in contributions.hpp).
Bytes expected_halo_salt() {
    return Bytes(kHaloExpected, kHaloExpected + 32);
}

}  // namespace rg6
