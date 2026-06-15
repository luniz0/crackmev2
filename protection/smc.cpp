// path: crackme/protection/smc.cpp
//
// Layer C runtime -- see smc.hpp. Semantics are byte-identical to the reference
// in tools/generate_smc.py, so a clean, un-patched run reproduces the baked
// kSmcExpected. Harmless, in-process self-modifying code over its own stubs.
#include "smc.hpp"

#include <windows.h>

#include "../crypto/blake2b.hpp"
#include "../vm/bytecode_blob.hpp"
#include "contributions.hpp"
#include "smc_blob.hpp"

namespace rg6 {
namespace {

inline constexpr char kRegionLabel[] = "RG6|smc|window|v1";
inline constexpr char kChainLabel[] = "RG6|smc|chain|v1";
inline constexpr char kResultLabel[] = "RG6|smc|result|v1";

inline constexpr uint64_t kFnvOffset = 0xCBF29CE484222325ull;
inline constexpr uint64_t kFnvPrime = 0x100000001B3ull;

Bytes lit(const char* s) {
    return Bytes(reinterpret_cast<const uint8_t*>(s),
                 reinterpret_cast<const uint8_t*>(s) + std::strlen(s));
}

Bytes le64b(uint64_t v) {
    Bytes o(8);
    for (int i = 0; i < 8; ++i) o[i] = static_cast<uint8_t>(v >> (8 * i));
    return o;
}

// The stubs are uint64_t f(uint64_t acc) in the Windows x64 ABI (arg RCX, ret RAX).
using StubFn = uint64_t(*)(uint64_t);

uint64_t fnv1a64(const uint8_t* p, size_t n, uint64_t h) {
    for (size_t i = 0; i < n; ++i) {
        h ^= p[i];
        h *= kFnvPrime;
    }
    return h;
}

}  // namespace

Bytes live_smc_result() {
    const size_t region = kSmcRegionLen;
    auto* buf = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, region, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!buf) return Bytes(32, 0);  // alloc failure -> deliberately wrong value
    std::memcpy(buf, kSmcRegionEnc, region);

    Bytes base_key = crypto::blake2b(lit(kRegionLabel), 32);
    Bytes h = crypto::blake2b(lit(kChainLabel), 32);
    uint64_t acc = 0;

    for (size_t i = 0; i < kSmcWindows; ++i) {
        uint8_t* win = buf + i * kSmcWindow;

        // Decrypt window i in place (RW). Only this window is ever plaintext.
        Bytes ks = crypto::blake2b(le64b(i), base_key, 32);
        for (size_t j = 0; j < kSmcWindow; ++j) win[j] ^= ks[j];

        // Hash the decrypted window bytes into the running chain.
        Bytes wp(win, win + kSmcWindow);
        Bytes wh = crypto::blake2b(wp, 32);
        Bytes chain = h;
        append(chain, wh);
        h = crypto::blake2b(chain, 32);
        secure_wipe(wp);

        // Flip to RX, flush the I-cache, and actually execute the stub.
        DWORD old = 0;
        VirtualProtect(win, kSmcWindow, PAGE_EXECUTE_READ, &old);
        FlushInstructionCache(GetCurrentProcess(), win, kSmcWindow);
        StubFn fn = reinterpret_cast<StubFn>(win);
        acc = fn(acc);

        // Re-encrypt window i (RW->encrypt) before advancing.
        VirtualProtect(win, kSmcWindow, PAGE_READWRITE, &old);
        for (size_t j = 0; j < kSmcWindow; ++j) win[j] ^= ks[j];
        secure_wipe(ks);
    }

    Bytes msg = lit(kResultLabel);
    append(msg, h);
    append(msg, le64b(acc));
    Bytes core = crypto::blake2b(msg, 32);

    // Anti-tamper checksum over the baked encrypted region and VM bytecode.
    uint64_t chk = fnv1a64(kSmcRegionEnc, kSmcRegionLen, kFnvOffset);
    chk = fnv1a64(vm::kVmBytecodeEnc, vm::kVmBytecodeLen, chk);
    Bytes cx = le64b(chk);
    for (int j = 0; j < 8; ++j) core[j] ^= cx[j];

    VirtualFree(buf, 0, MEM_RELEASE);
    secure_wipe(h);
    secure_wipe(msg);
    secure_wipe(base_key);
    return core;
}

// Layer C contributions (declared in contributions.hpp).
Bytes expected_smc_result() {
    return Bytes(kSmcExpected, kSmcExpected + 32);
}

}  // namespace rg6
