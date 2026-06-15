// path: crackme/protection/nanomite.cpp
//
// Layer D runtime -- see nanomite.hpp. Semantics are byte-identical to the
// reference in tools/generate_nanomites.py, so a clean run (every INT3 delivered
// to our VEH) reproduces the baked kNmExpected. Harmless, in-process exception
// handling over the program's own breakpoints.
#include "nanomite.hpp"

#include <windows.h>

#include <intrin.h>

#include "../crypto/blake2b.hpp"
#include "contributions.hpp"
#include "nanomite_blob.hpp"

namespace rg6 {
namespace {

inline constexpr char kTableLabel[] = "RG6|nm|table|v1";
inline constexpr char kStateLabel[] = "RG6|nm|state|v1";

inline constexpr uint64_t kGolden = 0x9E3779B97F4A7C15ull;
inline constexpr uint64_t kSplitA = 0xBF58476D1CE4E5B9ull;
inline constexpr uint64_t kFnvOffset = 0xCBF29CE484222325ull;
inline constexpr uint64_t kFnvPrime = 0x100000001B3ull;
inline constexpr uint64_t kVchK = 0x9E3779B97F4A7C15ull;
inline constexpr uint64_t kVchAdd = 0xABCDull;

// Per-resolution state shared with the handlers. Only touched while g_active is
// set, and only from this thread, so plain globals are sufficient.
volatile LONG g_idx;
bool g_active;
const uint8_t* g_table;  // decrypted descriptor table (transient)
uint64_t g_state[4];
uint64_t g_fnv;
uint64_t g_vch;
PVOID g_veh;
PVOID g_vch_handle;

Bytes lit(const char* s) {
    return Bytes(reinterpret_cast<const uint8_t*>(s),
                 reinterpret_cast<const uint8_t*>(s) + std::strlen(s));
}
Bytes le64b(uint64_t v) {
    Bytes o(8);
    for (int i = 0; i < 8; ++i) o[i] = static_cast<uint8_t>(v >> (8 * i));
    return o;
}
inline uint64_t rotl64(uint64_t x, unsigned r) {
    r &= 63;
    return r ? ((x << r) | (x >> (64 - r))) : x;
}
inline uint64_t le64_at(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

uint64_t apply_op(uint64_t x, uint8_t op, uint64_t imm) {
    switch (op) {
        case 0: return x + imm;             // ADD
        case 1: return x ^ imm;             // XOR
        case 2: return x * (imm | 1ull);    // MUL (odd)
        case 3: return rotl64(x, static_cast<unsigned>(imm & 63));  // ROL
        case 4: return x - imm;             // SUB
        default: {                          // MIX (splitmix-style)
            uint64_t y = x ^ imm;
            y += kGolden;
            y ^= y >> 30;
            y *= kSplitA;
            y ^= y >> 27;
            return y;
        }
    }
}

// Vectored Exception Handler: resolves the current nanomite from the encrypted
// table and steps past the INT3.
LONG CALLBACK veh(EXCEPTION_POINTERS* ep) {
    if (!g_active) return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT)
        return EXCEPTION_CONTINUE_SEARCH;

    LONG i = g_idx;
    const uint8_t* d = g_table + static_cast<size_t>(i) * kNmDescBytes;
    uint8_t op = d[0];
    uint8_t lane = d[1] & 3;
    uint64_t imm = le64_at(d + 2);

    uint64_t x = apply_op(g_state[lane], op, imm);
    g_state[lane] = x;
    g_fnv = (g_fnv ^ (x + static_cast<uint64_t>(i))) * kFnvPrime;

    // Step over the INT3. On Windows x64 the reported Rip is normally just past
    // the 0xCC; if it points AT the byte, advance one. Robust to both.
    auto* rip = reinterpret_cast<uint8_t*>(ep->ContextRecord->Rip);
    if (*rip == 0xCC) ep->ContextRecord->Rip += 1;
    return EXCEPTION_CONTINUE_EXECUTION;
}

// Vectored Continue Handler: folds the post-resolution order.
LONG CALLBACK vch(EXCEPTION_POINTERS* ep) {
    if (!g_active) return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT)
        return EXCEPTION_CONTINUE_SEARCH;
    uint64_t i = static_cast<uint64_t>(g_idx);
    g_vch = (g_vch ^ (i * kVchK + kVchAdd)) * kFnvPrime;
    return EXCEPTION_CONTINUE_SEARCH;
}

}  // namespace

Bytes live_nanomite_state() {
    // Decrypt the descriptor table into a transient buffer (mirror of the Python
    // keystream): block b = blake2b(LE64(b), key=blake2b(label)).
    Bytes key = crypto::blake2b(lit(kTableLabel), 32);
    Bytes table(kNmTableEnc, kNmTableEnc + kNmTableLen);
    for (size_t blk = 0; blk * 32 < table.size(); ++blk) {
        Bytes ks = crypto::blake2b(le64b(blk), key, 32);
        for (size_t j = 0; j < 32 && blk * 32 + j < table.size(); ++j)
            table[blk * 32 + j] ^= ks[j];
    }

    g_table = table.data();
    for (int i = 0; i < 4; ++i) g_state[i] = 0;
    g_fnv = kFnvOffset;
    g_vch = kFnvOffset;

    g_veh = AddVectoredExceptionHandler(1, veh);
    g_vch_handle = AddVectoredContinueHandler(1, vch);
    g_active = true;

    for (LONG i = 0; i < static_cast<LONG>(kNmCount); ++i) {
        g_idx = i;
        __debugbreak();  // INT3 -> resolved inside the VEH
    }

    g_active = false;
    if (g_vch_handle) RemoveVectoredContinueHandler(g_vch_handle);
    if (g_veh) RemoveVectoredExceptionHandler(g_veh);

    Bytes msg = lit(kStateLabel);
    for (int i = 0; i < 4; ++i) append(msg, le64b(g_state[i]));
    append(msg, le64b(g_fnv));
    append(msg, le64b(g_vch));
    Bytes res = crypto::blake2b(msg, 32);

    secure_wipe(table);
    secure_wipe(key);
    secure_wipe(msg);
    g_table = nullptr;
    return res;
}

// Layer D contributions (declared in contributions.hpp).
Bytes expected_nanomite_state() {
    return Bytes(kNmExpected, kNmExpected + 32);
}

}  // namespace rg6
