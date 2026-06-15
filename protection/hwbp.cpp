// path: crackme/protection/hwbp.cpp
//
// Layer E runtime -- see hwbp.hpp. On a clean machine every debug-register read
// is zero, so this reproduces the baked kHwbpExpected. Harmless: it only reads
// this process's own thread debug registers.
#include "hwbp.hpp"

#include <windows.h>

#include <intrin.h>

#include "../crypto/blake2b.hpp"
#include "contributions.hpp"
#include "hwbp_blob.hpp"

namespace rg6 {
namespace {

inline constexpr char kHwbpLabel[] = "RG6|hwbp|digest|v1";

// Single-step capture state. Driven purely by g_ss_phase so the trap flag is
// always cleared exactly once (gating on a separate "active" flag races with the
// single-stepped instruction and can leave TF set -> unhandled exception).
volatile int g_ss_phase;  // 0:await INT3  1:TF armed  2:captured
uint64_t g_ss_dr[5];

Bytes lit(const char* s) {
    return Bytes(reinterpret_cast<const uint8_t*>(s),
                 reinterpret_cast<const uint8_t*>(s) + std::strlen(s));
}
Bytes le64b(uint64_t v) {
    Bytes o(8);
    for (int i = 0; i < 8; ++i) o[i] = static_cast<uint8_t>(v >> (8 * i));
    return o;
}

void grab(CONTEXT& ctx, uint64_t out[5]) {
    out[0] = ctx.Dr0;
    out[1] = ctx.Dr1;
    out[2] = ctx.Dr2;
    out[3] = ctx.Dr3;
    out[4] = ctx.Dr7 & 0xFFull;  // L0..G3 enable bits only (reserved bits ignored)
}

// Reads the debug registers a second way: arm the trap flag after a breakpoint
// and capture the registers from the single-step trap context. Defeats a
// GetThreadContext hook because the values come straight from the trap frame.
LONG CALLBACK ss_veh(EXCEPTION_POINTERS* ep) {
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    CONTEXT* c = ep->ContextRecord;
    if (code == EXCEPTION_BREAKPOINT && g_ss_phase == 0) {
        auto* rip = reinterpret_cast<uint8_t*>(c->Rip);
        if (*rip == 0xCC) c->Rip += 1;
        c->EFlags |= 0x100;  // set TF -> next instruction single-steps
        g_ss_phase = 1;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == EXCEPTION_SINGLE_STEP && g_ss_phase == 1) {
        grab(*c, g_ss_dr);
        c->EFlags &= ~0x100u;  // clear TF (exactly once)
        g_ss_phase = 2;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

DWORD WINAPI worker(LPVOID) { return 0; }

}  // namespace

Bytes live_hwbp_digest() {
    uint64_t reads[3][5] = {};

    // Read 0: the current thread.
    {
        CONTEXT ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        if (GetThreadContext(GetCurrentThread(), &ctx)) grab(ctx, reads[0]);
    }

    // Read 1: a freshly spawned, never-run (suspended) worker thread -- catches a
    // hardware breakpoint that an analyst set per-thread on the main thread only.
    {
        HANDLE t = CreateThread(nullptr, 0, worker, nullptr, CREATE_SUSPENDED, nullptr);
        if (t) {
            CONTEXT ctx;
            memset(&ctx, 0, sizeof(ctx));
            ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
            if (GetThreadContext(t, &ctx)) grab(ctx, reads[1]);
            ResumeThread(t);
            WaitForSingleObject(t, INFINITE);
            CloseHandle(t);
        }
    }

    // Read 2: from the single-step trap context (GetThreadContext-hook resistant).
    {
        PVOID h = AddVectoredExceptionHandler(1, ss_veh);
        for (int i = 0; i < 5; ++i) g_ss_dr[i] = 0;
        g_ss_phase = 0;
        __debugbreak();          // -> arm TF; the following instruction single-steps
        if (h) RemoveVectoredExceptionHandler(h);
        if (g_ss_phase == 2)
            for (int i = 0; i < 5; ++i) reads[2][i] = g_ss_dr[i];
    }

    Bytes msg = lit(kHwbpLabel);
    for (int r = 0; r < 3; ++r)
        for (int i = 0; i < 5; ++i) append(msg, le64b(reads[r][i]));
    Bytes res = crypto::blake2b(msg, 32);
    secure_wipe(msg);
    return res;
}

// Layer E contributions (declared in contributions.hpp).
Bytes expected_hwbp_digest() {
    return Bytes(kHwbpExpected, kHwbpExpected + 32);
}

}  // namespace rg6
