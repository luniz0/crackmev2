// path: crackme/protection/timing.cpp
//
// Layer G runtime -- see timing.hpp. On a clean machine the CPUID bucket is 0 and
// the trap-flag accumulator is deterministic, so this reproduces the baked
// kTimingExpected. Harmless: it only times its own CPUID/RDTSC and single-steps
// its own benign instructions.
#include "timing.hpp"

#include <windows.h>

#include <algorithm>

#include <intrin.h>

#include "../crypto/blake2b.hpp"
#include "contributions.hpp"
#include "timing_blob.hpp"

namespace rg6 {
namespace {

inline constexpr char kTimingLabel[] = "RG6|timing|bucket|v1";

inline constexpr int kKTotal = 32;
inline constexpr int kPhaseShift = 3;
inline constexpr uint64_t kP1 = 0x9E3779B97F4A7C15ull;
inline constexpr uint64_t kP2 = 0xC2B2AE3D27D4EB4Full;
inline constexpr uint64_t kFnvOffset = 0xCBF29CE484222325ull;
inline constexpr uint64_t kFnvPrime = 0x100000001B3ull;

// Coarse-quantization thresholds (CPU cycles). Bare-metal CPUID(leaf 0) is a few
// hundred cycles; a hypervisor VM-exit is thousands. Coarse so a clean machine
// stays at bucket 0.
inline constexpr uint64_t kBucket0Max = 750;
inline constexpr uint64_t kBucketStep = 1500;
inline constexpr uint64_t kBucketCap = 7;

// Trap-flag single-step state (only touched while g_tf_active on this thread).
volatile bool g_tf_active;
volatile int g_tf_step;
uint64_t g_tf_acc;

Bytes lit(const char* s) {
    return Bytes(reinterpret_cast<const uint8_t*>(s),
                 reinterpret_cast<const uint8_t*>(s) + std::strlen(s));
}
Bytes le64b(uint64_t v) {
    Bytes o(8);
    for (int i = 0; i < 8; ++i) o[i] = static_cast<uint8_t>(v >> (8 * i));
    return o;
}

uint64_t cpuid_median() {
    const int N = 256;
    uint64_t s[N];
    int regs[4];
    for (int w = 0; w < 16; ++w) __cpuid(regs, 0);  // warm up
    for (int i = 0; i < N; ++i) {
        _mm_lfence();
        uint64_t a = __rdtsc();
        _mm_lfence();
        __cpuid(regs, 0);
        _mm_lfence();
        uint64_t b = __rdtsc();
        _mm_lfence();
        s[i] = b - a;
    }
    std::sort(s, s + N);
    return s[N / 2];
}

uint64_t cpuid_bucket() {
    uint64_t m = cpuid_median();
    if (m < kBucket0Max) return 0;
    uint64_t b = 1 + (m / kBucketStep);
    return b > kBucketCap ? kBucketCap : b;
}

// VEH: arm TF on our INT3, then fold exactly kKTotal single-step traps. The fold
// is driven by g_tf_step (not the stepped instructions), so it is deterministic.
LONG CALLBACK tf_veh(EXCEPTION_POINTERS* ep) {
    if (!g_tf_active) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    CONTEXT* c = ep->ContextRecord;
    if (code == EXCEPTION_BREAKPOINT) {
        auto* rip = reinterpret_cast<uint8_t*>(c->Rip);
        if (*rip == 0xCC) c->Rip += 1;
        g_tf_step = 0;
        c->EFlags |= 0x100;  // set TF -> begin single-stepping
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == EXCEPTION_SINGLE_STEP) {
        int step = g_tf_step;
        if (step < kKTotal) {
            uint64_t phase = static_cast<uint64_t>(step) >> kPhaseShift;
            uint64_t v = phase * kP1 + static_cast<uint64_t>(step) * kP2 + 1;
            g_tf_acc = (g_tf_acc ^ v) * kFnvPrime;
            g_tf_step = step + 1;
        }
        if (g_tf_step >= kKTotal)
            c->EFlags &= ~0x100u;  // done -> stop stepping
        else
            c->EFlags |= 0x100u;   // re-arm TF (Windows clears it per delivery)
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

}  // namespace

Bytes live_timing_bucket() {
    g_tf_acc = kFnvOffset;
    g_tf_step = 0;

    PVOID h = AddVectoredExceptionHandler(1, tf_veh);
    g_tf_active = true;
    __debugbreak();  // arm TF; the next kKTotal instructions single-step
    // Benign local work guarantees >= kKTotal single-stepped instructions land in
    // pure arithmetic (never inside a Win32 call) before TF is cleared.
    volatile uint64_t sink = 0;
    for (int z = 0; z < 64; ++z) sink += static_cast<uint64_t>(z) * z + 1;
    g_tf_active = false;
    if (h) RemoveVectoredExceptionHandler(h);

    uint64_t bucket = cpuid_bucket();

    Bytes msg = lit(kTimingLabel);
    append(msg, le64b(bucket));
    append(msg, le64b(g_tf_acc));
    Bytes res = crypto::blake2b(msg, 32);
    secure_wipe(msg);
    (void)sink;
    return res;
}

// Layer G contributions (declared in contributions.hpp).
Bytes expected_timing_bucket() {
    return Bytes(kTimingExpected, kTimingExpected + 32);
}

}  // namespace rg6
