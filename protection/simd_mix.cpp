// path: crackme/protection/simd_mix.cpp
//
// Layer F runtime -- see simd_mix.hpp. The sequence is byte-identical to the
// software reference in tools/generate_simd.py, so a clean run on the baseline
// CPU reproduces the baked kSimdExpected. Uses only 128-bit AES-NI / PCLMULQDQ /
// SSSE3 intrinsics (no AVX2), so it runs on the Ivy-Bridge-class baseline.
// Harmless: just arithmetic in vector registers.
#include "simd_mix.hpp"

#include <immintrin.h>
#include <intrin.h>

#include "../crypto/blake2b.hpp"
#include "contributions.hpp"
#include "simd_blob.hpp"

namespace rg6 {
namespace {

inline constexpr char kSimdLabel[] = "RG6|simd|mix|v1";

Bytes lit(const char* s) {
    return Bytes(reinterpret_cast<const uint8_t*>(s),
                 reinterpret_cast<const uint8_t*>(s) + std::strlen(s));
}
Bytes le64b(uint64_t v) {
    Bytes o(8);
    for (int i = 0; i < 8; ++i) o[i] = static_cast<uint8_t>(v >> (8 * i));
    return o;
}

// CPUID capability vector: AES-NI | PCLMUL<<1 | AVX<<2 | AVX2<<3. Folded into the
// mix so the baseline feature set is part of the determinism contract.
uint64_t cpu_caps() {
    int info[4] = {};
    __cpuid(info, 1);
    uint64_t aesni = (info[2] >> 25) & 1;
    uint64_t pclmul = (info[2] >> 1) & 1;
    uint64_t avx = (info[2] >> 28) & 1;
    __cpuidex(info, 7, 0);
    uint64_t avx2 = (info[1] >> 5) & 1;
    return aesni | (pclmul << 1) | (avx << 2) | (avx2 << 3);
}

// "Hijacking": move the two working lanes through a non-inlined call boundary so
// the value cannot be followed in GP registers/stack. The transform reverses the
// four 64-bit lanes (half-swap each XMM and cross them), adds per-lane constants
// (add_epi64) and applies a per-lane byte shuffle (shuffle_epi8) -- an exact
// equivalent of the reference's vector stage, in 128-bit SSE so it runs on the
// AES-NI + PCLMULQDQ + SSSE3 baseline (no AVX2 needed).
__declspec(noinline) void sse_stage(__m128i& m0, __m128i& m1, __m128i shuf) {
    const __m128i c01 = _mm_set_epi64x((long long)0xFEDCBA9876543210ull,
                                       0x0123456789ABCDEFll);  // hi=C1, lo=C0
    const __m128i c23 = _mm_set_epi64x(0x2222222222222222ll,
                                       0x1111111111111111ll);  // hi=C3, lo=C2
    __m128i n0 = _mm_shuffle_epi32(m1, 0x4E);  // swap 64-halves of m1 -> (l3,l2)
    __m128i n1 = _mm_shuffle_epi32(m0, 0x4E);  // -> (l1,l0)
    n0 = _mm_add_epi64(n0, c01);
    n1 = _mm_add_epi64(n1, c23);
    m0 = _mm_shuffle_epi8(n0, shuf);
    m1 = _mm_shuffle_epi8(n1, shuf);
}

}  // namespace

Bytes live_simd_mix(const Bytes& npw_hash) {
    const uint8_t* h = npw_hash.data();
    __m128i m0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(h));
    __m128i m1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(h + 16));
    __m128i rk = _mm_setr_epi8(
        (char)0x9e, (char)0x37, (char)0x79, (char)0xb9, (char)0x7f, (char)0x4a,
        (char)0x7c, (char)0x15, (char)0xbf, (char)0x58, (char)0x47, (char)0x6d,
        (char)0x1c, (char)0xe4, (char)0xe5, (char)0xb9);
    const __m128i shuf = _mm_setr_epi8(3, 6, 9, 12, 15, 2, 5, 8, 11, 14, 1, 4, 7,
                                       10, 13, 0);

    for (int r = 0; r < 4; ++r) {
        m0 = _mm_aesenc_si128(m0, _mm_xor_si128(m1, rk));
        m1 = _mm_aesenc_si128(m1, m0);
        __m128i t = _mm_clmulepi64_si128(m0, m1, 0x00);
        t = _mm_shuffle_epi8(t, shuf);
        m0 = _mm_xor_si128(m0, t);
        rk = _mm_aesenc_si128(rk, m1);
    }

    sse_stage(m0, m1, shuf);
    __m128i low = m0, high = m1;

    uint64_t cap = cpu_caps();
    low = _mm_xor_si128(low, _mm_set1_epi64x((long long)cap));

    alignas(16) uint8_t out[32];
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out), low);
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out + 16), high);

    Bytes msg = lit(kSimdLabel);
    append(msg, Bytes(out, out + 32));
    append(msg, le64b(cap));
    Bytes res = crypto::blake2b(msg, 32);
    secure_wipe(msg);
    secure_wipe(out, sizeof(out));
    return res;
}

// Layer F contributions (declared in contributions.hpp).
Bytes expected_simd_mix() {
    return Bytes(kSimdExpected, kSimdExpected + 32);
}

}  // namespace rg6
