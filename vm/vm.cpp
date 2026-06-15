// path: crackme/vm/vm.cpp
//
// Layer B virtual machine -- see vm.hpp. Semantics are byte-identical to the
// reference in tools/rg6_vm.py. The dispatch table is rebuilt per run, permuted
// by a session nonce derived from the password hash, so the executed handler
// slots differ each run and the control flow does not map 1:1 to a static
// switch -- yet the computed digest is unchanged (the permutation only shuffles
// where each handler sits, never what it does). Harmless, in-process arithmetic.
#include "vm.hpp"

#include "../crypto/blake2b.hpp"
#include "../protection/contributions.hpp"
#include "bytecode_blob.hpp"
#include "opcodes.hpp"

namespace rg6::vm {
namespace {

inline constexpr char kBytecodeLabel[] = "RG6|vm|bytecode|v1";
inline constexpr char kDigestLabel[] = "RG6|vm|digest|v1";
inline constexpr char kNonceLabel[] = "RG6|vm|nonce|v1";

Bytes lit(const char* s) {
    return Bytes(reinterpret_cast<const uint8_t*>(s),
                 reinterpret_cast<const uint8_t*>(s) + std::strlen(s));
}

inline uint64_t rotl64(uint64_t x, unsigned r) {
    r &= 63;
    return r ? ((x << r) | (x >> (64 - r))) : x;
}
inline uint64_t rotr64(uint64_t x, unsigned r) {
    r &= 63;
    return r ? ((x >> r) | (x << (64 - r))) : x;
}

void le64(Bytes& dst, uint64_t v) {
    for (int i = 0; i < 8; ++i) dst.push_back(static_cast<uint8_t>(v >> (8 * i)));
}
Bytes le64_bytes(uint64_t v) {
    Bytes o;
    le64(o, v);
    return o;
}

// Decrypt the at-rest bytecode with the BLAKE2b XOR keystream (mirror of
// rg6_vm.encrypt_bytecode): block b (32 bytes) = blake2b(LE64(b), key=key).
// The cleartext exists only in this local buffer.
Bytes load_bytecode() {
    Bytes key = crypto::blake2b(lit(kBytecodeLabel), 32);
    Bytes out(kVmBytecodeEnc, kVmBytecodeEnc + kVmBytecodeLen);
    for (size_t blk = 0; blk * 32 < out.size(); ++blk) {
        Bytes ks = crypto::blake2b(le64_bytes(blk), key, 32);
        for (size_t j = 0; j < 32 && blk * 32 + j < out.size(); ++j)
            out[blk * 32 + j] ^= ks[j];
    }
    return out;
}

struct VM {
    uint64_t R[kNumRegs] = {};
    uint64_t MEM[kMemWords] = {};
    std::vector<uint64_t> callstack;
    bool zf = false;
    uint64_t fnv = kFnvOffset;
    uint64_t pc = 0;
    uint64_t nxt = 0;
    uint64_t steps = 0;
    bool halted = false;
    uint64_t n_instr = 0;

    void fold(uint64_t bit) { fnv = (fnv ^ ((bit << 1) | 1ull)) * kFnvPrime; }
};

// One handler per opcode. `src2` is precomputed by the dispatcher.
using Handler = void (*)(VM&, uint8_t a, uint8_t b, uint64_t imm, uint64_t src2);

void h_halt(VM& s, uint8_t, uint8_t, uint64_t, uint64_t) { s.halted = true; }
void h_mov_ri(VM& s, uint8_t a, uint8_t, uint64_t imm, uint64_t) { s.R[a] = imm; }
void h_mov_rr(VM& s, uint8_t a, uint8_t b, uint64_t, uint64_t) { s.R[a] = s.R[b]; }
void h_load(VM& s, uint8_t a, uint8_t b, uint64_t imm, uint64_t) {
    s.R[a] = s.MEM[(s.R[b] + imm) & kMemMask];
}
void h_store(VM& s, uint8_t a, uint8_t b, uint64_t imm, uint64_t) {
    s.MEM[(s.R[b] + imm) & kMemMask] = s.R[a];
}
void h_add(VM& s, uint8_t a, uint8_t, uint64_t, uint64_t v) { s.R[a] += v; }
void h_sub(VM& s, uint8_t a, uint8_t, uint64_t, uint64_t v) { s.R[a] -= v; }
void h_mul(VM& s, uint8_t a, uint8_t, uint64_t, uint64_t v) { s.R[a] *= v; }
void h_xor(VM& s, uint8_t a, uint8_t, uint64_t, uint64_t v) { s.R[a] ^= v; }
void h_and(VM& s, uint8_t a, uint8_t, uint64_t, uint64_t v) { s.R[a] &= v; }
void h_or(VM& s, uint8_t a, uint8_t, uint64_t, uint64_t v) { s.R[a] |= v; }
void h_not(VM& s, uint8_t a, uint8_t, uint64_t, uint64_t) { s.R[a] = ~s.R[a]; }
void h_rol(VM& s, uint8_t a, uint8_t, uint64_t, uint64_t v) { s.R[a] = rotl64(s.R[a], (unsigned)v); }
void h_ror(VM& s, uint8_t a, uint8_t, uint64_t, uint64_t v) { s.R[a] = rotr64(s.R[a], (unsigned)v); }
void h_shl(VM& s, uint8_t a, uint8_t, uint64_t, uint64_t v) { s.R[a] <<= (v & 63); }
void h_shr(VM& s, uint8_t a, uint8_t, uint64_t, uint64_t v) { s.R[a] >>= (v & 63); }
void h_cmp(VM& s, uint8_t a, uint8_t, uint64_t, uint64_t v) {
    s.zf = (s.R[a] == v);
    s.fold(s.zf ? 1 : 0);
}
void h_cmov(VM& s, uint8_t a, uint8_t, uint64_t, uint64_t v) {
    if (s.zf) s.R[a] = v;
    s.fold(s.zf ? 1 : 0);
}
void h_jmp(VM& s, uint8_t, uint8_t, uint64_t imm, uint64_t) { s.nxt = imm; }
void h_jz(VM& s, uint8_t, uint8_t, uint64_t imm, uint64_t) {
    bool taken = s.zf;
    s.fold(taken ? 1 : 0);
    s.nxt = taken ? imm : s.pc + 1;
}
void h_jnz(VM& s, uint8_t, uint8_t, uint64_t imm, uint64_t) {
    bool taken = !s.zf;
    s.fold(taken ? 1 : 0);
    s.nxt = taken ? imm : s.pc + 1;
}
void h_call(VM& s, uint8_t, uint8_t, uint64_t imm, uint64_t) {
    s.callstack.push_back(s.pc + 1);
    s.nxt = imm;
}
void h_ret(VM& s, uint8_t, uint8_t, uint64_t, uint64_t) {
    if (s.callstack.empty()) {
        s.nxt = s.n_instr;
    } else {
        s.nxt = s.callstack.back();
        s.callstack.pop_back();
    }
}
void h_hash_round(VM& s, uint8_t a, uint8_t, uint64_t, uint64_t v) {
    uint64_t x = s.R[a] ^ v;
    x += kGolden;
    x ^= x >> 30;
    x *= kSplitA;
    x ^= x >> 27;
    s.R[a] = x;
}
void h_mix(VM& s, uint8_t a, uint8_t, uint64_t, uint64_t) {
    uint64_t x = s.R[a];
    x ^= x >> 30;
    x *= kSplitA;
    x ^= x >> 27;
    x *= kSplitB;
    x ^= x >> 31;
    s.R[a] = x;
}

// fn[op] in canonical opcode order (matches enum Op / rg6_vm.OPS).
const Handler kFns[kNumOps] = {
    h_halt, h_mov_ri, h_mov_rr, h_load, h_store, h_add, h_sub, h_mul, h_xor,
    h_and, h_or, h_not, h_rol, h_ror, h_shl, h_shr, h_cmp, h_cmov, h_jmp, h_jz,
    h_jnz, h_call, h_ret, h_hash_round, h_mix,
};

// Permute [0,kNumOps) from the session nonce (Fisher-Yates). Affects only WHERE
// each handler is stored, never semantics, so vm_digest is unchanged.
void build_dispatch(const Bytes& npw_hash, Handler table[kNumOps],
                    int slot_of_op[kNumOps]) {
    Bytes seed = npw_hash;
    append(seed, lit(kNonceLabel));
    Bytes nonce = crypto::blake2b(seed, 32);

    int slot[kNumOps];
    for (int i = 0; i < kNumOps; ++i) slot[i] = i;
    for (int i = kNumOps - 1; i > 0; --i) {
        unsigned r = nonce[i % nonce.size()] ^
                     (static_cast<unsigned>(nonce[(i * 7 + 1) % nonce.size()]) << 1);
        int j = static_cast<int>(r % static_cast<unsigned>(i + 1));
        int tmp = slot[i];
        slot[i] = slot[j];
        slot[j] = tmp;
    }
    for (int op = 0; op < kNumOps; ++op) table[slot[op]] = kFns[op];
    for (int op = 0; op < kNumOps; ++op) slot_of_op[op] = slot[op];
}

}  // namespace

Bytes run_vm_digest(const Bytes& npw_hash) {
    Bytes code = load_bytecode();

    VM s;
    s.n_instr = code.size() / kInstrBytes;
    for (int i = 0; i < 4; ++i) {
        uint64_t w = 0;
        for (int j = 0; j < 8; ++j)
            w |= static_cast<uint64_t>(npw_hash[i * 8 + j]) << (8 * j);
        s.MEM[i] = w;
    }

    Handler table[kNumOps];
    int slot_of_op[kNumOps];
    build_dispatch(npw_hash, table, slot_of_op);

    while (s.pc < s.n_instr && s.steps < kMaxSteps) {
        ++s.steps;
        const uint8_t* ins = code.data() + s.pc * kInstrBytes;
        uint8_t op = ins[0], a = ins[1], b = ins[2];
        uint64_t imm = 0;
        for (int j = 0; j < 8; ++j)
            imm |= static_cast<uint64_t>(ins[3 + j]) << (8 * j);
        uint64_t src2 = (b == kImmReg) ? imm : s.R[b];
        s.nxt = s.pc + 1;

        table[slot_of_op[op]](s, a, b, imm, src2);

        if (s.halted) break;
        s.pc = s.nxt;
    }

    Bytes state;
    for (int i = 0; i < kNumRegs; ++i) le64(state, s.R[i]);
    for (int i = 0; i < 8; ++i) le64(state, s.MEM[i]);
    le64(state, s.fnv);
    le64(state, s.steps);
    le64(state, s.zf ? 1 : 0);

    Bytes msg = lit(kDigestLabel);
    append(msg, state);
    return crypto::blake2b(msg, 32);
}

}  // namespace rg6::vm

namespace rg6 {

// Layer B contributions (declared in protection/contributions.hpp).
Bytes live_vm_digest(const Bytes& npw_hash) { return vm::run_vm_digest(npw_hash); }

Bytes expected_vm_digest() {
    return Bytes(vm::kExpectedVmDigest, vm::kExpectedVmDigest + 32);
}

}  // namespace rg6
