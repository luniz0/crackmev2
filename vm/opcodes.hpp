// path: crackme/vm/opcodes.hpp
//
// Layer B virtual-machine instruction set and machine constants. These MUST stay
// byte-for-byte identical to tools/rg6_vm.py (the author-side reference), so the
// clean-run vm_digest computed here equals the baked constant. The VM is plain
// 64-bit integer arithmetic running in-process -- legal, local, and harmless.
//
// Encoding: each instruction is INSTR_BYTES wide: op(1) a(1) b(1) imm(8, LE).
// For ALU/CMP/CMOV/HASH_ROUND, src2 = (b == kImmReg) ? imm : R[b].
#pragma once

#include <cstddef>
#include <cstdint>

namespace rg6::vm {

// Opcodes -- order/value MUST match rg6_vm.OPS.
enum Op : uint8_t {
    HALT = 0, MOV_RI, MOV_RR, LOAD, STORE, ADD, SUB, MUL, XOR, AND, OR, NOT,
    ROL, ROR, SHL, SHR, CMP, CMOV, JMP, JZ, JNZ, CALL, RET, HASH_ROUND, MIX,
    kNumOps
};

inline constexpr uint64_t kGolden = 0x9E3779B97F4A7C15ull;
inline constexpr uint64_t kSplitA = 0xBF58476D1CE4E5B9ull;
inline constexpr uint64_t kSplitB = 0x94D049BB133111EBull;
inline constexpr uint64_t kFnvOffset = 0xCBF29CE484222325ull;
inline constexpr uint64_t kFnvPrime = 0x100000001B3ull;

inline constexpr int kNumRegs = 16;
inline constexpr int kMemWords = 64;      // power of two
inline constexpr uint64_t kMemMask = kMemWords - 1;
inline constexpr uint64_t kMaxSteps = 100000;
inline constexpr uint8_t kImmReg = 0xFF;  // operand-b: use immediate, not a reg

inline constexpr std::size_t kInstrBytes = 11;

}  // namespace rg6::vm
