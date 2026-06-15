#!/usr/bin/env python3
"""RG6 Layer B -- reference virtual machine (author-side, legal/local/harmless).

This module is the SINGLE SOURCE OF TRUTH for Layer B. It contains:
  * the opcode numbering and fixed-width instruction encoding,
  * a tiny label-aware assembler for the bytecode program,
  * a byte-exact reference interpreter that produces `vm_digest` (32 bytes),
  * the XOR-stream encryption used to store the bytecode at rest.

The C++ runtime (vm/vm.cpp) re-implements the SAME semantics, so a clean run on
an un-instrumented machine computes the identical `vm_digest`. That digest is
folded into the flag key schedule (see keyschedule.cpp / generate_flag_blob.py):
tampering with the bytecode, or an emulator that models the 64-bit ALU/rotates
incorrectly, yields a different digest and therefore a wrong key -- the AEAD tag
then fails and nothing decrypts. There is no boolean gate to patch.

Everything here is ordinary arithmetic over 64-bit words; it is harmless and runs
entirely in-process.
"""
import hashlib

# --- machine constants (MUST match vm/opcodes.hpp + vm/vm.cpp) ---------------
MASK64 = (1 << 64) - 1
GOLDEN = 0x9E3779B97F4A7C15
SPLIT_A = 0xBF58476D1CE4E5B9
SPLIT_B = 0x94D049BB133111EB
FNV_OFFSET = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3

NUM_REGS = 16
MEM_WORDS = 64           # power of two; address wraps with MEM_MASK
MEM_MASK = MEM_WORDS - 1
MAX_STEPS = 100000
IMM_REG = 0xFF           # operand-b sentinel: "use the immediate, not a register"

VM_DIGEST_LABEL = b"RG6|vm|digest|v1"
VM_BYTECODE_LABEL = b"RG6|vm|bytecode|v1"

# --- opcodes ----------------------------------------------------------------
OPS = [
    "HALT", "MOV_RI", "MOV_RR", "LOAD", "STORE", "ADD", "SUB", "MUL", "XOR",
    "AND", "OR", "NOT", "ROL", "ROR", "SHL", "SHR", "CMP", "CMOV", "JMP", "JZ",
    "JNZ", "CALL", "RET", "HASH_ROUND", "MIX",
]
OP = {name: i for i, name in enumerate(OPS)}
NUM_OPS = len(OPS)

INSTR_BYTES = 11         # op(1) a(1) b(1) imm(8, little-endian)


def _u64(x):
    return x & MASK64


def _rotl(x, r):
    r &= 63
    if r == 0:
        return x & MASK64
    return ((x << r) | (x >> (64 - r))) & MASK64


def _rotr(x, r):
    r &= 63
    if r == 0:
        return x & MASK64
    return ((x >> r) | (x << (64 - r))) & MASK64


# --- assembler --------------------------------------------------------------
def assemble(source: str) -> bytes:
    """Two-pass label assembler -> fixed-width bytecode."""
    lines = []
    for raw in source.splitlines():
        line = raw.split(";", 1)[0].strip()
        if line:
            lines.append(line)

    # pass 1: resolve labels to instruction indices
    labels, idx = {}, 0
    body = []
    for line in lines:
        if line.endswith(":"):
            labels[line[:-1].strip()] = idx
            continue
        body.append(line)
        idx += 1

    # pass 2: encode
    out = bytearray()
    for line in body:
        parts = line.replace(",", " ").split()
        mnem, args = parts[0], parts[1:]
        op = OP[mnem]
        a = b = 0
        imm = 0

        def reg(tok):
            assert tok[0] in "Rr", tok
            return int(tok[1:])

        def operand(tok):
            # returns (b, imm) for register-or-immediate src2
            if tok[0] in "Rr":
                return reg(tok), 0
            return IMM_REG, _u64(int(tok.lstrip("#"), 0))

        if mnem == "HALT" or mnem == "RET":
            pass
        elif mnem == "MOV_RI":
            a = reg(args[0]); b = IMM_REG; imm = _u64(int(args[1].lstrip("#"), 0))
        elif mnem == "MOV_RR":
            a = reg(args[0]); b = reg(args[1])
        elif mnem in ("LOAD", "STORE"):
            a = reg(args[0]); b = reg(args[1]); imm = _u64(int(args[2].lstrip("#"), 0))
        elif mnem in ("NOT", "MIX"):
            a = reg(args[0])
        elif mnem in ("JMP", "JZ", "JNZ", "CALL"):
            imm = labels[args[0]]
        else:  # ADD SUB MUL XOR AND OR ROL ROR SHL SHR CMP CMOV HASH_ROUND
            a = reg(args[0]); b, imm = operand(args[1])

        out += bytes([op, a & 0xFF, b & 0xFF])
        out += int(imm).to_bytes(8, "little")
    return bytes(out)


# --- bytecode-at-rest encryption (XOR keystream from BLAKE2b) ----------------
def _keystream(n: int) -> bytes:
    key = hashlib.blake2b(VM_BYTECODE_LABEL, digest_size=32).digest()
    out = bytearray()
    block = 0
    while len(out) < n:
        out += hashlib.blake2b(block.to_bytes(8, "little"), key=key,
                               digest_size=32).digest()
        block += 1
    return bytes(out[:n])


def encrypt_bytecode(plain: bytes) -> bytes:
    ks = _keystream(len(plain))
    return bytes(p ^ k for p, k in zip(plain, ks))


def decrypt_bytecode(enc: bytes) -> bytes:
    return encrypt_bytecode(enc)  # XOR stream is symmetric


# --- interpreter ------------------------------------------------------------
def run(bytecode: bytes, npw_hash: bytes) -> bytes:
    """Run the VM with `npw_hash` loaded as input memory; return vm_digest (32)."""
    assert len(bytecode) % INSTR_BYTES == 0
    n_instr = len(bytecode) // INSTR_BYTES

    R = [0] * NUM_REGS
    MEM = [0] * MEM_WORDS
    # password-derived material becomes input memory (4 little-endian words)
    for i in range(4):
        MEM[i] = int.from_bytes(npw_hash[i * 8:i * 8 + 8], "little")

    callstack = []
    zf = False
    fnv = FNV_OFFSET
    pc = 0
    steps = 0

    def fold(bit: int):
        nonlocal fnv
        fnv = _u64((fnv ^ ((bit << 1) | 1)) * FNV_PRIME)

    while pc < n_instr and steps < MAX_STEPS:
        steps += 1
        base = pc * INSTR_BYTES
        op = bytecode[base]
        a = bytecode[base + 1]
        b = bytecode[base + 2]
        imm = int.from_bytes(bytecode[base + 3:base + 11], "little")
        src2 = imm if b == IMM_REG else R[b]
        nxt = pc + 1

        if op == OP["HALT"]:
            break
        elif op == OP["MOV_RI"]:
            R[a] = imm
        elif op == OP["MOV_RR"]:
            R[a] = R[b]
        elif op == OP["LOAD"]:
            R[a] = MEM[(R[b] + imm) & MEM_MASK]
        elif op == OP["STORE"]:
            MEM[(R[b] + imm) & MEM_MASK] = R[a]
        elif op == OP["ADD"]:
            R[a] = _u64(R[a] + src2)
        elif op == OP["SUB"]:
            R[a] = _u64(R[a] - src2)
        elif op == OP["MUL"]:
            R[a] = _u64(R[a] * src2)
        elif op == OP["XOR"]:
            R[a] ^= src2
        elif op == OP["AND"]:
            R[a] &= src2
        elif op == OP["OR"]:
            R[a] |= src2
        elif op == OP["NOT"]:
            R[a] = _u64(~R[a])
        elif op == OP["ROL"]:
            R[a] = _rotl(R[a], src2)
        elif op == OP["ROR"]:
            R[a] = _rotr(R[a], src2)
        elif op == OP["SHL"]:
            R[a] = _u64(R[a] << (src2 & 63))
        elif op == OP["SHR"]:
            R[a] = R[a] >> (src2 & 63)
        elif op == OP["CMP"]:
            zf = (R[a] == src2)
            fold(1 if zf else 0)
        elif op == OP["CMOV"]:
            if zf:
                R[a] = src2
            fold(1 if zf else 0)
        elif op == OP["JMP"]:
            nxt = imm
        elif op == OP["JZ"]:
            taken = zf
            fold(1 if taken else 0)
            nxt = imm if taken else pc + 1
        elif op == OP["JNZ"]:
            taken = not zf
            fold(1 if taken else 0)
            nxt = imm if taken else pc + 1
        elif op == OP["CALL"]:
            callstack.append(pc + 1)
            nxt = imm
        elif op == OP["RET"]:
            nxt = callstack.pop() if callstack else n_instr  # empty -> halt
        elif op == OP["HASH_ROUND"]:
            x = R[a] ^ src2
            x = _u64(x + GOLDEN)
            x ^= x >> 30
            x = _u64(x * SPLIT_A)
            x ^= x >> 27
            R[a] = x
        elif op == OP["MIX"]:
            x = R[a]
            x ^= x >> 30
            x = _u64(x * SPLIT_A)
            x ^= x >> 27
            x = _u64(x * SPLIT_B)
            x ^= x >> 31
            R[a] = x
        else:
            raise ValueError(f"bad opcode {op}")

        pc = nxt

    # serialize machine state -> digest (binds regs, working memory, path-fold)
    state = bytearray()
    for r in R:
        state += r.to_bytes(8, "little")
    for w in MEM[:8]:
        state += w.to_bytes(8, "little")
    state += fnv.to_bytes(8, "little")
    state += steps.to_bytes(8, "little")
    state += (1 if zf else 0).to_bytes(8, "little")
    return hashlib.blake2b(VM_DIGEST_LABEL + bytes(state), digest_size=32).digest()


# --- the Layer B program (assembled, then encrypted for storage) ------------
PROGRAM_SOURCE = """
    LOAD   R0, R15, 0           ; R0 = MEM[0]  (npw_hash word 0)
    LOAD   R1, R15, 1           ; R1 = MEM[1]
    LOAD   R2, R15, 2           ; R2 = MEM[2]
    LOAD   R3, R15, 3           ; R3 = MEM[3]
    MOV_RI R4, 0x9E3779B97F4A7C15
    MOV_RI R5, 12              ; loop counter
    MOV_RI R6, 0              ; running accumulator
loop:
    HASH_ROUND R0, R1
    HASH_ROUND R1, R2
    HASH_ROUND R2, R3
    HASH_ROUND R3, R0
    XOR    R0, R4
    ROL    R1, #17
    MUL    R2, R4
    MIX    R3
    ADD    R6, R0
    XOR    R6, R2
    CALL   sub
    SUB    R5, #1
    CMP    R5, #0
    JNZ    loop
    STORE  R6, R15, 4
    MOV_RR R7, R6
    HALT
sub:
    NOT    R8
    OR     R8, R0
    AND    R8, R3
    ROR    R8, #13
    SHL    R9, #1
    SHR    R9, #1
    CMP    R8, R9
    CMOV   R10, R8            ; flag-driven conditional move
    ADD    R6, R8
    RET
"""


def program_bytecode() -> bytes:
    return assemble(PROGRAM_SOURCE)


def vm_digest(npw_hash: bytes) -> bytes:
    """vm_digest for the canonical program over the given password material."""
    return run(program_bytecode(), npw_hash)
