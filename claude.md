use karpathy-guidelines skill
RG6 — Phase C..H + ECC Hardening Build Prompt (continuation)

You are continuing work on the existing, legal, local-only, educational Windows x64 crackme luniz0/crackmev2 (namespace rg6, MSVC, C++20, x64). Phase A (password-sealed AEAD flag) and Phase B (custom register VM) are already done and committed. This prompt adds the remaining layers. Everything you write runs strictly in-process and is harmless; it is anti-reverse-engineering for a CTF, NOT real-world evasion. Do not claim or build EDR-bypass capability.

0. Current repo state (do not re-derive — this is ground truth)


crypto/keyschedule.cpp already implements a staged accumulator spine: Phase A material → fold LABEL_VM || vm_digest() via BLAKE2b → switch HKDF salt to vm_digest()[:16]. The digest is fed straight in, never compared. derive_final_key(npw, no_protection) exists; no_protection swaps each layer's live_* for its baked expected_*.
protection/contributions.hpp is the clean interface; currently declares live_vm_digest(npw_hash) / expected_vm_digest().
vm/ holds the working Layer B VM; tools/rg6_vm.py is its single source of truth; tools/generate_flag_blob.py mirrors the spine and re-seals protection/encrypted_flag.hpp.
Shared API in common.hpp: Bytes (= std::vector<uint8_t>), append(dst,src), from_str/to_str, be64, to_hex, secure_wipe(...). Crypto available: crypto::blake2b, crypto::sha256, crypto::hkdf_sha256, crypto::xchacha20poly1305_*, kAeadKeyBytes, kAeadNonceBytes.


1. The integration contract (unchanged, mandatory)

Every new layer follows the exact pattern Layer B already uses — copy it, don't invent a new one:


Add a live_X() + expected_X() pair to protection/contributions.hpp. live_X() returns 32 bytes computed at runtime (deterministic on a clean machine, different under analysis). expected_X() returns the baked clean-run constant.
In derive_final_key, fold it into the running material with a unique LABEL_X via BLAKE2b, in the fixed order below. Never compare the value to anything — fold it straight in. A perturbed layer must corrupt the key, never trip an if.
Mirror the identical fold in tools/generate_flag_blob.py's derive_final_key, then re-run it to re-seal protection/encrypted_flag.hpp under the new spine.
secure_wipe every intermediate.
Run the 3-case verification (below) green before moving to the next layer.


Fixed fold order (extend the existing spine; keep Phase A and B first):

km = ...Phase A...
km = fold(km, LABEL_VM,    vm_digest)        # B (exists)
km = fold(km, LABEL_SMC,   smc_result)       # C
km = fold(km, LABEL_NANO,  nanomite_state)   # D
km = fold(km, LABEL_HWBP,  hwbp_digest)      # E
km = fold(km, LABEL_SIMD,  simd_mix)         # F
km = fold(km, LABEL_TIMING,timing_bucket)    # G
km = fold(km, LABEL_HALO,  halo_salt)        # H
km = fold(km, LABEL_ECC,   ecc_shared)       # ECC
final_key = hkdf_sha256(salt = vm_digest[:16], ikm = km, info = kHkdfInfo, 32)

The salt stays vm_digest[:16] (B already set it). Add the new LABEL_* constants next to kLabelVm in keyschedule.hpp, mirrored in the Python.

expected_* generation: for any layer whose clean value depends only on fixed inputs (npw_hash, baked tables), compute it in the matching tools/ Python and bake it as a constant header (mirror kExpectedVmDigest). For environment-derived layers (HWBP, timing, halo): the clean machine value is a known constant (e.g. all debug registers 0, no-hypervisor latency bucket, un-hooked ntdll path) — bake that known-clean constant as expected_*, and have --no-protection use it. Document the assumed clean baseline in each file.

2. The 3-case verification (run after every layer)


Clean run, protection ON, correct password → GRANTED (proves C++ live value == Python reference == baked expected).
--no-protection, correct password → GRANTED (baked-expected path still decrypts).
Wrong password → DENIED.


Note the known PowerShell stdin-pipe gotcha (it garbles the password); feed input via Bash printf when testing.


3. Layers to implement, in order

Layer C — SMC: self-modifying code with a sliding-window shifter → smc_result()

A region of executable code is stored encrypted at rest and decrypted one window at a time at runtime, executed, then re-encrypted, so a static dump never holds the whole cleartext and a single memory snapshot only ever exposes one window.


Place a dedicated routine in its own section (#pragma section + __declspec(allocate(...)), or copy a stub into VirtualAlloc'd RW memory). Its bytes are stored XOR/ChaCha-encrypted (generate the encrypted form in a tools/ script).
Divide the region into N fixed-size windows. For window i: VirtualProtect→RW, decrypt with key_i = KDF(base, i), FlushInstructionCache, VirtualProtect→RX, execute, then re-encrypt window i (RW→encrypt→RX) before advancing. Only one window is plaintext at any instant ("sliding-window shifter").
The routine computes smc_result() (32 bytes) as a running hash of the decrypted bytes of each window plus the value it computes — so patching the encrypted region, or skipping the SMC path, changes the result. Also XOR a .text/const-table rolling checksum (FNV-1a or masked SHA-256 over the code section) into smc_result here — this is the anti-patching / tamper check, key-coupled, never branched on.
Mirror the deterministic part (window decryption math + checksum over the baked section image) in tools/generate_smc.py to bake expected_smc_result(). Document that expected_* assumes the un-patched image.


Layer D — VEH/VCH nanomites → nanomite_state()

Replace selected branch/arithmetic sites with faulting instructions (__debugbreak()/INT3, UD2, or a privileged op) and resolve the real operation inside a Vectored Exception Handler (AddVectoredExceptionHandler), with a Vectored Continue Handler (AddVectoredContinueHandler) for post-resolution state.


An encrypted nanomite table maps faulting RIP → (op, operands, real target). The VEH reads ExceptionInfo->ContextRecord, performs the intended computation (a branch decision or a mix step), adjusts Rip, returns EXCEPTION_CONTINUE_EXECUTION. The real targets never appear as direct jmp/jcc in disassembly.
nanomite_state() (32 bytes) = a hash accumulated inside the VEH across all resolved nanomites (resolution order + computed values). Anti-debug coupling: a debugger that catches the INT3 first means the VEH never runs ⇒ accumulator differs ⇒ key corrupts. No anti-debug boolean — the debugger simply breaks the key.
The clean-run accumulator is deterministic (fixed table, fixed inputs) → bake expected_nanomite_state() via tools/generate_nanomites.py.


Layer E — Hardware breakpoint / debug-register coupling → hwbp_digest()


Read Dr0..Dr3 and Dr7 via GetThreadContext(CONTEXT_DEBUG_REGISTERS) on the current thread (and a spawned worker thread, to catch per-thread HWBPs).
hwbp_digest() (32 bytes) = BLAKE2b(LABEL_HWBP || Dr0||Dr1||Dr2||Dr3||Dr7). Clean run: all zero → fixed baked digest. An analyst's hardware breakpoint makes a register non-zero ⇒ digest differs ⇒ key corrupts.
Harden against GetThreadContext hooking: also read the debug registers a second way — inside a short-lived single-step VEH (ties to Layer G's trap flag) — and fold both. expected_hwbp_digest() = the all-clean constant, baked.


Layer F — SIMD hijacking → simd_mix()


simd_mix() (32 bytes) does its work entirely in XMM/YMM via intrinsics: _mm_aesenc_si128 (AES-NI as a mixing primitive), _mm_shuffle_epi8, _mm_clmulepi64_si128 (PCLMULQDQ), AVX2 _mm256_*. The data-flow lives in vector registers, which many emulators / symbolic engines model poorly or not at all → primary anti-emulation / anti-symbolic-execution surface.
"Hijacking": stash key-schedule intermediate state in upper YMM lanes across a call boundary and recombine later, so the value can't be followed in GP registers/stack. Use CPUID to read AES-NI/AVX2 support and fold the capability vector itself into the mix (document the required baseline — AVX2+AES-NI; otherwise the --no-protection-style baked fallback). expected_simd_mix() baked from tools/generate_simd_vectors.py computing the same mix in software.


Layer G — CPUID VM-exit latency + trap-flag sliding window → timing_bucket()

Two coupled signals folded into one 32-byte value:


CPUID VM-exit latency: CPUID forces a VM-exit under most hypervisors. Time tight CPUID loops vs. a control loop of non-exiting instructions using serialized RDTSCP/LFENCE+RDTSC. Take a robust statistic (median of many samples, discard outliers) and quantize coarsely into a bucket so a clean bare-metal machine (fast or slow) lands in the same bucket, while a hypervisor/emulator shifts buckets. Coarse quantization is critical — normal jitter must not flip the bucket.
Trap-flag sliding window: set TF to single-step a window of instructions, catch each SINGLE_STEP in a VEH, advance a small state machine folding a per-step value; slide the window across several short bursts and accumulate. A debugger that is itself single-stepping perturbs TF delivery ⇒ accumulator differs.
timing_bucket() = BLAKE2b(LABEL_TIMING || cpuid_bucket || tf_accumulator). expected_* = the baked clean (no-hypervisor, no-debugger) constant. Document the coarse thresholds and that the clean baseline is bucket-stable.


Layer H — "Halo's Gate"–style direct-syscall–derived salt → halo_salt()


Purpose: derive a deterministic salt in a way that's annoying to userland-hook. In-process, harmless, no EDR evasion — state this in the file header.




Walk ntdll's export table; for a couple of Nt* stubs read the prologue (mov r10,rcx; mov eax,<ssn>) to recover the SSN. If a stub's first bytes are a jmp (hooked), use the Halo's Gate neighbor-walk: step to adjacent un-hooked stubs (ssn ± k) and recover the number by offset. Implement a tiny direct-syscall trampoline as a MASM .asm file compiled into the project (mov r10,rcx; mov eax,ssn; syscall; ret).
Direct-syscall a benign, deterministic, non-secret query (e.g. NtQueryInformationProcess for a stable field, or read a fixed field from KUSER_SHARED_DATA/PEB). halo_salt() (32 bytes) = BLAKE2b(LABEL_HALO || resolved_ssns || stub_prologue_bytes || queried_value). Coupling: folding the resolved SSNs and the stub bytes means a userland hook on ntdll (common in sandboxes) perturbs the salt. expected_halo_salt() = baked clean (un-hooked) constant.


ECC layer — Curve25519 (X25519 + Ed25519) → ecc_shared()

Add a self-contained, constant-time Curve25519 implementation in crypto/ec25519.{hpp,cpp} (no libsodium): field arithmetic mod 2^255−19, X25519 scalar mult, Ed25519 sign/verify. Constant-time: no secret-dependent branches or table indices; use a ct_eq for comparisons.


Bind the flag to an author key: bake an Ed25519 author public key and a signature over kFlagBlob || key-schedule transcript into the binary; verify at runtime (fold the verification result's transcript, don't branch).
Derive ecc_shared() (32 bytes) from an X25519 shared secret between the baked author public key and an ephemeral scalar reconstructed only from correct password-derived material (e.g. clamp(npw_hash-derived bytes)). Fold ecc_shared() into the spine under LABEL_ECC. The flag only decrypts when the ECC component is correct → the challenge becomes a real key-recovery problem, not a guess-the-word.
tools/generate_ecc_material.py produces the author keypair (only the public key ships), the signature, and bakes expected_ecc_shared(). Provide test vectors verified against a known reference (e.g. Python cryptography/nacl) so your from-scratch curve is correct.



4. Cross-cutting (do these as you go / last)


String splicer: route every new user-visible/diagnostic string and every LABEL_* through the existing reveal() splicer; extend tools/generate_string_splices.py (or the equivalent generator producing protection/spliced_strings.hpp). No new plaintext literals. secure_wipe after use.
Anti-patching/tamper: delivered inside Layer C (the section checksum XOR'd into smc_result). Confirm patching any code byte changes the key.
Anti-symbolic execution: beyond SIMD/VM, add ≥2 documented opaque predicates whose resolution needs real arithmetic over the password material, and route the VM branch-fold through many input-dependent conditionals to make path explosion expensive.
Anti-emulation: covered by Layers B/F/G/H; add docs/anti_analysis.md naming which emulator weakness each layer targets.
.gitignore + repo hygiene (do FIRST, before any new code): add .gitignore (build/, x64/, *.obj, *.exe, *.pdb, *.iobj, *.ipdb, *.user, __pycache__/, *.pyc) and git rm --cached the already-committed artifacts under x64/, crackme/x64/, and tools/__pycache__/. A committed .exe/.pdb leaks symbols to solvers — remove them.


5. Tooling, tests, project file


Every baked blob/constant gets a reproducible tools/*.py generator producing byte-identical output to the C++ clean-run computation. Build must be reproducible from password + tools.
Add/extend a tests/ self-test (run with --no-protection): AEAD round-trips; each expected_*() equals its baked constant; VM digest matches reference; X25519 agreement and Ed25519 sign/verify match the reference vectors; full clean-run final_key decrypts the flag.
Update crackme.vcxproj/.filters for every new file, including enabling MASM build customization for the Layer H .asm trampoline. Target x64, C++20, /O2, AVX2 codegen where needed, ASLR/DEP on.


6. Execution rules


First: the .gitignore + git rm --cached cleanup (section 4 last bullet).
Then implement one layer at a time in the fold order: C → D → E → F → G → H → ECC.
After each layer: mirror the fold in generate_flag_blob.py, re-seal the flag blob, build, and get the 3-case verification green before continuing. Stop and report after each layer; do not chain layers without a green checkpoint.
Every new file gets a top-of-file comment block: what it does, why it's harmless/in-process, and how its value enters the key schedule.
Preserve the existing default password/flag throughout; the real values are set at the very end.


Start with the .gitignore cleanup, then Layer C. Report back after C with the 3-case results.