// path: crackme/protection/timing.hpp
//
// Layer G -- CPUID VM-exit latency + trap-flag sliding window.
//
// Legal / local-only / harmless: it only times this process's own CPUID/RDTSC and
// single-steps its own instructions. No anti-VM/anti-debug boolean to patch -- a
// hypervisor or a single-stepping debugger simply corrupts the derived key.
//
// timing.cpp folds two signals into timing_bucket() (32 bytes): the coarse
// quantized median CPUID latency (bucket 0 on bare metal, shifts under a
// hypervisor that traps CPUID with a VM-exit) and a deterministic trap-flag
// single-step accumulator (perturbed by a debugger that is itself single-stepping).
// Folded under LABEL_TIMING. The clean baseline is bucket-stable, so a clean
// machine (fast or slow) reproduces the baked constant.
#pragma once

#include "../common.hpp"

namespace rg6 {

// Measure the timing signals and return the 32-byte timing_bucket. Deterministic
// (bucket 0) on a clean, un-virtualized, un-debugged machine.
Bytes live_timing_bucket();

}  // namespace rg6
