// path: crackme/protection/string_splicer.hpp
//
// On-demand reconstruction of protected strings. No global "decode everything"
// routine exists: each call rebuilds exactly one string from its scattered,
// per-fragment-encoded bytes. Callers should secure_wipe() the result after use.
#pragma once

#include <string>

#include "spliced_strings.hpp"

namespace rg6 {

std::string reveal(splice::Id id);

}  // namespace rg6
