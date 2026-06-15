// path: crackme/protection/string_splicer.cpp
#include "string_splicer.hpp"

#include <cstdint>

namespace rg6 {

namespace {
inline uint8_t ror8(uint8_t v, int r) {
    r &= 7;
    return r ? static_cast<uint8_t>((v >> r) | (v << (8 - r))) : v;
}
}  // namespace

std::string reveal(splice::Id id) {
    using namespace splice;
    const StrRef& ref = kStrings[static_cast<int>(id)];
    std::string out;
    for (uint16_t k = 0; k < ref.count; ++k) {
        const Frag& f = kFrags[kStrFragIdx[ref.start + k]];
        for (uint8_t j = 0; j < f.len; ++j) {
            uint8_t t = kPool[f.off + j];   // encode: rol8(((c+ad)&0xff)^xr, ro)
            t = ror8(t, f.ro);
            t ^= f.xr;
            t = static_cast<uint8_t>(t - f.ad);
            out.push_back(static_cast<char>(t));
        }
    }
    return out;
}

}  // namespace rg6
