#include "arch/aarch64/aarch64_decoder.hpp"

#include <stdexcept>

namespace voidwalk {

// Always throws: no AArch64 decoder exists yet.
uint64_t AArch64Decoder::decodeLine(AddressSpace&, uint64_t, uint64_t, Row&) {
    throw std::runtime_error("Not implemented yet.");
}

// Always throws: no AArch64 decoder exists yet.
std::string AArch64Decoder::decodeLineString(AddressSpace&, uint64_t, uint64_t) {
    throw std::runtime_error("Not implemented yet.");
}

} // namespace voidwalk
