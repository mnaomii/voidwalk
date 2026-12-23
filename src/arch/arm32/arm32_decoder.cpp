#include "arch/arm32/arm32_decoder.hpp"

#include <stdexcept>

namespace voidwalk {

// Always throws: no ARM32 decoder exists yet.
uint64_t Arm32Decoder::decodeLine(AddressSpace&, uint64_t, uint64_t, Row&) {
    throw std::runtime_error("Not implemented yet.");
}

// Always throws: no ARM32 decoder exists yet.
std::string Arm32Decoder::decodeLineString(AddressSpace&, uint64_t, uint64_t) {
    throw std::runtime_error("Not implemented yet.");
}

} // namespace voidwalk
