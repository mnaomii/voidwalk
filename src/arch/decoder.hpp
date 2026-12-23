#pragma once
#include "address_space.hpp"
#include "arch/instruction.hpp"

#include <cstdint>
#include <memory>
#include <vector>

namespace voidwalk {

// One architecture's instruction decoder. The seam between the arch tier and
// everything above it: no caller of this interface names an architecture.
//
// Threading: implementations keep no per-call state, so the UI thread may call
// decodeLineString() while the decode worker is inside decodeLine().
class Decoder {
public:
    virtual ~Decoder() = default;

    // Decodes the single instruction at file offset `fileOffset`, whose runtime
    // address is `vaddr`, reading bytes from `contents`, and fills `row`'s length,
    // flow and target. Renders no text: that is decodeLineString(), on demand.
    // `row.section` is the caller's to set.
    //
    // Returns the file offset at which the next instruction begins. A return
    // value <= `fileOffset` means no forward progress was made - a truncated or
    // unreadable instruction - and callers must stop sweeping rather than retry.
    // Implementations report that case by return value, not by throwing.
    //
    // Throws std::runtime_error if the architecture has no decoder implemented.
    virtual uint64_t decodeLine(AddressSpace& contents,
                                uint64_t fileOffset,
                                uint64_t vaddr,
                                Row& row) = 0;

    // Decodes the same instruction again and returns its rendered line, in the
    // shape Instruction::decodeLineString() documents. "(bad)" where decodeLine()
    // would make no progress.
    //
    // Throws std::runtime_error if the architecture has no decoder implemented.
    virtual std::string decodeLineString(AddressSpace& contents,
                                         uint64_t fileOffset,
                                         uint64_t vaddr) = 0;
};

} // namespace voidwalk
