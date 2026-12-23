#pragma once
#include "arch/decoder.hpp"
#include "arch/x86_64/x86_64_instruction.hpp"

namespace voidwalk {

// The x86/x86-64 length-and-operand decoder.
class X86Decoder : public Decoder {
public:
    // Constructs a decoder for AMD64 when `is64Bit`, otherwise for IA-32. The mode
    // is a property of the binary and fixed for the decoder's lifetime.
    explicit X86Decoder(bool is64Bit) : is64Bit_(is64Bit) {}

    // Decodes one instruction. See Decoder::decodeLine for the full contract.
    // Returns `fileOffset` unchanged when the instruction runs past end-of-file.
    uint64_t decodeLine(AddressSpace& contents,
                        uint64_t fileOffset,
                        uint64_t vaddr,
                        Row& row) override;

    // Decodes one instruction again and renders it. See Decoder::decodeLineString.
    std::string decodeLineString(AddressSpace& contents,
                                 uint64_t fileOffset,
                                 uint64_t vaddr) override;

private:
    // The byte-eating half both of the above share: resolves the instruction at
    // `fileOffset` into `fields` and `simd`, rendering nothing. Same return value
    // as decodeLine.
    uint64_t parse(AddressSpace& contents,
                   uint64_t fileOffset,
                   uint64_t vaddr,
                   x86_64::Fields& fields,
                   x86_64_Mnemonic::Simd& simd) const;

    bool is64Bit_;
};

} // namespace voidwalk
