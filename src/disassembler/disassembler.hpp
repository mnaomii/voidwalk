#pragma once
#include <cstdint>
#include <vector>
#include <string>
#include <memory>
#include <atomic>
#include <stop_token>
#include <utility>
#include "address_space.hpp"
#include "chunk_store.hpp"
#include "disassembler/format/section.hpp"
#include "arch/arch.hpp"
#include "arch/decoder.hpp"
#include "arch/instruction.hpp"
#include "arch/x86_64/registers.hpp"


namespace voidwalk {

// The four sections every container has in common. Format-specific extras live in
// the ELF_Sections / PE_Sections structs beside their own reader.
struct Sections {
    std::vector<Header> text, data, readOnly, bss;
};


// Locates .text in a container and sweeps it, one instruction at a time.
//
// Subclasses supply the container format (ELF, PE). The instruction set is reached
// only through `decoder`, so this class names no architecture.
class Disassembler {

private:
    size_t nextEmitIndex{};
    std::vector<std::ostream*> outputStreams;


protected:

    uint64_t imageBase{};
    uint64_t entryAddress{};   // entry point vaddr, set by the subclass from its header
    // The headers are the 64-bit ones: ELF EI_CLASS, PE Magic. Not is64Bit(arch): x32 is
    // x86-64 in 32-bit headers. Set by the subclass.
    bool layout64 = false;

    InstructionStore decodedInstructions;
    ChunkStore<uint64_t> instructionAddresses;
    //std::vector<uint64_t> virtStack;
    Sections commonSections;
    uint64_t offset;

    // Set by setArch() from the subclass constructor, before setHeadersOffsets().
    Arch arch;
    std::unique_ptr<Decoder> decoder;

    Registers_x86_64 registers{};

    AddressSpace& contents;

    virtual void setHeadersOffsets(std::stop_token stopToken)=0;

    // Records the architecture the subclass read from the container header and
    // builds the matching decoder. Leaves `decoder` null for Arch::Unknown.
    void setArch(Arch targetArch) { arch = targetArch; decoder = makeDecoder(targetArch); }

    // File offset of instruction `index`: its vaddr, rebased by its own .text section.
    uint64_t fileOffsetOf(size_t index) const;

    // Drops the data and read-only sections past a file's worth of claimed bytes. Only
    // overlapping sections get there: hundreds of headers over the same bytes, which every
    // reader of the lists (string scans above all) would otherwise walk hundreds of times.
    // Subclass constructors call it once the headers are parsed.
    void dropRepeatedData();

    // [start, end) file offsets of `text`'s bytes, clamped to the file: what the sweep reads.
    std::pair<uint64_t, uint64_t> codeSpan(const Header& text) const;

    std::atomic<size_t> readyCount{0};

public:
    Disassembler(AddressSpace& addressSpace, const std::vector<std::ostream*>& streams)
        : outputStreams(streams), offset(0x00), arch(Arch::Unknown), contents(addressSpace) {};

    // Prints the last decoded line to all the specified streams.
    void emitDecodedLine(bool showVaddr = true) ;

    // Returns the architecture's display name, e.g. "x86_64".
    std::string getArchitecture() const { return archName(arch); }

    // Returns the architecture this binary targets.
    Arch architecture() const { return arch; }

    bool is64BitLayout() const { return layout64; }

    // Virtual address execution starts at (ELF e_entry, PE ImageBase + AddressOfEntryPoint).
    uint64_t entryPoint() const { return entryAddress; }

    // Decodes the instruction at file offset `fileOffset` (runtime address `vaddr`,
    // inside .text section number `section`) and appends its Row and vaddr. Returns
    // the offset of the next instruction; a value <= `fileOffset` means no forward
    // progress, and nothing is appended. Throws std::runtime_error if the
    // architecture was not recognised.
    uint64_t decodeLine(uint64_t fileOffset, uint64_t vaddr, uint32_t section = 0);

    // Instruction `index`'s rendered line ("<MNEMONIC> \t<operands>", see
    // Instruction), re-decoded from the file on every call: no text is kept. Call
    // it only for rows being shown. Index in [0, readyInstructions()).
    std::string decodeLineString(size_t index) const;

    // Instruction `index`'s bytes as lowercase hex read straight from the file,
    // space-separated WITH a trailing space ("48 8b 05 12 34 00 00 "), as
    // Instruction::getMachineCode() spells it. Index in [0, readyInstructions()).
    std::string getMachineCode(size_t index) const;

    virtual ~Disassembler() = default;

    // Sweeps every code section, publishing each row through readyInstructions().
    // Re-runnable; returns early once `stopToken` is asked to stop. Rows decoded before
    // a throw stay valid.
    //
    // An empty code section is no error: it just yields no rows.
    //
    // Throws std::runtime_error when there is no code section, when none of its bytes
    // make a whole instruction, when the architecture has no decoder, or when
    // the code sections claim more bytes than the file has; FileChanged as any read does.
    void decode(std::stop_token stopToken = {});

    void compact() {
        decodedInstructions.shrinkToFit();
        instructionAddresses.shrinkToFit();
    }

    const Registers_x86_64& getRegisters() const { return registers; }
    //const std::vector<uint64_t>& getVirtStack() const { return virtStack; }
    // One Row and one vaddr per instruction, at the same index. No text: that comes
    // from decodeLineString() / getMachineCode() on demand.
    // Both are chunked, not contiguous: the decode worker appends to them while the
    // UI reads them, and a reallocation under a live reader is the one thing that
    // cannot be allowed (see chunk_store.hpp). Index them only in [0, readyInstructions()).
    const InstructionStore& getDecodedInstructions() const { return decodedInstructions; }
    const ChunkStore<uint64_t>& getInstructionAddresses() const { return instructionAddresses; }
    const Sections& getSections() const { return commonSections; }
    AddressSpace& getAddressSpace() { return contents; }

    size_t readyInstructions() const { return readyCount.load(std::memory_order_acquire); }

};

} // namespace voidwalk
