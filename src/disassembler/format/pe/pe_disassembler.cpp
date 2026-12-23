#include "disassembler/format/pe/pe_disassembler.hpp"
#include "address_space.hpp"
#include "disassembler/format/pe/pe_sections.hpp"
#include <stdexcept>
#include <string>

namespace voidwalk {

namespace {

// Maps a PE COFF Machine value to the architecture it denotes, or Arch::Unknown.
Arch archOfPeMachine(uint16_t machine) {
	switch (machine) {
		case 0x14c:  return Arch::X86;
		case 0x8664: return Arch::X86_64;
		case 0xAA64: return Arch::AArch64;
		case 0x1c0:
		case 0x1c4:  return Arch::ARM32;     // ARM, ARMNT (Thumb-2)
		default:     return Arch::Unknown;
	}
}

} // namespace

PE_Disassembler::PE_Disassembler(AddressSpace& data, const std::vector<std::ostream*>& outputs, std::stop_token stopToken) : Disassembler(data, outputs) {

	this->peHeaderOffset = contents.read_u32(0x3C);
	// Up to and including PE32+'s ImageBase, the last field read below.
	if (contents.size() < 56 || peHeaderOffset > contents.size() - 56)
		throw std::runtime_error("Truncated PE header.");

	const uint16_t machine = contents.read_u16(peHeaderOffset + 4);
	this->setArch(archOfPeMachine(machine));
	if (this->arch == Arch::Unknown)
		throw std::runtime_error("Unsupported PE architecture (Machine " + std::to_string(machine) + ").");

	this->setHeadersOffsets(stopToken);
	this->dropRepeatedData();
	// AddressOfEntryPoint: an RVA 16 bytes into the optional header, same in PE32 and PE32+.
	// 0 means there is none (a resource-only DLL), not that code starts at the headers.
	if (const uint32_t entryRva = contents.read_u32(peHeaderOffset + 24 + 16))
		this->entryAddress = imageBase + entryRva;
}

void PE_Disassembler::setHeadersOffsets(std::stop_token stopToken) {
	// The optional header's Magic says which layout it has; anything but the two known
	// values leaves the machine's usual one.
	const uint16_t magic = contents.read_u16(peHeaderOffset + 24);
	const bool isPe32Plus = magic == 0x20B || (magic != 0x10B && voidwalk::is64Bit(this->arch));
	pe::parseSections(this->commonSections, this->contents, this->peHeaderOffset, isPe32Plus, imageBase, stopToken);
}

} // namespace voidwalk
