#include "disassembler/format/elf/elf_disassembler.hpp"
#include "disassembler/format/elf/elf_sections.hpp"
#include <stdexcept>
#include <string>

namespace voidwalk {

namespace {

// Maps a ELF e_machine value to the architecture it denotes, or Arch::Unknown.
Arch archOfElfMachine(uint16_t machine) {
	switch (machine) {
		case 0x03: return Arch::X86;
		case 0x28: return Arch::ARM32;
		case 0x3E: return Arch::X86_64;
		case 0xB7: return Arch::AArch64;
		default:   return Arch::Unknown;
	}
}

} // namespace

ELF_Disassembler::ELF_Disassembler(AddressSpace& data, const std::vector<std::ostream*>& outputs, std::stop_token stopToken) : Disassembler(data, outputs) { // constructor
	// 52 bytes is the smaller (ELF32) header; anything shorter cannot be one.
	if (this->contents.size() < 52)
		throw std::runtime_error("Truncated ELF header.");
	const uint16_t machine = this->contents.read_u16(0x12);
	this->setArch(archOfElfMachine(machine));
	if (this->arch == Arch::Unknown) {
		// Asked only now: kernels ignore EI_DATA, so a little-endian program may lie in it.
		if (this->contents.read_u8(5) == 2)
			throw std::runtime_error("Big-endian ELF files are not supported.");
		throw std::runtime_error("Unsupported ELF architecture (e_machine " + std::to_string(machine) + ").");
	}

	// The class says how the headers are laid out, the machine how code is decoded: x32
	// is x86-64 code in 32-bit headers. A class that is neither (kernels ignore that one
	// too) leaves the machine's usual layout.
	const uint8_t elfClass = this->contents.read_u8(4);
	this->is64BitLayout = elfClass == 2 || (elfClass != 1 && voidwalk::is64Bit(this->arch));
	if (this->is64BitLayout && this->contents.size() < 64)
		throw std::runtime_error("Truncated ELF header.");

	this->setHeadersOffsets(stopToken);
	this->dropRepeatedData();
	this->entryAddress = this->is64BitLayout ? this->contents.read_u64(0x18) : this->contents.read_u32(0x18);
}

void ELF_Disassembler::setHeadersOffsets(std::stop_token stopToken) {
	elf::parseSections(this->commonSections, this->extraSections, this->contents, this->is64BitLayout, stopToken);
}

} // namespace voidwalk
