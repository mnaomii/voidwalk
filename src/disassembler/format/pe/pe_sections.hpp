#pragma once
#include <algorithm>
#include <cstdint>
#include <stop_token>
#include <string>
#include <vector>
#include "disassembler/disassembler.hpp"

// PE section-table reader, for PE32 and PE32+.
//
// Unlike ELF, sections are matched by their Characteristics flags, not by name -
// PE section names are conventions (.text/.code/CODE) that a linker is free to
// ignore, while the flags are what the loader itself acts on. Consequence: every
// section of a kind is appended to that kind's list in `common`, in table order - a
// binary with several code sections contributes several entries to `text`.
//
// It also publishes the optional header's ImageBase through `imageBase`, which is
// what turns a section's RVA into the virtual address stored in its Header.
//
// Reads are bounds-checked by AddressSpace (std::length_error past end-of-file);
// the field values are not validated.
namespace voidwalk::pe {

// Which of the four common sections a Characteristics word describes.
enum SectionKind { CODE, DATA, RODATA, BSS, NONE };

// Maps a section's Characteristics field to a SectionKind. Order matters:
// executable wins over everything, then uninitialised data, then initialised data
// split on the WRITE bit. NONE for anything else (debug info, relocations, ...).
inline int classify(uint32_t characteristics) {
	if (characteristics & 0x20000000 || characteristics & 0x20) return CODE;          // EXECUTE or CNT_CODE
	if (characteristics & 0x80)                    return BSS;           // CNT_UNINIT_DATA
	if (characteristics & 0x40) return (characteristics & 0x80000000) ? DATA : RODATA; // INIT_DATA, WRITE?
	return NONE;
}

// Bytes of a section's data in the file. SizeOfRawData (+16) is rounded up to
// FileAlignment, so it counts the zero padding after the last instruction, swept as
// hundreds of `ADD [RAX], AL` rows (B15). VirtualSize (+8) is the real length; some
// linkers leave it 0, then the raw size is all there is.
inline uint32_t sizeInFile(AddressSpace& data, uint64_t entryOffset) {
	const uint32_t virtualSize = data.read_u32(entryOffset + 8);
	const uint32_t rawSize = data.read_u32(entryOffset + 16);
	return virtualSize ? (std::min)(virtualSize, rawSize) : rawSize;
}

// The 8-byte name field, up to its first NUL.
inline std::string sectionName(AddressSpace& data, uint64_t entryOffset) {
	std::string name;
	for (uint64_t at = entryOffset; at < entryOffset + 8; ++at) {
		const char c = static_cast<char>(data.read_u8(at));
		if (c == '\0') break;
		name += c;
	}
	return name;
}

// Calls visit(entryOffset) for every 40-byte header of the section table. `peHeaderOffset`
// is the file offset of the PE signature. NumberOfSections is cut to the entries the file
// can hold. Returns early once `stopToken` is asked to stop.
template <class Visit>
void forEachSection(AddressSpace& data, uint64_t peHeaderOffset, std::stop_token stopToken, Visit&& visit) {
	uint64_t sectionCount = data.read_u16(peHeaderOffset + 6);                // NumberOfSections
	const uint16_t optionalHeaderSize = data.read_u16(peHeaderOffset + 20);   // SizeOfOptionalHeader
	const uint64_t sectionTableOffset = peHeaderOffset + 24 + optionalHeaderSize;

	const uint64_t tableRoom = data.size() - (std::min<uint64_t>)(sectionTableOffset, data.size());
	sectionCount = (std::min)(sectionCount, tableRoom / 40);

	for (uint64_t i = 0; i < sectionCount && !stopToken.stop_requested(); ++i)
		visit(sectionTableOffset + i * 40);
}

// `peHeaderOffset` is the file offset of the PE signature (from the DOS header at 0x3C).
// PE32 and PE32+ differ here only in ImageBase, written to `imageBase`. Returns early once
// `stopToken` is asked to stop.
inline void parseSections(Sections& common, AddressSpace& data, uint64_t peHeaderOffset, bool isPe32Plus, uint64_t& imageBase, std::stop_token stopToken = {}) {
	imageBase = isPe32Plus ? data.read_u64(peHeaderOffset + 48) : data.read_u32(peHeaderOffset + 52);

	forEachSection(data, peHeaderOffset, stopToken, [&](uint64_t entryOffset) {
		std::vector<Header>* list = nullptr;
		switch (classify(data.read_u32(entryOffset + 36))) {
			case CODE:   list = &common.text;     break;
			case DATA:   list = &common.data;     break;
			case RODATA: list = &common.readOnly; break;
			case BSS:    list = &common.bss;      break;
			default:     return;
		}
		list->push_back(Header(imageBase + data.read_u32(entryOffset + 12),   // vaddr
		                       data.read_u32(entryOffset + 20),               // offset
		                       sizeInFile(data, entryOffset),
		                       sectionName(data, entryOffset)));
	});
}

} // namespace voidwalk::pe
