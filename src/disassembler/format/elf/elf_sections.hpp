#pragma once
#include "disassembler/disassembler.hpp"
#include "address_space.hpp"
#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <stop_token>
#include <string>



// ELF section-header-table reader, for both classes: ELFCLASS32 and ELFCLASS64 hold the
// same fields at different offsets and widths.
//
// Walks the entries at e_shoff, resolves each sh_name through the .shstrtab section, and
// stores the entries it recognises: appended to `common` (the four common sections -
// lists, since ELF allows a name to repeat) or assigned into `extra` (the ELF-only ones,
// at most one each in practice). A section the file does not have leaves its `common`
// list empty, or its `extra` Header all-zero.
//
// Section NAMES are the key, so a stripped or non-standard binary simply yields
// fewer sections rather than an error.
//
// Every number here is the file's word and may be a lie. The work is bounded by the file's
// size (B05): the entry size must be the class's own, the count is cut to the entries the
// file can hold, and a name is read only as far as the longest one we look for. sh_offset
// and sh_size are copied verbatim and can exceed the file (see Header::getSize).
namespace voidwalk::elf {

struct Entry { uint64_t name, type, vaddr, offset, size, link; };

// Calls visit(index, entry, readName) for every header of the table, the null one included.
// readName(limit) is the section's name, cut at `limit` bytes; empty without a name table.
// Throws std::runtime_error for a table outside the file or an entry size that is not the
// class's. Returns early once `stopToken` is asked to stop.
template <class Visit>
void forEachSection(AddressSpace& data, bool is64, std::stop_token stopToken, Visit&& visit) {
	const uint64_t entrySize = is64 ? 64 : 40;
	// An Addr / Off / Xword field: 8 bytes in ELF64, 4 in ELF32.
	auto readWord = [&](uint64_t offset) -> uint64_t { return is64 ? data.read_u64(offset) : data.read_u32(offset); };

	const uint64_t tableOffset = readWord(is64 ? 0x28 : 0x20);              // e_shoff
	const uint64_t statedEntrySize = data.read_u16(is64 ? 0x3A : 0x2E);     // e_shentsize
	uint64_t sectionCount = data.read_u16(is64 ? 0x3C : 0x30);              // e_shnum
	uint64_t namesIndex = data.read_u16(is64 ? 0x3E : 0x32);                // e_shstrndx

	if (tableOffset == 0) return;   // no section headers at all (sstrip)
	if (tableOffset > data.size() || data.size() - tableOffset < entrySize)
		throw std::runtime_error("The ELF section header table lies outside the file.");
	if (statedEntrySize != entrySize)
		throw std::runtime_error("Invalid ELF section header size (" + std::to_string(statedEntrySize) + ").");

	auto entryAt = [&](uint64_t index) -> Entry {
		const uint64_t at = tableOffset + index * entrySize;
		return is64 ? Entry{ data.read_u32(at), data.read_u32(at + 4), data.read_u64(at + 0x10), data.read_u64(at + 0x18), data.read_u64(at + 0x20), data.read_u32(at + 0x28) }
		            : Entry{ data.read_u32(at), data.read_u32(at + 4), data.read_u32(at + 0x0C), data.read_u32(at + 0x10), data.read_u32(at + 0x14), data.read_u32(at + 0x18) };
	};

	// Too many sections for 16 bits: the real numbers are in the null section.
	if (sectionCount == 0) sectionCount = entryAt(0).size;
	if (namesIndex == 0xFFFF) namesIndex = entryAt(0).link;
	sectionCount = (std::min)(sectionCount, (data.size() - tableOffset) / entrySize);

	uint64_t namesOffset = 0, namesSize = 0;
	if (namesIndex != 0 && namesIndex < sectionCount) {
		const Entry names = entryAt(namesIndex);
		if (names.offset < data.size()) {
			namesOffset = names.offset;
			namesSize = (std::min)(names.size, data.size() - names.offset);
		}
	}

	for (uint64_t index = 0; index < sectionCount && !stopToken.stop_requested(); ++index) {
		const Entry entry = entryAt(index);
		auto readName = [&](uint64_t limit) {
			std::string name;
			for (uint64_t at = entry.name; at < namesSize && name.size() < limit; ++at) {
				const char c = static_cast<char>(data.read_u8(namesOffset + at));
				if (c == '\0') break;
				name += c;
			}
			return name;
		};
		visit(index, entry, readName);
	}
}

// Sorts the sections it knows by name into `common` and `extra`. Throws as forEachSection.
inline void parseSections(Sections& common, ELF_Sections& extra, AddressSpace& data, bool is64, std::stop_token stopToken = {}) {
	constexpr uint64_t kLongestName = 9;   // ".eh_frame"
	constexpr uint64_t kNoBits = 8;        // SHT_NOBITS: no bytes in the file, whatever sh_offset says
	forEachSection(data, is64, stopToken, [&](uint64_t, const Entry& entry, auto&& readName) {
		const std::string name = readName(kLongestName + 1);   // one more, so a longer name matches none

		const Header header(entry.vaddr, entry.offset, entry.size, name);
		if (name == ".bss") common.bss.push_back(header);
		else if (entry.type == kNoBits) return;   // .text of a split-off debug file: its "bytes" are other sections'
		else if (name == ".text") common.text.push_back(header);
		else if (name == ".data") common.data.push_back(header);
		else if (name == ".rodata") common.readOnly.push_back(header);
		else if (name == ".symtab") extra.symtab = header;
		else if (name == ".dynsym") extra.dynsym = header;
		else if (name == ".strtab") extra.strtab = header;
		else if (name == ".dynstr") extra.dynstr = header;
		else if (name == ".plt") extra.plt = header;
		else if (name == ".got") extra.got = header;
		else if (name == ".eh_frame") extra.ehFrame = header;
	});
}

} // namespace voidwalk::elf
