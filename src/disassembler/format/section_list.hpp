#pragma once
#include "address_space.hpp"
#include "disassembler/format/elf/elf_sections.hpp"
#include "disassembler/format/pe/pe_sections.hpp"

#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

namespace voidwalk {

// A section as the file's table names it. The name is raw bytes from an untrusted
// file: it may hold anything but NUL, including invalid UTF-8.
struct NamedSection {
    std::string name;
    uint64_t address;   // runtime address (PE: ImageBase + RVA)
    uint64_t size;      // bytes, as the header claims (PE: VirtualSize, else raw size)
};

// Every section of an ELF or PE, in table order, walked as the parsers walk it. Call it on
// a file a Disassembler has already accepted, with its is64BitLayout().
inline std::vector<NamedSection> listSections(AddressSpace& data, bool isElf, bool is64) {
    std::vector<NamedSection> sections;

    if (isElf) {
        // ponytail: names are cut at 256 bytes and at a file's worth in total, or a hostile
        // table (every entry pointing at one huge string) would turn a small file into gigabytes.
        uint64_t budget = data.size();
        elf::forEachSection(data, is64, {}, [&](uint64_t index, const elf::Entry& entry, auto&& readName) {
            if (index == 0) return;   // the reserved null section
            std::string name = readName((std::min<uint64_t>)(256, budget));
            budget -= name.size();
            sections.push_back({ std::move(name), entry.vaddr, entry.size });
        });
    } else {
        const uint64_t peHeader = data.read_u32(0x3C);
        const uint64_t imageBase = is64 ? data.read_u64(peHeader + 48) : data.read_u32(peHeader + 52);
        pe::forEachSection(data, peHeader, {}, [&](uint64_t entry) {
            const uint32_t virtualSize = data.read_u32(entry + 8);
            sections.push_back({ pe::sectionName(data, entry),
                                 imageBase + data.read_u32(entry + 12),
                                 virtualSize ? virtualSize : data.read_u32(entry + 16) });
        });
    }
    return sections;
}

} // namespace voidwalk
