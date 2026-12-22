#pragma once
#include "address_space.hpp"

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

// Every section of an ELF or PE, in table order. The readers beside this one keep
// only the few sections the sweep needs, and not their names. Call it on a file a
// Disassembler has already accepted. Throws std::length_error past end-of-file.
inline std::vector<NamedSection> listSections(AddressSpace& data, bool isElf, bool is64) {
    // ponytail: names are cut at 256 bytes, or a hostile table (65535 entries all
    // pointing at one huge string) would turn a small file into gigabytes.
    auto readName = [&](uint64_t at, size_t limit) {
        std::string name;
        while (name.size() < limit) {
            const char c = static_cast<char>(data.read_u8(at + name.size()));
            if (c == '\0') break;
            name += c;
        }
        return name;
    };
    std::vector<NamedSection> sections;

    if (isElf) {
        const uint64_t table = is64 ? data.read_u64(0x28) : data.read_u32(0x20);   // e_shoff
        const uint64_t entrySize = data.read_u16(is64 ? 0x3A : 0x2E);
        const uint16_t count = data.read_u16(is64 ? 0x3C : 0x30);
        if (count == 0) return sections;   // sstrip-ed
        const uint64_t namesEntry = table + data.read_u16(is64 ? 0x3E : 0x32) * entrySize;
        const uint64_t names = is64 ? data.read_u64(namesEntry + 0x18) : data.read_u32(namesEntry + 0x10);
        for (uint16_t i = 1; i < count; ++i) {   // entry 0 is the reserved null section
            const uint64_t entry = table + i * entrySize;
            sections.push_back({ readName(names + data.read_u32(entry), 256),
                                 is64 ? data.read_u64(entry + 0x10) : data.read_u32(entry + 0x0C),
                                 is64 ? data.read_u64(entry + 0x20) : data.read_u32(entry + 0x14) });
        }
    } else {
        const uint64_t pe = data.read_u32(0x3C);
        const uint16_t count = data.read_u16(pe + 6);
        const uint64_t table = pe + 24 + data.read_u16(pe + 20);
        const uint64_t imageBase = is64 ? data.read_u64(pe + 48) : data.read_u32(pe + 52);
        for (uint16_t i = 0; i < count; ++i) {
            const uint64_t entry = table + i * 40ull;
            const uint32_t virtualSize = data.read_u32(entry + 8);
            sections.push_back({ readName(entry, 8),
                                 imageBase + data.read_u32(entry + 12),
                                 virtualSize ? virtualSize : data.read_u32(entry + 16) });
        }
    }
    return sections;
}

} // namespace voidwalk
