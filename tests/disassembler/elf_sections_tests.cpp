//
// ELF section-parsing suite. Builds a minimal but real ELF (32- and 64-bit) with a
// section header table and a .shstrtab, then checks that ELF_Disassembler resolves the
// section names and populates the base section headers with the right vaddr/offset/size.
// A section that is absent from the table must leave its list empty.
//
#include "tests/framework/base.hpp"
#include "tests/framework/fixtures.hpp"
#include "disassembler/format/elf/elf_disassembler.hpp"

#include <chrono>

class ELF_Sections_Tests : public Tests {

    void checkElf(bool is64, uint16_t machine, const std::string& arch, const std::string& label) {
        const auto fx = fixtures::buildELF(is64, machine);
        fixtures::TempBinary tmp(fx.bytes);
        AddressSpace as(tmp.path());
        ELF_Disassembler d(as, {});
        const Sections& s = d.getSections();

        expect_eq(d.getArchitecture(), arch, label + " architecture");
        // The fixture's section table has exactly one .text.
        if (expect_eq((long long)s.text.size(), 1, label + " exactly one .text")) {
            const Header& text = s.text.front();
            expect_eq((long long)text.getVaddr(),  (long long)fx.text.vaddr,  label + " .text vaddr");
            expect_eq((long long)text.getOffset(), (long long)fx.text.offset, label + " .text offset");
            expect_eq((long long)text.getSize(),   (long long)fx.text.size,   label + " .text size");
        }
        // .bss is not present in the fixture's section table: its list must stay empty,
        // proving the parser only records sections it actually finds.
        expect_eq((long long)s.bss.size(), 0, label + " absent .bss stays empty");
    }

    // Loads `image` and sweeps it; returns what stopped it, or "".
    static std::string sweepError(const std::vector<uint8_t>& image, size_t* rows = nullptr) {
        fixtures::TempBinary tmp(image);
        AddressSpace as(tmp.path());
        try {
            ELF_Disassembler d(as, {});
            try { d.decode(); } catch (...) { if (rows) *rows = d.readyInstructions(); throw; }
            if (rows) *rows = d.readyInstructions();
        }
        catch (const std::exception& e) { return e.what(); }
        return "";
    }

    // Work is bounded by the file's size, whatever the header claims (B05).
    void testHostileTables() {
        using namespace fixtures;
        expect_eq(sweepError(elfWith16(true, 0x3E, elf64::e_shentsize, 0)),
                  "Invalid ELF section header size (0).", "e_shentsize = 0 is rejected");
        expect_eq(sweepError(elfWith64(true, 0x3E, elf64::e_shoff, ~0ull)),
                  "The ELF section header table lies outside the file.", "e_shoff = 2^64-1 is rejected");

        // 65535 sections sharing one 60 KB name: 4 G name bytes to read, before the cap.
        const auto begin = std::chrono::steady_clock::now();
        expect_eq(sweepError(elfWithManySections(65535, std::string(60000, 'A'))),
                  "No code section found.", "65535 long-named sections hold no code");
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - begin).count();
        expect(ms < 3000, "...and are parsed promptly (" + std::to_string(ms) + " ms)");

        // The same with .rodata, which frontends scan for strings: one copy is enough.
        {
            TempBinary tmp(elfWithManySections(2000, ".rodata"));
            AddressSpace as(tmp.path());
            ELF_Disassembler d(as, {});
            expect_eq((long long)d.getSections().readOnly.size(), 1, "repeated .rodata sections over the same bytes are listed once");
        }

        // 2000 .text headers over the same bytes: each sweep of the file adds its rows.
        size_t rows = 0;
        const auto overlapping = elfWithManySections(2000, ".text");
        expect(sweepError(overlapping, &rows).rfind("Code sections overlap", 0) == 0, "overlapping .text sections are reported");
        expect(rows > 0 && rows <= overlapping.size(), "...after at most a file's worth of rows (" + std::to_string(rows) + ")");
    }

    // Header forms the plain fixture does not have.
    void testLayouts() {
        using namespace fixtures;
        checkElf(false, 0x3E, "x86_64", "x32 (ELFCLASS32 + x86-64)");   // B16

        // More than 65279 sections: e_shnum 0 and e_shstrndx 0xFFFF point at section 0.
        ByteBuf b; b.data = buildELF(true, 0x3E).bytes;
        b.patch16(elf64::e_shnum, 0);
        b.patch16(elf64::e_shstrndx, 0xFFFF);
        b.patch64(elf64SectionField(b.data, 0, elf64_sh::sh_size), 3);
        b.patch32(elf64SectionField(b.data, 0, 0x28), 2);
        expect_eq(sweepError(b.data), "", "extended section numbering is followed");

        // A split-off debug file: .text is NOBITS, its offset leads to unrelated bytes.
        b.data = buildELF(true, 0x3E).bytes;
        b.patch32(elf64SectionField(b.data, 1, 4), 8);
        expect_eq(sweepError(b.data), "No code section found.", "a NOBITS .text is not swept");

        expect_eq(sweepError(elfWith64(true, 0x3E, elf64::e_shoff, 0)), "No code section found.",
                  "an ELF without section headers says so");   // B23

        b.data = buildELF(true, 0x3E).bytes;
        b.data[5] = 2; b.data[0x12] = 0; b.data[0x13] = 0x3E;
        expect_eq(sweepError(b.data), "Big-endian ELF files are not supported.", "a big-endian ELF is named");   // B31
    }

    void runAll() {
        running("testHostileTables"); testHostileTables();
        running("testLayouts");       testLayouts();
        running("testELF32_x86");    checkElf(false, 0x03, "x86",    "ELF32 x86");
        running("testELF64_x86_64"); checkElf(true,  0x3E, "x86_64", "ELF64 x86_64");
    }

public:
    ELF_Sections_Tests() { runAll(); }
};


// Entry point for this suite. Declared in tests/suites.hpp; the checks run in
// ELF_Sections_Tests's constructor, and the shared Tests counters aggregate the results.
void run_elf_sections_tests() { ELF_Sections_Tests t; }
