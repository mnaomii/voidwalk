//
// PE section-parsing suite. Unlike ELF, the PE parser buckets sections by their
// Characteristics flags through classify() (not by name), so the fixture carries four
// sections that land in CODE / DATA / RODATA / BSS respectively. We check every bucket
// for both PE32 and PE32+, including that the section vaddr is imageBase + RVA.
//
#include "tests/framework/base.hpp"
#include "tests/framework/fixtures.hpp"
#include "disassembler/format/pe/pe_disassembler.hpp"
#include "analysis_session.hpp"

class PE_Sections_Tests : public Tests {

    void check(const char* which, const std::vector<Header>& list,
               const fixtures::SectionExpect& e, const std::string& label) {
        // The fixture has exactly one section per bucket.
        if (!expect_eq((long long)list.size(), 1, label + " " + which + " count"))
            return;
        const Header& h = list.front();
        expect_eq((long long)h.getVaddr(),  (long long)e.vaddr,  label + " " + which + " vaddr");
        expect_eq((long long)h.getOffset(), (long long)e.offset, label + " " + which + " offset");
        expect_eq((long long)h.getSize(),   (long long)e.size,   label + " " + which + " size");
    }

    void checkPe(bool is64, const std::string& arch, const std::string& label) {
        const auto fx = fixtures::buildPE(is64);
        fixtures::TempBinary tmp(fx.bytes);
        AddressSpace as(tmp.path());
        PE_Disassembler d(as, {});
        const Sections& s = d.getSections();

        expect_eq(d.getArchitecture(), arch, label + " architecture");
        check(".text (CODE)",   s.text,  fx.text,   label);
        check(".data (DATA)",   s.data,  fx.data,   label);
        check(".rdata (RODATA)",s.readOnly, fx.rodata, label);
        check(".bss (BSS)",     s.bss,   fx.bss,    label);
    }

    // The list the frontends show: the file's own names, with the kind beside them (B28).
    void testSectionNames() {
        fixtures::TempBinary tmp(fixtures::buildPE(true).bytes);
        AddressSpace as(tmp.path());
        PE_Disassembler d(as, {});
        std::string names;
        for (const voidwalk::SectionInfo& s : voidwalk::sectionsOf(d))
            names += s.name + ':' + std::to_string(static_cast<int>(s.kind)) + ' ';
        expect_eq(names, ".text:0 .data:1 .rdata:2 .bss:3 ", "real names, roles as kinds");
    }

    // .text is 0x200 raw bytes. A VirtualSize under that marks the rest as FileAlignment
    // padding, which must not be swept as code (B15); VirtualSize 0 falls back to raw.
    void checkPadding(bool is64, const std::string& label) {
        for (uint32_t vsize : {0x123u, 0u}) {
            auto fx = fixtures::buildPE(is64);
            const size_t textEntry = 0x40 + 24 + (is64 ? 0xF0 : 0xE0);
            fixtures::ByteBuf b; b.data = std::move(fx.bytes);
            b.patch32(textEntry + 8, vsize);
            fixtures::TempBinary tmp(b.data);
            AddressSpace as(tmp.path());
            PE_Disassembler d(as, {});
            const std::vector<Header>& text = d.getSections().text;
            expect_eq(text.empty() ? -1LL : (long long)text.front().getSize(), vsize ? 0x123LL : 0x200LL,
                      label + " .text size with VirtualSize " + std::to_string(vsize));
        }
    }

    // One field of the PE32+ / PE32 fixture changed; `at` counts from the PE signature.
    static fixtures::ByteBuf patched(bool is64, size_t at, uint16_t value) {
        fixtures::ByteBuf b; b.data = fixtures::buildPE(is64).bytes;
        b.patch16(0x40 + at, value);
        return b;
    }

    void testHeaders() {
        // Layout comes from Magic, decoding from Machine (B32): PE32+ headers, x86 machine.
        {
            auto b = patched(true, 24, 0x20B);
            b.patch16(0x40 + 4, 0x14C);
            fixtures::TempBinary tmp(b.data);
            AddressSpace as(tmp.path());
            PE_Disassembler d(as, {});
            expect_eq(d.getArchitecture(), "x86", "Machine picks the decoder");
            expect_eq((long long)d.getSections().text.front().getVaddr(), 0x140001000LL, "Magic picks ImageBase's place and width");
            expect_eq((long long)d.entryPoint(), 0, "AddressOfEntryPoint 0 is no entry point");   // B33
        }
        {
            auto b = patched(false, 4, 0x1C4);
            b.patch32(0x40 + 40, 0x1234);
            fixtures::TempBinary tmp(b.data);
            AddressSpace as(tmp.path());
            PE_Disassembler d(as, {});
            expect_eq(d.getArchitecture(), "ARM32", "ARMNT is ARM32");
            expect_eq((long long)d.entryPoint(), 0x401234, "an entry point is ImageBase + RVA");
        }
        // More sections than the file holds: those that are there still count.
        {
            fixtures::TempBinary tmp(patched(true, 6, 0xFFFF).data);
            AddressSpace as(tmp.path());
            PE_Disassembler d(as, {});
            expect_eq((long long)d.getSections().text.size(), 1, "NumberOfSections = 65535 is cut to the file");
        }
        // No sections at all: distinct from a decoder that cannot decode (B23).
        {
            fixtures::TempBinary tmp(patched(true, 6, 0).data);
            AddressSpace as(tmp.path());
            PE_Disassembler d(as, {});
            std::string error;
            try { d.decode(); } catch (const std::exception& e) { error = e.what(); }
            expect_eq(error, "No code section found.", "a PE without code says so");
        }
    }

    void runAll() {
        running("testHeaders");     testHeaders();
        running("testSectionNames"); testSectionNames();
        running("testPE32_x86");    checkPe(false, "x86",    "PE32 x86");
        running("testPE64_x86_64"); checkPe(true,  "x86_64", "PE32+ x86_64");
        running("testPadding");     checkPadding(false, "PE32"); checkPadding(true, "PE32+");
    }

public:
    PE_Sections_Tests() { runAll(); }
};


// Entry point for this suite. Declared in tests/suites.hpp; the checks run in
// PE_Sections_Tests's constructor, and the shared Tests counters aggregate the results.
void run_pe_sections_tests() { PE_Sections_Tests t; }
