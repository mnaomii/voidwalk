//
// `--json` suite: the document parses, addresses are strings, a hostile section
// name cannot break it, and a rejected file writes nothing.
//
#include "tests/framework/base.hpp"
#include "tests/framework/fixtures.hpp"
#include "cli/console.hpp"

#include <algorithm>
#include <sstream>
#include <string_view>

class Json_Output_Tests : public Tests {

    // Just enough of a JSON parser to say "well-formed" about objects, arrays,
    // strings and unsigned integers - all the writer emits.
    static bool parseValue(std::string_view& s) {
        auto space = [&] { while (!s.empty() && (s[0] == ' ' || s[0] == '\n' || s[0] == '\r')) s.remove_prefix(1); };
        auto eat = [&](char c) { space(); if (s.empty() || s[0] != c) return false; s.remove_prefix(1); return true; };
        auto string = [&] {
            if (!eat('"')) return false;
            while (!s.empty()) {
                const auto c = static_cast<unsigned char>(s[0]);
                s.remove_prefix(1);
                if (c == '"') return true;
                if (c < 0x20) return false;
                if (c != '\\') continue;
                if (s.empty()) return false;
                const char e = s[0];
                s.remove_prefix(1);
                if (e == 'u') {
                    if (s.size() < 4 || s.substr(0, 4).find_first_not_of("0123456789abcdef") != s.npos) return false;
                    s.remove_prefix(4);
                } else if (std::string_view("\"\\/bfnrt").find(e) == std::string_view::npos) return false;
            }
            return false;
        };
        auto list = [&](char close, bool isObject) {
            if (eat(close)) return true;
            do {
                if (isObject && !(string() && eat(':'))) return false;
                if (!parseValue(s)) return false;
            } while (eat(','));
            return eat(close);
        };

        space();
        if (s.empty()) return false;
        if (s[0] == '"') return string();
        if (eat('{')) return list('}', true);
        if (eat('[')) return list(']', false);
        const size_t digits = (std::min)(s.find_first_not_of("0123456789"), s.size());   // windows.h defines min
        s.remove_prefix(digits);
        return digits > 0;
    }

    static bool parses(const std::string& document) {
        std::string_view rest = document;
        return parseValue(rest) && rest.find_first_not_of(" \r\n") == std::string_view::npos;
    }

    static std::string json(const std::vector<uint8_t>& file) {
        fixtures::TempBinary tmp(file);
        std::ostringstream out;
        cli::writeJson(tmp.path(), out);
        return out.str();
    }

    void has(const std::string& document, const std::string& part, const std::string& what) {
        expect(document.find(part) != std::string::npos, what);
    }

    void testElf() {
        const std::string out = json(fixtures::buildELF(true, 0x3E,
            { 0x48, 0x8b, 0x05, 0, 0, 0, 0, 0x90, 0x06 }).bytes);
        expect(parses(out), "ELF document parses");
        has(out, "\"schemaVersion\":1,\"voidwalkVersion\":\"", "schema and version");
        has(out, "\"format\":\"ELF\",\"architecture\":\"x86_64\",\"entryPoint\":\"0x0\"", "header fields");
        has(out, "{\"name\":\".text\",\"address\":\"0x401000\",\"size\":9}", "section entry");
        has(out, "{\"address\":\"0x401000\",\"bytes\":\"48 8b 05 00 00 00 00\",\"mnemonic\":\"MOV\",\"operands\":\"RAX, ", "instruction entry");
        has(out, "{\"address\":\"0x401007\",\"bytes\":\"90\",\"mnemonic\":\"NOP\",\"operands\":\"\"}", "no operands");
        has(out, "\"mnemonic\":\"(bad)\",\"operands\":\"\"}", "rejected bytes stay (bad)");
    }

    void testPe() {
        auto file = fixtures::buildPE(true).bytes;
        file.resize(0x600, 0x90);   // back the .text raw data with NOPs
        const std::string out = json(file);
        expect(parses(out), "PE document parses");
        has(out, "\"format\":\"PE\",\"architecture\":\"x86_64\"", "header fields");
        has(out, "{\"name\":\".bss\",\"address\":\"0x140004000\",\"size\":4096}", "section past 32 bits, VirtualSize");
        has(out, "{\"address\":\"0x140001000\",\"bytes\":\"90\",\"mnemonic\":\"NOP\"", "instruction address");
    }

    void testHostileName() {
        auto file = fixtures::buildELF(true, 0x3E).bytes;
        const std::string original = ".shstrtab";
        const std::string hostile = "\"\\\n\x01\xff\xc3\xa9\tx";   // 9 bytes, like the original
        auto at = std::search(file.begin(), file.end(), original.begin(), original.end());
        if (!expect(at != file.end(), "fixture holds the name to replace")) return;
        std::copy(hostile.begin(), hostile.end(), at);

        const std::string out = json(file);
        expect(parses(out), "document with a hostile name parses");
        has(out, "{\"name\":\"\\\"\\\\\\u000a\\u0001\\ufffd\xc3\xa9\\u0009x\",", "name is escaped");

        std::ostringstream bad;
        cli::writeJsonString(bad, "\xc0\xaf\xed\xa0\x80\xe2\x82");   // overlong, surrogate, cut short
        expect_eq(bad.str(), "\"\\ufffd\\ufffd\\ufffd\\ufffd\\ufffd\\ufffd\\ufffd\"", "ill-formed UTF-8 is replaced");
    }

    void testControlCharacters() {
        std::ostringstream out;
        cli::writeJsonString(out, "\x7f\xc2\x80\xc2\x9b\xc2\x9f\xc2\xa0");
        expect_eq(out.str(), "\"\\u007f\\u0080\\u009b\\u009f\xc2\xa0\"", "DEL and C1 are escaped");
    }

    // x32: x86-64 code behind 32-bit headers.
    void testX32() {
        const std::string out = json(fixtures::buildELF(false, 0x3E).bytes);
        expect(parses(out), "x32 document parses");
        has(out, "\"architecture\":\"x86_64\"", "decoded as x86-64");
        has(out, "{\"name\":\".text\",\"address\":\"0x8048000\",\"size\":4}", "sections read with the 32-bit layout");
    }

    void testExtendedNumbering() {
        auto file = fixtures::buildELF(true, 0x3E).bytes;
        fixtures::ByteBuf b; b.data = file;
        b.patch16(fixtures::elf64::e_shnum, 0);
        b.patch16(fixtures::elf64::e_shstrndx, 0xFFFF);
        b.patch64(fixtures::elf64SectionField(file, 0, fixtures::elf64_sh::sh_size), 3);
        b.patch32(fixtures::elf64SectionField(file, 0, 0x28), 2);   // sh_link
        const std::string out = json(b.data);
        has(out, "{\"name\":\".text\"", "count and name index come from the null section");
        has(out, "{\"name\":\".shstrtab\"", "every section is listed");
    }

    // Every header names the same long string: the total stays within the file's size.
    void testHostileTable() {
        const auto file = fixtures::elfWithManySections(3000, std::string(1000, 'A'));
        fixtures::TempBinary tmp(file);
        voidwalk::AddressSpace space(tmp.path());
        size_t total = 0;
        for (const auto& section : voidwalk::listSections(space, true, true)) total += section.name.size();
        expect(total > 0, "names are read");
        expect(total <= file.size(), "and bounded by the file size");
    }

    // What --print refuses, --json refuses too, with nothing written.
    void testRejected() {
        struct Case { std::vector<uint8_t> bytes; const char* expected; };
        const Case cases[] = {
            { fixtures::buildELF(false, 40).bytes, "no ARM32 decoder" },
            { fixtures::buildELF(true, 0x3E, {}).bytes, "code section is empty" },
            { fixtures::elfWith16(true, 0x3E, fixtures::elf64::e_shnum, 1), "no code section" },
        };
        for (const Case& c : cases) {
            fixtures::TempBinary tmp(c.bytes);
            std::ostringstream out;
            std::string error;
            try { cli::writeJson(tmp.path(), out); }
            catch (const std::exception& e) { error = e.what(); }
            expect(error.find(c.expected) != std::string::npos, std::string(c.expected) + " (" + error + ")");
            expect_eq(out.str(), "", std::string(c.expected) + ": nothing is written");
        }
    }

    void testFailure() {
        fixtures::TempBinary garbage({ 'n', 'o', 'p', 'e' });
        std::ostringstream out;
        bool threw = false;
        try { cli::writeJson(garbage.path(), out); }
        catch (const std::exception&) { threw = true; }
        expect(threw, "garbage file is rejected");
        expect_eq(out.str(), "", "and nothing is written");

        const char* argv[] = { "voidwalk", "--json", "a", "b" };
        bool usage = false;
        try { cli::start(4, const_cast<char**>(argv)); }
        catch (const std::invalid_argument&) { usage = true; }
        expect(usage, "--json takes exactly one <binary>");
    }

    void runAll() {
        running("testElf");         testElf();
        running("testPe");          testPe();
        running("testHostileName"); testHostileName();
        running("testFailure");     testFailure();
        running("testControlCharacters"); testControlCharacters();
        running("testX32");         testX32();
        running("testExtendedNumbering"); testExtendedNumbering();
        running("testHostileTable"); testHostileTable();
        running("testRejected");    testRejected();
    }

public:
    Json_Output_Tests() { runAll(); }
};

void run_json_output_tests() { Json_Output_Tests t; }
