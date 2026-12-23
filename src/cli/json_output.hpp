#pragma once
#include "disassembler/disassembler.hpp"
#include "disassembler/format/detect.hpp"
#include "disassembler/format/section_list.hpp"
#include "address_space.hpp"
#include "cli/print_to_console.hpp"

#include <format>
#include <iostream>
#include <memory>
#include <stop_token>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

#ifndef VOIDWALK_VERSION   // CMake passes PROJECT_VERSION; other build systems do not
#define VOIDWALK_VERSION "unknown"
#endif

namespace cli {

// The analysis core lives in namespace voidwalk.
using voidwalk::AddressSpace;
using voidwalk::Disassembler;
using voidwalk::make_disassembler;

// Writes `text` as a quoted JSON string. Control characters (C0, DEL, C1) are \u-escaped and
// every byte that is not part of well-formed UTF-8 becomes U+FFFD, so whatever a
// file names its sections, the document stays valid.
inline void writeJsonString(std::ostream& out, std::string_view text) {
    out << '"';
    for (size_t i = 0; i < text.size();) {
        const auto lead = static_cast<unsigned char>(text[i]);
        if (lead < 0x80) {
            if (lead == '"' || lead == '\\') out << '\\' << text[i];
            else if (lead < 0x20 || lead == 0x7F) out << std::format("\\u{:04x}", lead);
            else out << text[i];
            ++i;
            continue;
        }
        const size_t length = (lead >= 0xC2 && lead <= 0xDF) ? 2 : (lead >= 0xE0 && lead <= 0xEF) ? 3
                            : (lead >= 0xF0 && lead <= 0xF4) ? 4 : 0;
        bool valid = length != 0 && length <= text.size() - i;
        for (size_t k = 1; valid && k < length; ++k) {
            const auto byte = static_cast<unsigned char>(text[i + k]);
            // The second byte's range is narrower after these leads: no overlong
            // forms, no surrogates, nothing above U+10FFFF.
            const unsigned low = (k == 1 && lead == 0xE0) ? 0xA0 : (k == 1 && lead == 0xF0) ? 0x90 : 0x80;
            const unsigned high = (k == 1 && lead == 0xED) ? 0x9F : (k == 1 && lead == 0xF4) ? 0x8F : 0xBF;
            valid = byte >= low && byte <= high;
        }
        // After C2, 80..9F are the C1 controls: a terminal obeys them too.
        const auto second = valid ? static_cast<unsigned char>(text[i + 1]) : 0;
        if (valid && lead == 0xC2 && second < 0xA0) out << std::format("\\u{:04x}", second);
        else if (valid) out << text.substr(i, length);
        else out << "\\ufffd";
        i += valid ? length : 1;
    }
    out << '"';
}

// Instruction i's bytes and rendered line. The one place the JSON writer asks the
// disassembler for them.
inline std::pair<std::string, std::string> bytesAndText(Disassembler& disasm, size_t i) {
    return { disasm.getMachineCode(i), disasm.decodeLineString(i) };
}

// Writes the whole analysis of `path` to `out` as one JSON document, addresses as
// hex strings (JavaScript numbers lose precision above 2^53).
//
// Everything that can reject the file runs before the first byte is written, so a
// failure leaves `out` empty. Throws as printToConsole does. Stops early, leaving the
// document cut short, once `stopToken` is asked to (a write has failed).
inline void writeJson(const std::string& path, std::ostream& out, std::stop_token stopToken = {}) {
    AddressSpace contents(path);
    std::shared_ptr<Disassembler> disasm;
    make_disassembler(contents, &disasm);

    bool isElf = false, isPe = false;
    voidwalk::determine_filetype(contents, isElf, isPe);
    requireListing(*disasm, path);
    const auto sections = voidwalk::listSections(contents, isElf, disasm->is64BitLayout());
    disasm->decode(stopToken);

    auto address = [](uint64_t value) { return std::format("\"{:#x}\"", value); };

    out << "{\"schemaVersion\":1,\"voidwalkVersion\":";
    writeJsonString(out, VOIDWALK_VERSION);
    out << ",\"format\":\"" << (isElf ? "ELF" : "PE") << "\",\"architecture\":";
    writeJsonString(out, disasm->getArchitecture());
    out << ",\"entryPoint\":" << address(disasm->entryPoint()) << ",\n\"sections\":[";

    const char* separator = "\n";
    for (const auto& section : sections) {
        out << separator << "{\"name\":";
        writeJsonString(out, section.name);
        out << ",\"address\":" << address(section.address) << ",\"size\":" << section.size << '}';
        separator = ",\n";
    }

    out << "],\n\"instructions\":[";
    separator = "\n";
    for (size_t i = 0; i < disasm->readyInstructions() && !stopToken.stop_requested(); ++i) {
        auto [bytes, line] = bytesAndText(*disasm, i);
        if (!bytes.empty() && bytes.back() == ' ') bytes.pop_back();

        // "<MNEMONIC> \t<operands>"; "(bad)" has no tab and so no operands.
        const size_t tab = line.find('\t');
        std::string_view mnemonic = std::string_view(line).substr(0, tab);
        while (mnemonic.ends_with(' ')) mnemonic.remove_suffix(1);
        const std::string_view operands = tab == std::string::npos ? std::string_view() : std::string_view(line).substr(tab + 1);

        out << separator << "{\"address\":" << address(disasm->getInstructionAddresses()[i]) << ",\"bytes\":";
        writeJsonString(out, bytes);
        out << ",\"mnemonic\":";
        writeJsonString(out, mnemonic);
        out << ",\"operands\":";
        writeJsonString(out, operands);
        out << '}';
        separator = ",\n";
    }
    out << "]}\n";

    if (!out.flush()) throw std::runtime_error("cannot write the JSON output");
}

} // namespace cli
