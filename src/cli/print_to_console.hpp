#pragma once
#include "cli/tee_buffer.hpp"
#include "disassembler/disassembler.hpp"
#include "disassembler/format/detect.hpp"
#include "address_space.hpp"

#include <cerrno>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <ostream>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

namespace cli {

// The analysis core lives in namespace voidwalk.
using voidwalk::AddressSpace;
using voidwalk::Disassembler;
using voidwalk::make_disassembler;


// Throws std::runtime_error unless a sweep would list at least one instruction, so a
// caller can refuse the file before it opens or writes anything.
inline void requireListing(Disassembler& disasm, const std::string& input) {
	const voidwalk::Arch arch = disasm.architecture();
	if (arch != voidwalk::Arch::X86 && arch != voidwalk::Arch::X86_64)
		throw std::runtime_error(input + ": there is no " + disasm.getArchitecture() + " decoder yet");
	// Ask the decoder for one instruction: decode() would only find out later. It clears
	// the row this leaves behind.
	const auto& text = disasm.getSections().text;
	if (text.empty()) throw std::runtime_error(input + ": no code section found");
	const uint64_t fileSize = disasm.getAddressSpace().size();
	bool decodes = false, anyBytes = false;
	for (uint32_t i = 0; i < text.size() && !decodes; ++i) {
		if (text[i].getSize() == 0 || text[i].getOffset() >= fileSize) continue;
		anyBytes = true;
		decodes = disasm.decodeLine(text[i].getOffset(), text[i].getVaddr(), i) > text[i].getOffset();
	}
	if (!anyBytes) throw std::runtime_error(input + ": the code section is empty");
	if (!decodes) throw std::runtime_error(input + ": the code section holds no complete instruction");
}


// Disassembles `input` and writes the listing to `console` plus every path in
// `outputs`, each opened truncating.
//
// Nothing is opened for writing until the input is known to be worth it: mapped,
// ELF or PE, of an architecture with a decoder, with at least one instruction to
// print, and not the same file as any output (./name, a symlink, a hard link).
//
// Throws for every failure - an unreadable input, an unknown format, an output
// that cannot be created or written - so main() reports it and exits 1.
inline void printToConsole(const std::string& input, const std::vector<std::string>& outputs,
                           std::FILE* console = stdout) {
    AddressSpace contents(input);

    for (const std::string& output : outputs) {
        std::error_code ec;   // a path that does not exist yet is simply not the input
        if (std::filesystem::equivalent(input, output, ec))
            throw std::runtime_error("refusing to write to " + output + ": it is the binary being disassembled");
    }

    TeeBuffer tee;
    std::ostream out(&tee);
    std::shared_ptr<Disassembler> disasm;
    make_disassembler(contents, &disasm, { &out });

	requireListing(*disasm, input);

    tee.add(console, "standard output");
    for (const std::string& output : outputs) {
        std::FILE* file = std::fopen(output.c_str(), "w");
        if (!file) throw std::runtime_error("cannot open " + output + " for writing: "
                                            + std::generic_category().message(errno));
        tee.add(file, output, true);
    }

    disasm->decode(tee.stopToken());   // stops early once a write has failed
    tee.finish();
}

} // namespace cli
