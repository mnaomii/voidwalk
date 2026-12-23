#include "disassembler/disassembler.hpp"
#include "address_space.hpp"
#include "disassembler/format/section.hpp"

#include <algorithm>
#include <iomanip>
#include <stdexcept>
#include <vector>

namespace voidwalk {

void Disassembler::decode(std::stop_token stopToken) {


	decodedInstructions.clear();
	instructionAddresses.clear();
	nextEmitIndex = 0;

	// Sections that do not overlap hold at most the whole file between them. Thousands of
	// headers naming the same bytes would sweep it thousands of times over, rows piling
	// up until memory runs out, so the sweep ends once it has read a file's worth.
	const uint64_t fileSize = contents.size();
	uint64_t totalTextSize = 0;
	for (const Header& textSection : commonSections.text) {
		const auto [start, end] = codeSpan(textSection);
		totalTextSize = std::min(fileSize, totalTextSize + (end - start));   // both <= fileSize: no wrap
	}

	decodedInstructions.reserveFor(totalTextSize);
	instructionAddresses.reserveFor(totalTextSize);

	readyCount.store(0, std::memory_order_relaxed);

	if (commonSections.text.empty()) throw std::runtime_error("No code section found.");

	uint64_t budget = fileSize;

	for (uint32_t section = 0; section < commonSections.text.size(); ++section) {
		const Header& textSection = commonSections.text[section];

		const auto [start, end] = codeSpan(textSection);
		if (end - start > budget)
			throw std::runtime_error("Code sections overlap: stopped after reading as many bytes as the file has.");
		budget -= end - start;

		uint64_t currentOffset = start;
		uint64_t vaddr = textSection.getVaddr();

		while (currentOffset < end) {
			if (stopToken.stop_requested()) return; // re-open / shutdown asked to bail

			uint64_t nextOffset = decodeLine(currentOffset, vaddr, section);

			readyCount.store(decodedInstructions.size(), std::memory_order_release);

			if (nextOffset <= currentOffset) break;

			emitDecodedLine();

			vaddr += nextOffset - currentOffset;
			currentOffset = nextOffset;

		}
	}

	if (totalTextSize > 0 && decodedInstructions.empty())
		throw std::runtime_error("The code section holds no complete instruction.");
}



// Hands one instruction to the architecture's decoder. A null decoder means the
// container named a machine number we do not recognise at all - the message is the
// one the per-format switches used to throw for their `default` case.
uint64_t Disassembler::decodeLine(uint64_t fileOffset, uint64_t vaddr, uint32_t section) {
	if (!decoder) throw std::runtime_error("Invalid architecture. Cannot parse.");
	Row row;
	row.section = section;
	uint64_t nextOffset = decoder->decodeLine(contents, fileOffset, vaddr, row);
	// An instruction that runs past its section's end borrows bytes that are not code:
	// treat it like one cut off by EOF, as a stop (B14).
	if (section < commonSections.text.size() && nextOffset > codeSpan(commonSections.text[section]).second)
		nextOffset = fileOffset;
	if (nextOffset > fileOffset) {
		// Both before the caller publishes readyCount, so a reader never sees one
		// store ahead of the other.
		decodedInstructions.push_back(row);
		instructionAddresses.push_back(vaddr);
	}
	return nextOffset;
}

// The part of `text` the file really holds. A header can claim more: sh_size = 2^64-1
// overflowed `start + size` and asked reserveFor() for 2^51 blocks, a size past EOF swept
// on into whatever followed (B14).
std::pair<uint64_t, uint64_t> Disassembler::codeSpan(const Header& text) const {
	const uint64_t fileSize = contents.size();
	const uint64_t start = std::min<uint64_t>(text.getOffset(), fileSize);
	return { start, start + std::min<uint64_t>(text.getSize(), fileSize - start) };
}

void Disassembler::dropRepeatedData() {
	for (std::vector<Header>* list : { &commonSections.data, &commonSections.readOnly }) {
		uint64_t budget = contents.size();
		std::erase_if(*list, [&](const Header& section) {
			const auto [start, end] = codeSpan(section);
			if (end - start > budget) return true;
			budget -= end - start;
			return false;
		});
	}
}

uint64_t Disassembler::fileOffsetOf(size_t index) const {
	const Header& text = commonSections.text[decodedInstructions[index].section];
	return text.getOffset() + (instructionAddresses[index] - text.getVaddr());
}

// Re-decodes one stored row for display; the string is the caller's and nothing is kept.
std::string Disassembler::decodeLineString(size_t index) const {
	return decoder->decodeLineString(contents, fileOffsetOf(index), instructionAddresses[index]);
}

std::string Disassembler::getMachineCode(size_t index) const {
	static constexpr char kHex[] = "0123456789abcdef";
	const uint64_t fileOffset = fileOffsetOf(index);
	const uint8_t length = decodedInstructions[index].length;
	std::string out;
	out.reserve(3 * length);
	for (uint8_t i = 0; i < length; ++i) {
		const uint8_t b = contents.read_u8(fileOffset + i);
		out += kHex[b >> 4];
		out += kHex[b & 0xF];
		out += ' ';
	}
	return out;
}


	// prints the most recenlty decoded line to the embedded streams

void Disassembler::emitDecodedLine(bool showVaddr) {
	// Rendering costs a re-decode, so skip it when no one is listening (GUI, TUI).
	if (outputStreams.empty()) { nextEmitIndex++; return; }

	const std::string machineCode = getMachineCode(nextEmitIndex);
	const std::string text = decodeLineString(nextEmitIndex);
	for(auto stream : outputStreams)
	{
		if (showVaddr)
			*stream << std::hex << std::setfill('0') << std::right << std::setw(8)
			<<   instructionAddresses[nextEmitIndex]  << ":  ";

		*stream << std::setfill(' ') << std::left << std::setw(24)
		<< machineCode << ' '
		<< text << '\n';
	}
	nextEmitIndex++;
}

} // namespace voidwalk



