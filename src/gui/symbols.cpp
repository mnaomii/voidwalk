#include "gui/symbols.hpp"

#include <algorithm>
#include <set>
#include <sstream>

namespace gui {

namespace {

std::string hexAddr(uint64_t v, int width = 8) {
	std::ostringstream os;
	os << std::hex << std::uppercase;
	std::string digits = [&] { os << v; return os.str(); }();
	while (static_cast<int>(digits.size()) < width)
		digits.insert(digits.begin(), '0');
	return digits;
}

bool printable(uint8_t b) {
	return b >= 0x20 && b <= 0x7e;
}

// `budget` is what is left to read over all sections, `strings` how many are listed.
void collectStrings(const Snapshot& snapshot, const SectionInfo& sec,
                    uint64_t& budget, std::size_t& strings, SymbolList& out) {
	if (sec.size == 0) return;
	// Capped so a 40 MB .data section can't stall a refresh.
	const uint64_t total = std::min({sec.size, voidwalk::Session::kMaxSectionScan, budget});
	const std::vector<uint8_t> raw = snapshot.bytes(sec.offset, static_cast<size_t>(total));
	budget -= raw.size();
	// Short of the section because a cap said so, not because the file ends there.
	if (raw.size() < sec.size && !snapshot.bytes(sec.offset + raw.size(), 1).empty()) out.stringsCut = true;

	std::string run;
	uint64_t runStart = 0;
	const auto flush = [&] {
		if (static_cast<int>(run.size()) >= kMinStringLen && strings == voidwalk::Session::kMaxSymbols)
			out.stringsCut = true;
		else if (static_cast<int>(run.size()) >= kMinStringLen) {
			++strings;
			std::string shown = run;
			if (static_cast<int>(shown.size()) > kMaxStringDisplay)
				shown = shown.substr(0, kMaxStringDisplay) + "\u2026";
			out.symbols.push_back({SymbolInfo::Kind::String, "\"" + shown + "\"",
			                sec.offset + runStart, hexAddr(sec.vaddr + runStart)});
		}
		run.clear();
	};

	for (uint64_t i = 0; i < raw.size(); ++i) {
		if (printable(raw[static_cast<size_t>(i)])) {
			if (run.empty()) runStart = i;
			run.push_back(static_cast<char>(raw[static_cast<size_t>(i)]));
		} else {
			flush();
		}
	}
	flush();
}

// Seam for the import table. The PE/ELF loader does not parse imports yet, so
// this yields nothing today; when it does, push one entry per thunk with
// `detail` set to the module name and the sidebar picks them up unchanged.
void collectImports(const Snapshot&, std::vector<SymbolInfo>*) {}

} // namespace

std::string functionName(uint64_t addr, uint64_t entry) {
	return addr == entry ? "entry" : "sub_" + hexAddr(addr, 6);
}

SymbolList collectSymbols(const Snapshot& snapshot) {
	SymbolList out;
	if (!snapshot.valid()) return out;

	// --- functions: call targets + the entry point --------------------------
	std::set<uint64_t> targets;
	const uint64_t entry = snapshot.entryPoint();
	if (entry != 0)
		targets.insert(entry);
	const size_t rows = snapshot.rowCount();
	for (size_t i = 0; i < rows; ++i) {
		if (snapshot.rowFlow(i) == Instruction::Flow::Call && snapshot.rowTarget(i) != 0) {
			targets.insert(snapshot.rowTarget(i));
			if (targets.size() > voidwalk::Session::kMaxSymbols) {   // keep the lowest addresses
				targets.erase(std::prev(targets.end()));
				out.functionsCut = true;
			}
		}
	}
	for (uint64_t addr : targets)
		out.symbols.push_back({SymbolInfo::Kind::Function, functionName(addr, entry), addr, hexAddr(addr, 6)});

	collectImports(snapshot, &out.symbols);

	// --- strings: .rodata then .data ---------------------------------------
	uint64_t budget = voidwalk::Session::kMaxScanBytes;
	std::size_t strings = 0;
	for (const SectionInfo& sec : snapshot.sections()) {
		if (sec.kind == SectionKind::ReadOnly || sec.kind == SectionKind::Data)
			collectStrings(snapshot, sec, budget, strings, out);
	}

	return out;
}

} // namespace gui
