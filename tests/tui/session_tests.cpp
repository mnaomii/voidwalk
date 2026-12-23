#include "tests/cli/suites.hpp"
#include "tests/framework/base.hpp"
#include "tests/framework/fixtures.hpp"

#include "tui/session.hpp"

#include <chrono>
#include <string>
#include <thread>
#include <vector>

namespace {

// An ELF64 with a .text and a .rodata.
std::vector<uint8_t> elfWithRodata(const std::vector<uint8_t>& rodata) {
	fixtures::ByteBuf b;
	b.data = fixtures::buildELF(true, 0x3E).bytes;
	const uint64_t textOff = 64;
	const uint64_t dataOff = b.size();
	b.bytes(rodata);
	const uint64_t namesOff = b.size();
	b.ascii(std::string("\0.text\0.rodata\0.shstrtab\0", 25));
	b.pad_to((b.size() + 7) & ~size_t(7));
	const uint64_t shoff = b.size();
	auto header = [&](uint32_t name, uint32_t type, uint64_t addr, uint64_t off, uint64_t size) {
		b.u32(name); b.u32(type); b.u64(0); b.u64(addr); b.u64(off); b.u64(size); b.zeros(24);
	};
	header(0, 0, 0, 0, 0);
	header(1, 1, 0x401000, textOff, 4);
	header(7, 1, 0x500000, dataOff, rodata.size());
	header(15, 3, 0, namesOff, 25);
	b.patch64(fixtures::elf64::e_shoff, shoff);
	b.patch16(fixtures::elf64::e_shnum, 4);
	b.patch16(fixtures::elf64::e_shstrndx, 3);
	return std::move(b.data);
}

std::vector<uint8_t> strings(size_t count) {
	std::vector<uint8_t> out;
	out.reserve(count * 5);
	for (size_t i = 0; i < count; ++i) out.insert(out.end(), { 'a', 'b', 'c', 'd', 0 });
	return out;
}

struct SessionTests : Tests {
	SessionTests() {
		hex();
		rows();
		banners();
		symbolCap();
	}

	static void settle(tui::Session& s) {
		while (s.isDecoding()) std::this_thread::sleep_for(std::chrono::milliseconds(1));
		s.refresh();
	}

	void hex() {
		running("parseHex");
		uint64_t v = 0;
		expect(tui::parseHex("1f", v) && v == 0x1f, "bare digits");
		expect(tui::parseHex("0XFFFFFFFFFFFFFFFF", v) && v == ~0ull, "the largest address");
		for (const char* bad : { "", "0x", "-1", "+1", " 1", "1 ", "0x0x1", "10000000000000000", "g" })
			expect(!tui::parseHex(bad, v), std::string("refused: '") + bad + "'");
	}

	void rows() {
		running("findRow");
		// mov eax, 1 (5 bytes); ret
		const fixtures::TempBinary file(fixtures::buildELF(true, 0x3E, { 0xB8, 1, 0, 0, 0, 0xC3 }).bytes);
		tui::Session s;
		s.open(file.path());
		settle(s);
		size_t row = 9;
		expect(s.findRow(0x401000, row) && row == 0, "the first instruction's address");
		expect(s.findRow(0x401003, row) && row == 0, "an address inside it");
		expect(s.findRow(0x401005, row) && row == 1, "the next one");
		expect(!s.findRow(0x401006, row), "past the code");
		expect(!s.findRow(0x5, row), "before the code");
	}

	void banners() {
		running("banners");
		auto banner = [](const std::vector<uint8_t>& bytes) {
			const fixtures::TempBinary file(bytes);
			tui::Session s;
			s.open(file.path());
			settle(s);
			return s.banner();
		};
		expect(banner(fixtures::buildELF(true, 0x3E, {}).bytes).find("empty") != std::string::npos, "an empty .text says so");
		expect(banner(fixtures::elfWith16(true, 0x3E, fixtures::elf64::e_shnum, 0)).find("No code section") != std::string::npos,
		       "no code section says so, not that the decoder is a stub");
		const fixtures::TempBinary arm(fixtures::buildELF(false, 40).bytes);
		tui::Session s;
		s.open(arm.path());
		settle(s);
		expect(s.rowCount() > 0, "ARM shows the stub decoder's raw rows");
	}

	void symbolCap() {
		running("symbolCap");
		{
			const fixtures::TempBinary file(elfWithRodata(strings(10)));
			tui::Session s;
			s.open(file.path());
			settle(s);
			expect_eq(static_cast<long long>(s.symbols().size()), 10, "a short list is whole");
			expect(!s.symbolsCut(), "and not marked as cut");
		}
		{
			const fixtures::TempBinary file(elfWithRodata(strings(tui::Session::kMaxSymbols + 100)));
			tui::Session s;
			s.open(file.path());
			settle(s);
			expect_eq(static_cast<long long>(s.symbols().size()), static_cast<long long>(tui::Session::kMaxSymbols), "strings stop at the cap");
			expect(s.symbolsCut(), "and the list is marked as cut");
		}
		{
			// call +0, over and over: every one names another function.
			std::vector<uint8_t> code;
			for (size_t i = 0; i < tui::Session::kMaxSymbols + 100; ++i) code.insert(code.end(), { 0xE8, 0, 0, 0, 0 });
			const fixtures::TempBinary file(fixtures::buildELF(true, 0x3E, code).bytes);
			tui::Session s;
			s.open(file.path());
			settle(s);
			expect_eq(static_cast<long long>(s.symbols().size()), static_cast<long long>(tui::Session::kMaxSymbols), "functions stop at the cap");
			expect(s.symbolsCut(), "and the list is marked as cut");
		}
		{
			// 65000 headers naming the same bytes (the shape that once ran a frontend out of memory).
			const fixtures::TempBinary file(fixtures::elfWithManySections(65000, ".rodata"));
			tui::Session s;
			s.open(file.path());
			settle(s);
			expect(s.symbols().size() <= tui::Session::kMaxSymbols, "overlapping sections stay bounded");
		}
	}
};

} // namespace

void run_tui_session_tests() { SessionTests{}; }
