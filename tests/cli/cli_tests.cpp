#include "tests/cli/suites.hpp"
#include "tests/framework/base.hpp"
#include "tests/framework/fixtures.hpp"

#include "cli/hex_reader.hpp"
#include "cli/print_to_console.hpp"
#include "cli/term_safe.hpp"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace {

namespace fs = std::filesystem;

std::string contentsOf(const fs::path& p) {
	std::ifstream in(p, std::ios::binary);
	return std::string(std::istreambuf_iterator<char>(in), {});
}

std::string utf8(const fs::path& p) {
	const auto u = p.u8string();
	return std::string(u.begin(), u.end());
}

// What a FILE* got.
std::string drain(std::FILE* f) {
	std::rewind(f);
	std::string out;
	char buf[4096];
	for (size_t n; (n = std::fread(buf, 1, sizeof(buf), f)) > 0;) out.append(buf, n);
	return out;
}

struct CliTests : Tests {
	CliTests() {
		termSafe();
		listing();
		rejectedInputs();
		outputIsTheInput();
		writeErrors();
		hexDump();
	}

	// The message of the exception print threw, "" when it ran.
	static std::string print(const std::string& input, const std::vector<std::string>& outputs) {
		std::FILE* console = std::tmpfile();
		std::string error;
		try { cli::printToConsole(input, outputs, console); }
		catch (const std::exception& e) { error = e.what(); }
		std::fclose(console);
		return error;
	}

	void termSafe() {
		running("termSafe");
		using cli::termSafe;
		expect_eq(termSafe("plain /tmp/a.out"), "plain /tmp/a.out", "ASCII is left alone");
		expect_eq(termSafe("\xC5\xA3 \xE2\x86\x92 \xF0\x9F\x98\x80"), "\xC5\xA3 \xE2\x86\x92 \xF0\x9F\x98\x80", "well-formed UTF-8 is left alone");
		expect_eq(termSafe("\x1b]0;t\x07\x7f"), "\\x1b]0;t\\x07\\x7f", "ESC, BEL and DEL are spelled out");
		expect_eq(termSafe("a\r\n\tb"), "a\\x0d\\x0a\\x09b", "so are line breaks and tabs");
		expect_eq(termSafe("\xC2\x9b""31m"), "\\xc2\\x9b31m", "the C1 CSI, as UTF-8");
		expect_eq(termSafe("\x9b"), "\\x9b", "the C1 CSI, as a bare byte");
		expect_eq(termSafe("a\xE2\x80\xAE""b"), "a\\xe2\\x80\\xaeb", "a right-to-left override is spelled out");
		expect_eq(termSafe("\xD7\xA9 \xD8\xB9 \xC3\xA9 \xE2\x80\x93"), "\xD7\xA9 \xD8\xB9 \xC3\xA9 \xE2\x80\x93", "Hebrew, Arabic, accents and dashes stay");
		expect_eq(termSafe("\xC0\xAF \xE0\x80\xAF \xED\xA0\x80 \xF4\x90\x80\x80"),
		          "\\xc0\\xaf \\xe0\\x80\\xaf \\xed\\xa0\\x80 \\xf4\\x90\\x80\\x80", "overlong, surrogate and out-of-range forms");
		expect_eq(termSafe("\xE2\x86"), "\\xe2\\x86", "a sequence cut off by the end");
		expect_eq(termSafe(std::string_view("a\0b", 3)), "a\\x00b", "NUL");
	}

	void listing() {
		running("listing");
		const fixtures::TempBinary input(fixtures::buildELF(true, 0x3E).bytes);
		const fs::path first = input.native().string() + ".1", second = input.native().string() + ".2";
		std::FILE* console = std::tmpfile();
		cli::printToConsole(input.path(), { utf8(first), utf8(second) }, console);
		const std::string shown = drain(console);
		std::fclose(console);

		expect(shown.find("00401000:  90") != std::string::npos && shown.find("RET") != std::string::npos, "the listing reaches the console");
		std::string file = contentsOf(first);
		std::erase(file, '\r');
		std::string plain = shown;
		std::erase(plain, '\r');
		expect_eq(file, plain, "an output file gets the same lines");
		expect_eq(contentsOf(second), contentsOf(first), "and so does a second one");
		fs::remove(first);
		fs::remove(second);
	}

	void rejectedInputs() {
		running("rejectedInputs");
		struct Case { std::vector<uint8_t> bytes; const char* expected; const char* what; };
		const Case cases[] = {
			{ { 'h', 'i' }, "Not an ELF or PE", "a text file" },
			{ fixtures::buildELF(false, 40).bytes, "no ARM32 decoder", "an ARM file" },
			{ fixtures::buildELF(true, 183).bytes, "no AArch64 decoder", "an AArch64 file" },
			{ fixtures::buildELF(true, 0x3E, {}).bytes, "code section is empty", "an empty .text" },
			{ fixtures::elfWith16(true, 0x3E, fixtures::elf64::e_shnum, 0), "no code section", "no sections at all" },
			{ fixtures::buildELF(true, 0x3E, { 0x0F }).bytes, "no complete instruction", "a .text cut inside its only instruction" },
		};
		const fixtures::TempBinary target({ 'k', 'e', 'e', 'p' });
		for (const Case& c : cases) {
			const fixtures::TempBinary input(c.bytes);
			const std::string error = print(input.path(), { target.path() });
			expect(error.find(c.expected) != std::string::npos, std::string(c.what) + " is refused (" + error + ")");
			expect_eq(contentsOf(target.native()), "keep", std::string(c.what) + " leaves the output file as it was");
		}
	}

	void outputIsTheInput() {
		running("outputIsTheInput");
		const auto bytes = fixtures::buildELF(true, 0x3E).bytes;
		const fixtures::TempBinary input(bytes);
		const std::string before = contentsOf(input.native());
		const fs::path dir = input.native().parent_path();

		std::vector<std::pair<std::string, std::string>> names = {
			{ input.path(), "the same path" },
			{ utf8(dir / "." / input.native().filename()), "another spelling of it" },
		};
		std::error_code ec;
		const fs::path hard = input.native().string() + ".hard", soft = input.native().string() + ".soft";
		fs::create_hard_link(input.native(), hard, ec);
		if (!ec) names.push_back({ utf8(hard), "a hard link" }); else skip("a hard link", ec.message());
		fs::create_symlink(input.native(), soft, ec);
		if (!ec) names.push_back({ utf8(soft), "a symlink" }); else skip("a symlink", ec.message());

		const fs::path other = input.native().string() + ".other";
		for (const auto& [name, what] : names) {
			expect(print(input.path(), { utf8(other), name }).find("refusing to write") != std::string::npos, what + " is refused");
			expect(!fs::exists(other), what + ": no other output is created either");
		}
		expect_eq(contentsOf(input.native()), before, "the input is untouched");
		fs::remove(hard, ec);
		fs::remove(soft, ec);
	}

	void writeErrors() {
		running("writeErrors");
		const fixtures::TempBinary input(fixtures::buildELF(true, 0x3E).bytes);
		expect(print(input.path(), { input.path() + "/nowhere" }).find("cannot open") != std::string::npos,
		       "an output that cannot be created is an error");
		if (!fs::exists("/dev/full")) { skip("a full disk", "no /dev/full"); return; }
		expect(print(input.path(), { "/dev/full" }).find("cannot write /dev/full") != std::string::npos,
		       "a full output file is an error");
		std::FILE* full = std::fopen("/dev/full", "w");
		std::string error;
		try { cli::printToConsole(input.path(), {}, full); }
		catch (const std::exception& e) { error = e.what(); }
		expect(error.find("standard output") != std::string::npos, "so is a full standard output");
		error.clear();
		try { cli::outputHex(input.path(), full); }
		catch (const std::exception& e) { error = e.what(); }
		expect(error.find("hex dump") != std::string::npos, "and a full disk under --dump-hex");
		std::fclose(full);
	}

	void hexDump() {
		running("hexDump");
		const fixtures::TempBinary input({ 'A', 0x1b, 0x00, 0xff });
		std::FILE* f = std::tmpfile();
		cli::outputHex(input.path(), f);
		std::string out = drain(f);
		std::fclose(f);
		std::erase(out, '\r');
		expect_eq(out, "00000000  41 1b 00 ff                                      |A...            |\n",
		          "one padded line, control bytes shown as dots");
	}
};

} // namespace

void run_cli_tests() { CliTests{}; }
