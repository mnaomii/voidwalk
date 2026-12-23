// The whole TUI drawn into an off-screen buffer of a fixed size and driven by events.
#include "tests/cli/suites.hpp"
#include "tests/framework/base.hpp"
#include "tests/framework/fixtures.hpp"

#include "tui/completion.hpp"
#include "tui/ui.hpp"
#include "tui/widgets.hpp"

#include "ftxui/component/event.hpp"
#include "ftxui/dom/elements.hpp"
#include "ftxui/screen/screen.hpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>

namespace {

namespace fs = std::filesystem;
using ftxui::Event;

struct View {
	tui::Session session;
	ftxui::ScreenInteractive screen = ftxui::ScreenInteractive::FixedSize(80, 24);
	int width, height;
	ftxui::Component app;

	View(const std::string& path, int w = 80, int h = 24) : width(w), height(h) {
		if (!path.empty()) session.open(path);
		app = tui::makeAppView(session, screen, [this] { return ftxui::Dimensions{width, height}; });
		settle();
	}

	// One frame as plain text.
	std::string draw() {
		auto out = ftxui::Screen::Create(ftxui::Dimension::Fixed(width), ftxui::Dimension::Fixed(height));
		ftxui::Render(out, app->Render());
		std::string text;
		for (int y = 0; y < height; ++y) {
			for (int x = 0; x < width; ++x) text += out.PixelAt(x, y).character;
			text += '\n';
		}
		return text;
	}

	// Frames until the decode and any open have landed.
	std::string settle() {
		draw();
		while (session.isDecoding() || session.isOpening()) std::this_thread::sleep_for(std::chrono::milliseconds(1));
		draw();
		return draw();
	}

	std::string send(const Event& e) { app->OnEvent(e); return settle(); }
	std::string type(const std::string& text) { return send(Event::Character(text)); }
};

bool has(const std::string& screen, const std::string& what) { return screen.find(what) != std::string::npos; }

struct UiTests : Tests {
	UiTests() {
		sizes();
		welcome();
		openDialog();
		jumps();
		sectionList();
		hostileNames();
		changedFile();
		completion();
		widths();
	}

	void sizes() {
		running("sizes");
		const fixtures::TempBinary file(fixtures::buildELF(true, 0x3E).bytes);
		{
			View v(file.path(), 80, 24);
			const std::string s = v.draw();
			expect(has(s, "0x00401000") && has(s, "NOP") && has(s, "RET"), "80x24 shows addresses and instructions");
			expect(!has(s, "SYMBOLS"), "80x24 drops the sidebar");
			expect(has(v.send(Event::CtrlB), "SYMBOLS"), "Ctrl+B brings it back");
		}
		{
			View v(file.path(), 200, 50);
			const std::string s = v.draw();
			expect(has(s, "SYMBOLS") && has(s, "Registers") && has(s, "NOP"), "a wide terminal shows the docks");
		}
		{
			View v(file.path(), 40, 10);
			expect(has(v.draw(), "Terminal too small: 40x10"), "a tiny terminal says so");
			v.width = 100; v.height = 30;
			expect(has(v.settle(), "NOP"), "and recovers when it grows");
		}
	}

	void welcome() {
		running("welcome");
		View v("", 80, 24);
		expect(has(v.draw(), "Open binary"), "with no file the welcome screen offers to open one");
	}

	void openDialog() {
		running("openDialog");
		const fixtures::TempBinary file(fixtures::buildELF(true, 0x3E).bytes);
		const std::string path = file.path();
		{
			View v("", 100, 30);
			v.type("o");
			v.type(path.substr(0, path.size() - 2));   // the start of a real name
			const std::string s = v.send(Event::Return);
			expect(!v.session.loaded(), "Enter on a missing path opens nothing");
			expect(has(s, "No such file"), "and says so");
		}
		{
			View v("", 100, 30);
			v.type("o");
			v.type(path);
			v.send(Event::Return);
			expect(v.session.loaded() && v.session.filePath() == path, "Enter on a path opens it");
			expect(has(v.draw(), "NOP"), "and shows it");
		}
		{
			View v("", 100, 30);
			v.type("o");
			v.type(path);
			v.app->OnEvent(Event::Return);
			v.app->OnEvent(Event::Escape);   // before the next frame
			v.settle();
			expect(!v.session.loaded() && !v.session.isOpening(), "Esc cancels an open under way");
		}
		{
			const fixtures::TempBinary text({ 'n', 'o' });
			View v(path, 100, 30);
			v.type("o");
			v.type(text.path());
			const std::string s = v.send(Event::Return);
			expect(has(s, "Open failed") && v.session.filePath() == path, "a failed open keeps the old binary and says why");
		}
	}

	void jumps() {
		running("jumps");
		const fixtures::TempBinary file(fixtures::buildELF(true, 0x3E).bytes);
		View v(file.path(), 120, 30);
		auto go = [&v](const std::string& address) {
			v.type("g");
			v.type(address);
			return v.send(Event::Return);
		};
		expect(has(go("401002"), "Jumped to 0x00401002"), "goto an instruction");
		expect(has(go("5"), "0x00000005 is not in the decoded code"), "goto outside the code says so");
		expect(has(go("-1"), "is not a hex address"), "a sign is not part of an address");

		// The memory pane: focus its offset field through Tab, or press its key.
		for (int i = 0; i < 12 && !has(v.draw(), "past the end"); ++i) {
			v.send(Event::Tab);
			v.send(Event::Return);
			v.type("ffffff");
			v.send(Event::Return);
			v.send(Event::Escape);
		}
		expect(has(v.draw(), "past the end of the file"), "a memory offset past EOF says so");
	}

	// The memory pane's jump list: the file's own names made safe to print, and no BSS.
	void sectionList() {
		running("sectionList");
		auto bytes = fixtures::buildPE(true).bytes;
		bytes.resize(0x1000, 0x90);
		const std::string original = ".rdata";
		const auto at = std::search(bytes.begin(), bytes.end(), original.begin(), original.end());
		if (!expect(at != bytes.end(), "fixture holds the name to replace")) return;
		const std::string hostile = ".r\x1b[2J";
		std::copy(hostile.begin(), hostile.end(), at);
		const fixtures::TempBinary file(bytes);
		View v(file.path(), 120, 30);
		std::string screen;
		for (int i = 0; i < 12 && !has(screen, ".data  (off"); ++i) {
			v.send(Event::Tab);
			screen = v.type("s");
			if (!has(screen, ".data  (off")) v.send(Event::Escape);
		}
		expect(has(screen, ".data  (off 0x600"), "the section list opens");
		expect(has(screen, ".r\\x1b[2J  (off 0x900"), "a name is the file's own, escaped");
		expect(!has(screen, ".bss"), "BSS is not a place in the file");
	}

	void hostileNames() {
		running("hostileNames");
		const fs::path name = fs::temp_directory_path() / "voidwalk_\x1b]0;x\x07\x9b.bin";
		const auto bytes = fixtures::buildELF(true, 0x3E).bytes;
		std::ofstream(name, std::ios::binary).write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
		if (!fs::exists(name)) { skip("escape bytes in a file name", "the file system refuses them"); return; }
		View v(name.string(), 120, 30);
		std::string frames = v.draw();
		v.type("o");
		frames += v.type((fs::temp_directory_path() / "voidwalk_").string());
		frames += v.send(Event::Tab);
		bool clean = true;
		for (unsigned char c : frames) clean = clean && (c == '\n' || (c >= 0x20 && c != 0x7F));
		expect(clean && has(frames, "\\x1b"), "no control byte of a file name reaches the screen");
		fs::remove(name);
	}

	void changedFile() {
		running("changedFile");
		auto grow = [](const fs::path& p) { std::ofstream(p, std::ios::binary | std::ios::app) << "more"; };
		{
			const fixtures::TempBinary file(fixtures::buildELF(true, 0x3E).bytes);
			View v(file.path(), 100, 30);
			grow(file.native());
			std::error_code ec;
			if (!v.session.changedOnDisk()) { skip("a file modified while open", "this system does not let it be"); return; }
			expect(has(v.send(Event::ArrowDown), "The file changed on disk"), "a modified file is noticed on input");
			expect(has(v.send(Event::Escape), "NOP"), "Esc goes back to it");
			v.send(Event::ArrowUp);
			expect(!has(v.draw(), "changed on disk"), "and is not asked again");
		}
#ifndef _WIN32   // Windows does not let a mapped file shrink
		{
			const fixtures::TempBinary file(fixtures::buildELF(true, 0x3E).bytes);
			View v(file.path(), 100, 30);
			fs::resize_file(file.native(), 0);
			const std::string s = v.draw();
			expect(has(s, "The file changed on disk"), "a truncated file shows the notice instead of exiting");
			expect(has(v.send(Event::Character("r")), "Open failed"), "reload of an empty file fails with the reason");
			expect(has(v.send(Event::Character("o")), "Open binary"), "another file can be picked from there");
			expect(has(v.send(Event::Escape), "changed on disk"), "and cancelling returns to the notice");
			const auto bytes = fixtures::buildELF(true, 0x3E, { 0xCC, 0xC3 }).bytes;
			std::ofstream(file.native(), std::ios::binary | std::ios::trunc)
				.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
			expect(has(v.send(Event::Character("r")), "INT3"), "and succeeds once the file is back");
		}
#endif
	}

	void completion() {
		running("completion");
		const fs::path dir = fs::temp_directory_path() / "voidwalk_completion";
		fs::create_directories(dir);
		for (int i = 0; i < 520; ++i) std::ofstream(dir / ("f" + std::to_string(1000 + i) + ".bin"));
		std::ofstream(dir / "script") << "#!/bin/sh\n";
		std::ofstream(dir / "program") << "\x7f" "ELF....";
		fs::permissions(dir / "script", fs::perms::owner_all);
		fs::permissions(dir / "program", fs::perms::owner_all);

		tui::Completions completions;
		const std::string base = dir.string() + "/";
		const auto all = completions.match(base + "f", false);
		expect(all.size() == tui::Completions::kMax && all.front().path == base + "f1000.bin" && all.back().path == base + "f1499.bin",
		       "the first 500 by name, not by directory order");
#ifndef _WIN32
		const auto programs = completions.match(base + "", true);
		bool script = false;
		for (const auto& c : programs) script = script || c.path == base + "script";
		expect(!script, "a script is not an executable binary");
		expect_eq(static_cast<long long>(completions.match(base + "prog", true).size()), 1, "an extensionless ELF is");
#endif
		for (const auto& entry : fs::directory_iterator(dir)) fs::remove(entry.path());
		fs::remove(dir);
	}

	void widths() {
		running("widths");
		expect_eq(tui::clip("\xC5\xA3\xC5\xA3\xC5\xA3", 3, "~"), "\xC5\xA3\xC5\xA3\xC5\xA3", "clip counts cells, not bytes");
		expect_eq(tui::clip("\xC5\xA3\xC5\xA3\xC5\xA3\xC5\xA3", 3, "~"), "\xC5\xA3\xC5\xA3~", "and never halves a character");
		expect_eq(tui::clip("\xE6\x97\xA5\xE6\x9C\xAC", 3, "~"), "\xE6\x97\xA5~", "a wide character is two cells");
	}
};

} // namespace

void run_tui_ui_tests() { UiTests{}; }
