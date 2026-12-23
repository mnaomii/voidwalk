#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

#include "tui/ui.hpp"

#include "cli/term_safe.hpp"
#include "tui/completion.hpp"
#include "tui/panes/panes.hpp"
#include "tui/theme/palette.hpp"
#include "tui/widgets.hpp"

#include "ftxui/component/component.hpp"
#include "ftxui/component/component_base.hpp"
#include "ftxui/component/event.hpp"
#include "ftxui/component/screen_interactive.hpp"
#include "ftxui/dom/elements.hpp"
#include "ftxui/screen/string.hpp"
#include "ftxui/screen/terminal.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <functional>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace tui {

using namespace ftxui;
namespace fs = std::filesystem;

namespace {

struct MenuItem {
	std::string label;
	std::string shortcut;
	std::function<void()> run;
	std::function<bool()> enabled;   // null: always enabled
	std::function<bool()> checked;   // null: not checkable
	bool separator = false;
};

struct Menu {
	std::string title;
	std::vector<MenuItem> items;
};

MenuItem sep() { MenuItem m; m.separator = true; return m; }

Decorator when(bool on, Decorator d) { return on ? d : Decorator(nothing); }

std::string trim(const std::string& s) {
	const auto a = s.find_first_not_of(" \t\r\n");
	if (a == std::string::npos) return {};
	return s.substr(a, s.find_last_not_of(" \t\r\n") - a + 1);
}

// A dropped file arrives as pasted text, often quoted ('/path/with space').
std::string unquote(const std::string& raw) {
	std::string s = trim(raw);
	if (s.size() >= 2 && (s.front() == '\'' || s.front() == '"') && s.back() == s.front())
		s = s.substr(1, s.size() - 2);
	return s;
}

std::string humanSize(uintmax_t b) {
	if (b < 1024) return std::to_string(b) + " B";
	return std::to_string((b + 1023) / 1024) + " KiB";
}

// Alt+Left / Alt+Right as xterm-style terminals send them; FTXUI names only the
// Ctrl forms.
const Event kAltLeft = Event::Special("\x1B[1;3D");
const Event kAltRight = Event::Special("\x1B[1;3C");

// Below these the layout gives ground: the dock, then the sidebar, go (both can be
// brought back); below the minimum there is only a hint.
constexpr int kMinWidth = 60, kMinHeight = 16;
constexpr int kSidebarFits = 90, kDockFits = 120, kFullToolbar = 128;

int altMenu(const Event& e) {
	if (e == Event::AltF) return 0;
	if (e == Event::AltD) return 1;
	if (e == Event::AltE) return 2;
	if (e == Event::AltV) return 3;
	if (e == Event::AltT) return 4;
	return -1;
}

} // namespace

// The whole screen as one component. UI-owned focus (see panes.hpp) means every key
// passes through OnEvent in a fixed order: modal, menu, toolbar field, a pane that
// is capturing text, global shortcuts, then the focused pane.
class AppView : public ComponentBase {
public:
	AppView(Session& session, ScreenInteractive& screen, std::function<Dimensions()> terminalSize)
		: s_(session), screen_(screen), terminalSize_(std::move(terminalSize)), t_(Theme::ansi16()),
		  disasm_(session, t_), symbols_(session, t_), regs_(session, t_),
		  stack_(session, t_), memory_(session, t_) {
		symbols_.onNavigate = [this](uint64_t vaddr) { jump(vaddr); };
		symbols_.onMemory = [this](uint64_t offset) {
			memoryOn_ = true;
			if (memory_.gotoOffset(offset)) s_.setStatus("Showing file offset " + hex0x(offset, 8));
		};
		disasm_.onFollow = [this](uint64_t target, bool call, bool found) {
			// Only a call target is known to start a function; a jump's is just an address.
			const std::string name = call ? Session::functionName(target, s_.entryPoint()) : hex0x(target, 8);
			s_.setStatus(found ? "Jumped to " + name : name + " is not in the decoded code.");
		};
		buildMenus();
	}

	bool Focusable() const override { return true; }
	bool ticking() const { return ticking_.load(std::memory_order_relaxed); }

	Element OnRender() override {
		if (opening_ && !s_.isOpening()) finishOpen();
		size_ = terminalSize_();
		Element screen;
		if (!changed_) {
			try { screen = frame(); }
			catch (const voidwalk::FileChanged&) { changed_ = true; }
		}
		if (changed_) {
			hits_ = Hits{};
			screen = changedNotice();
		}
		if (showOpen_ && !tooSmall()) screen = dbox({ screen | dim, openDialog() | clear_under | center });
		return screen;
	}

	Element frame() {
		// decode() runs on a worker: re-derive the feeds each frame while it fills in,
		// plus once after it finishes so the final rows and any note land.
		if (s_.isDecoding() || refreshedGen_ != s_.decodeGeneration()) {
			const bool done = !s_.isDecoding();
			s_.refresh();
			if (done) refreshedGen_ = s_.decodeGeneration();
		}
		ticking_.store(opening_ || refreshedGen_ != s_.decodeGeneration(), std::memory_order_relaxed);
		fitDocks();
		validateFocus();
		hits_ = Hits{};   // anything not drawn this frame cannot be clicked
		if (tooSmall()) return smallNotice();

		Elements rows = { menuBar(), toolBar(), rule(t_), body() | yflex };
		if (memoryOn_) {
			rows.push_back(rule(t_));
			const int memoryRows = std::clamp(size_.dimy / 4, 4, 9);
			rows.push_back(memory_.render(focus_ == Focus::Memory) | size(HEIGHT, EQUAL, memoryRows) | reflect(hits_.pane[idx(Focus::Memory)]));
		}
		rows.push_back(rule(t_));
		rows.push_back(statusBar());
		Element screen = vbox(std::move(rows));

		if (menuOpen_ >= 0) screen = dbox({ screen, menuOverlay() });
		return screen;
	}

	bool OnEvent(Event e) override {
		if (e == Event::Custom) return false;
		// The notice stays behind the Open dialog, so the dialog's keys go there.
		if (changed_ && !showOpen_) return onChangedEvent(e);
		try {
			if (!changed_) checkDisk();
			return changed_ && !showOpen_ ? true : handle(e);
		}
		catch (const voidwalk::FileChanged&) { changed_ = true; return true; }
	}

	bool handle(Event& e) {
		if (tooSmall()) {   // nothing is on screen to act on: only quitting works
			if (e == Event::CtrlQ || e == Event::Character('q')) { screen_.ExitLoopClosure()(); return true; }
			return false;
		}
		if (e.is_mouse()) return onMouse(e.mouse());
		if (showOpen_) return onOpenEvent(e);
		if (menuOpen_ >= 0) return onMenuEvent(e);
		if (gotoActive_) {
			if (e == Event::Escape) { gotoActive_ = false; return true; }
			if (e == Event::Return) { submitGoto(); return true; }
			goto_.handle(e);
			return true;
		}
		if (Pane* p = focusedPane(); p && p->capturing()) return p->onEvent(e);

		// --- shortcuts: the Qt set, plus single-key aliases the old TUI had ---
		if (e == Event::CtrlO || e == Event::Character('o')) { beginOpen(""); return true; }
		if (e == Event::CtrlQ || e == Event::Character('q')) { screen_.ExitLoopClosure()(); return true; }
		if (e == Event::F5) { stub("Run"); return true; }
		if (e == Event::F7) { stub("Step Into"); return true; }
		if (e == Event::F8) { stub("Step Over"); return true; }
		if (e == Event::F9) { stub("Continue"); return true; }
		if (e == Event::CtrlB) { sidebarOn_ = !sidebarOn_; return true; }
		if (e == Event::F10) { openMenu(0); return true; }
		if (const int m = altMenu(e); m >= 0) { openMenu(m); return true; }
		if (e == Event::Tab) { cycleFocus(+1); return true; }
		if (e == Event::TabReverse) { cycleFocus(-1); return true; }
		if (e == Event::Character('[') || e == Event::Character(']')) { switchTab(); return true; }
		if (focus_ == Focus::MenuBar && onMenuBarEvent(e)) return true;
		if (focus_ == Focus::Toolbar && onToolbarEvent(e)) return true;

		if (!s_.loaded()) {
			// Empty state: Enter is the "Open binary..." button. Any other typed text
			// is most likely a path the terminal pasted for a dropped file, so it
			// opens the dialog with that text already in the field.
			if (e == Event::Return) { beginOpen(""); return true; }
			if (e.is_character()) { beginOpen(e.character()); return true; }
			return false;
		}

		if (e == Event::CtrlG || e == Event::Character('g')) { gotoActive_ = true; goto_.set(""); return true; }
		if (e == kAltLeft || e == Event::Character('-')) { back(); return true; }
		if (e == kAltRight || e == Event::Character('=')) { forward(); return true; }
		if (e == Event::Character('/') && sidebarOn_) {
			focus_ = Focus::Symbols;
			symbols_.beginFilter();
			return true;
		}
		if (Pane* p = focusedPane()) return p->onEvent(e);
		return false;
	}

private:
	enum class Focus { MenuBar, Toolbar, Symbols, Disassembly, Right, Memory };
	enum class Tab { Registers, Stack };
	// Toolbar buttons, left to right.
	enum Tool { TSidebar, TOpen, TRun, TStepInto, TStepOver, TContinue, TPause, TReset, TRecompile, TGoto, TSettings, kTools };
	static constexpr size_t idx(Focus f) { return static_cast<size_t>(f); }
	static constexpr size_t idx(Tab t) { return static_cast<size_t>(t); }

	// Where clickable things were drawn on the last frame (filled by ftxui::reflect).
	struct Hits {
		static constexpr Box kNone{-1, -1, -1, -1};
		Box menu[5]{kNone, kNone, kNone, kNone, kNone}, drop = kNone;
		Box tool[kTools]{kNone, kNone, kNone, kNone, kNone, kNone, kNone, kNone, kNone, kNone, kNone};
		Box pane[6]{kNone, kNone, kNone, kNone, kNone, kNone}, tab[2]{kNone, kNone};
		Box welcome = kNone, comps = kNone, openBtn = kNone, cancelBtn = kNone, fileType = kNone;
	};

	// --- size ------------------------------------------------------------------
	bool tooSmall() const { return size_.dimx < kMinWidth || size_.dimy < kMinHeight; }

	// Only on crossing a threshold, so that Ctrl+B and the View menu still decide
	// in between.
	void fitDocks() {
		if (const bool narrow = size_.dimx < kSidebarFits; narrow != noSidebar_) {
			noSidebar_ = narrow;
			sidebarOn_ = !narrow;
		}
		if (const bool narrow = size_.dimx < kDockFits; narrow != noDock_) {
			noDock_ = narrow;
			regsOn_ = stackOn_ = !narrow;
		}
	}

	Element smallNotice() {
		const std::string size = std::to_string(size_.dimx) + "x" + std::to_string(size_.dimy);
		return vbox({
			filler(),
			t_.ink("Terminal too small: " + size, Role::Bright) | hcenter,
			t_.ink("voidwalk needs " + std::to_string(kMinWidth) + "x" + std::to_string(kMinHeight) + ".", Role::Muted) | hcenter,
			t_.ink("q quits.", Role::Faint) | hcenter,
			filler(),
		});
	}

	// --- the file changed under us ---------------------------------------------
	// Shown instead of the panes: they would read bytes that are gone, or no longer
	// match the rows. Esc goes back to them; a truncated file brings it up again.
	Element changedNotice() {
		return vbox({
			filler(),
			t_.ink("The file changed on disk.", Role::Bright) | hcenter,
			t_.ink(clip(cli::termSafe(s_.filePath()), static_cast<size_t>(std::max(8, size_.dimx - 2)), t_.g().clip), Role::Muted) | hcenter,
			openFailed_ || opening_ ? t_.ink(clip(cli::termSafe(s_.status()), static_cast<size_t>(std::max(8, size_.dimx - 2)), t_.g().clip), Role::Breakpoint) | hcenter : text(""),
			t_.ink("r reload   o open another   Esc keep looking   q quit", Role::Text) | hcenter,
			filler(),
		});
	}

	bool onChangedEvent(const Event& e) {
		if (e == Event::CtrlQ || e == Event::Character('q')) screen_.ExitLoopClosure()();
		else if (e == Event::Character('r')) startOpen(s_.filePath());
		else if (e == Event::Character('o')) beginOpen("");
		else if (e == Event::Escape) { changed_ = false; ignoreChange_ = true; openFailed_ = false; }
		else return false;
		return true;
	}

	// A stat() at most once a second, and only when the user does something.
	void checkDisk() {
		const auto now = std::chrono::steady_clock::now();
		if (ignoreChange_ || opening_ || now - checkedAt_ < std::chrono::seconds(1)) return;
		checkedAt_ = now;
		changed_ = s_.changedOnDisk();
	}

	// --- opening ---------------------------------------------------------------
	// The header parse runs on the Session's worker; frame() collects it.
	void startOpen(const std::string& path) {
		s_.beginOpen(path);
		opening_ = true;
		openFailed_ = false;
		ticking_.store(true, std::memory_order_relaxed);
		s_.setStatus("Opening " + path + t_.g().ellipsis);
	}

	void finishOpen() {
		opening_ = false;
		if (s_.finishOpen()) {
			showOpen_ = false;
			changed_ = false;
			openFailed_ = false;
			ignoreChange_ = false;
			focus_ = Focus::Disassembly;
		} else {
			openFailed_ = true;   // finishOpen put the reason in status()
		}
	}

	void cancelOpen() {
		if (!opening_) return;
		s_.cancelOpen();
		opening_ = false;
		s_.setStatus("Open cancelled.");
	}

	// --- actions ---------------------------------------------------------------
	// Goto and symbol jumps: the cursor stays put when the address has no row.
	void jump(uint64_t vaddr) {
		focus_ = Focus::Disassembly;
		if (disasm_.navigateTo(vaddr)) { s_.setStatus("Jumped to " + hex0x(vaddr, 8)); return; }
		s_.setStatus(hex0x(vaddr, 8) + " is not in the decoded code" + (s_.isDecoding() ? " (still decoding)." : "."));
	}

	void stub(const std::string& name) {
		s_.setStatus(name + ": not implemented yet " + t_.g().dash + " the execution engine is WIP.");
	}

	void settings() {
		s_.setStatus("Settings: not available in the terminal yet " + std::string(t_.g().dash) + " change them in the GUI.");
	}

	// Disassembly history; the pane shows where it lands, so it takes focus.
	void back() { if (disasm_.goBack()) focus_ = Focus::Disassembly; }
	void forward() { if (disasm_.goForward()) focus_ = Focus::Disassembly; }

	void runTool(int i) { if (tools_[static_cast<size_t>(i)]) tools_[static_cast<size_t>(i)](); }

	// Left/Right pick a menu title, Enter/Space/Down opens it.
	bool onMenuBarEvent(const Event& e) {
		const int n = static_cast<int>(menus_.size());
		if (e == Event::ArrowLeft) { barSel_ = (barSel_ + n - 1) % n; return true; }
		if (e == Event::ArrowRight) { barSel_ = (barSel_ + 1) % n; return true; }
		if (e == Event::Return || e == Event::Character(' ') || e == Event::ArrowDown) { openMenu(barSel_); return true; }
		return false;
	}

	// Left/Right walk the enabled buttons, Enter/Space presses one.
	bool onToolbarEvent(const Event& e) {
		const int d = e == Event::ArrowLeft ? -1 : (e == Event::ArrowRight ? 1 : 0);
		if (d) {
			do toolSel_ = (toolSel_ + kTools + d) % kTools; while (!tools_[static_cast<size_t>(toolSel_)] || toolHidden(toolSel_));
			return true;
		}
		if (e == Event::Return || e == Event::Character(' ')) { runTool(toolSel_); return true; }
		return false;
	}

	// A narrow toolbar drops the debugger stubs; the Debug menu still has them.
	bool toolHidden(int i) const { return size_.dimx < kFullToolbar && i >= TStepInto && i <= TRecompile; }

	// Left press: menus, toolbar, dock tabs, then the pane under the cursor (which
	// takes focus; Ctrl on a call or jump in the disassembly follows it). Wheel:
	// focus the pane under the cursor and move 3 rows a notch.
	bool onMouse(const Mouse& m) {
		const bool press = m.button == Mouse::Left && m.motion == Mouse::Pressed;
		const int wheel = m.button == Mouse::WheelUp ? -1 : (m.button == Mouse::WheelDown ? 1 : 0);
		if (!press && !wheel) return false;
		auto in = [&m](const Box& b) { return b.Contain(m.x, m.y); };

		if (showOpen_) {
			if (opening_) {   // only Cancel works meanwhile
				if (press && in(hits_.cancelBtn)) { cancelOpen(); showOpen_ = false; }
				return true;
			}
			if (wheel) {
				if (wheel < 0 && compSel_ > 0) pickCompletion(compSel_ - 1);
				if (wheel > 0 && compSel_ + 1 < comps_.size()) pickCompletion(compSel_ + 1);
			} else if (in(hits_.comps)) {
				constexpr size_t kShown = 5;
				const size_t i = (compSel_ >= kShown ? compSel_ - kShown + 1 : 0) + static_cast<size_t>(m.y - hits_.comps.y_min);
				if (i >= comps_.size()) return true;
				if (i != compSel_) { pickCompletion(i); return true; }
				pickCompletion(i);   // clicking the selected entry opens it
				submitOpen();
			}
			else if (in(hits_.openBtn)) submitOpen();
			else if (in(hits_.cancelBtn)) showOpen_ = false;
			else if (in(hits_.fileType)) { execsOnly_ = !execsOnly_; refreshCompletions(); }
			return true;
		}
		if (press) {
			for (int i = 0; i < static_cast<int>(menus_.size()); ++i)
				if (in(hits_.menu[i])) {
					if (menuOpen_ == i) menuOpen_ = -1; else openMenu(i);
					return true;
				}
		}
		if (menuOpen_ >= 0) {
			if (!press) return true;
			// Inside the border, one row per item (a separator is one row too).
			const int i = m.y - hits_.drop.y_min - 1;
			const auto& items = menus_[static_cast<size_t>(menuOpen_)].items;
			if (in(hits_.drop) && i >= 0 && i < static_cast<int>(items.size()) && !items[static_cast<size_t>(i)].separator) {
				menuSel_ = static_cast<size_t>(i);
				return onMenuEvent(Event::Return);
			}
			menuOpen_ = -1;   // a click outside closes the menu
			return true;
		}
		if (press) {
			gotoActive_ = false;
			for (int i = 0; i < kTools; ++i)
				if (in(hits_.tool[i])) { runTool(i); return true; }
			for (const Tab t : {Tab::Registers, Tab::Stack})
				if (in(hits_.tab[idx(t)])) { tab_ = t; focus_ = Focus::Right; return true; }
			if (in(hits_.welcome)) { beginOpen(""); return true; }
		}
		for (const Focus f : {Focus::Symbols, Focus::Disassembly, Focus::Right, Focus::Memory}) {
			if (!in(hits_.pane[idx(f)])) continue;
			Pane* p = paneFor(f);
			focus_ = f;
			if (wheel)
				for (int k = 0; k < 3; ++k) p->onEvent(wheel < 0 ? Event::ArrowUp : Event::ArrowDown);
			else if (!(m.control && f == Focus::Disassembly && disasm_.followBranch(m.y)))
				p->click(m.x, m.y);
			return true;
		}
		return false;
	}

	void submitGoto() {
		gotoActive_ = false;
		const std::string raw = trim(goto_.value);
		if (raw.empty()) return;
		// Hex either way, as MainWindow::onGotoSubmitted: "401000", "0x401000".
		uint64_t vaddr = 0;
		if (parseHex(raw, vaddr)) jump(vaddr);
		else s_.setStatus("\"" + raw + "\" is not a hex address.");
	}

	void beginOpen(const std::string& seed) {
		showOpen_ = true;
		openFailed_ = false;
		openPath_.set(seed);
		completions_.reset();
		refreshCompletions();
	}

	void refreshCompletions() {
		comps_ = completions_.match(unquote(openPath_.value), execsOnly_);
		compSel_ = 0;
		compPicked_ = false;
	}

	// The user moved to an entry: now Enter means that one.
	void pickCompletion(size_t i) {
		compSel_ = i;
		compPicked_ = true;
	}

	// Enter opens what was typed. A completion stands in for it only when the user
	// moved to one (or Tab wrote it into the field): a mistyped path used to open
	// the first file that started the same.
	void submitOpen() {
		std::error_code ec;
		auto isFile = [&ec](const std::string& p) {
			try { return std::filesystem::is_regular_file(expandHome(p), ec); }
			catch (const std::exception&) { return false; }   // not a name this system can convert
		};
		auto isDir = [&ec](const std::string& p) {
			try { return std::filesystem::is_directory(expandHome(p), ec); }
			catch (const std::exception&) { return false; }
		};
		auto enter = [this](const std::string& dir) { openPath_.set(dir); refreshCompletions(); };

		// As written first: a completed name may end in a space or a quote.
		std::string target = openPath_.value;
		if (!isFile(target)) target = unquote(openPath_.value);
		if (compPicked_ && compSel_ < comps_.size()) {
			const Completion c = comps_[compSel_];
			if (c.dir) { enter(c.path); return; }
			target = c.path;
		}
		if (target.empty()) return;
		if (!isFile(target)) {
			if (isDir(target) && target.back() != '/' && target.back() != '\\') { enter(target + "/"); return; }
			s_.setStatus(isDir(target) ? "Pick a file in " + target : "No such file: " + target);
			openFailed_ = true;
			return;
		}
		startOpen(expandHome(target));
	}

	// --- focus -----------------------------------------------------------------
	std::vector<Focus> focusOrder() const {
		std::vector<Focus> o = {Focus::MenuBar, Focus::Toolbar};
		if (s_.loaded() && sidebarOn_) o.push_back(Focus::Symbols);
		o.push_back(Focus::Disassembly);
		if (regsOn_ || stackOn_) o.push_back(Focus::Right);
		if (memoryOn_) o.push_back(Focus::Memory);
		return o;
	}

	void validateFocus() {
		const auto o = focusOrder();
		if (std::find(o.begin(), o.end(), focus_) == o.end()) focus_ = Focus::Disassembly;
		if (tab_ == Tab::Registers && !regsOn_ && stackOn_) tab_ = Tab::Stack;
		if (tab_ == Tab::Stack && !stackOn_ && regsOn_) tab_ = Tab::Registers;
	}

	void cycleFocus(int d) {
		if (Pane* p = focusedPane(); p && p->tab(d)) return;   // the pane's own fields first
		const auto o = focusOrder();
		auto it = std::find(o.begin(), o.end(), focus_);
		size_t i = it == o.end() ? 0 : static_cast<size_t>(it - o.begin());
		i = (i + o.size() + static_cast<size_t>(d + static_cast<int>(o.size()))) % o.size();
		focus_ = o[i];
		if (Pane* p = focusedPane()) p->enter(d);
	}

	void switchTab() {
		if (regsOn_ && stackOn_) tab_ = tab_ == Tab::Registers ? Tab::Stack : Tab::Registers;
		if (regsOn_ || stackOn_) focus_ = Focus::Right;
	}

	Pane* focusedPane() { return paneFor(focus_); }

	Pane* paneFor(Focus f) {
		switch (f) {
		case Focus::MenuBar:
		case Focus::Toolbar: return nullptr;
		case Focus::Symbols: return &symbols_;
		case Focus::Disassembly: return &disasm_;
		case Focus::Right: return tab_ == Tab::Registers ? static_cast<Pane*>(&regs_) : &stack_;
		case Focus::Memory: return &memory_;
		}
		return nullptr;
	}

	// --- menus (MainWindow::buildMenus) ----------------------------------------
	void buildMenus() {
		const std::string e3 = t_.g().ellipsis;
		auto item = [](std::string l, std::string k, std::function<void()> run,
		               std::function<bool()> en = nullptr, std::function<bool()> chk = nullptr) {
			return MenuItem{std::move(l), std::move(k), std::move(run), std::move(en), std::move(chk), false};
		};
		auto st = [this](const char* n) { return [this, n] { stub(n); }; };
		menus_ = {
			{"File", { item("Open" + e3, "Ctrl+O", [this] { beginOpen(""); }), sep(),
			           item("Quit", "Ctrl+Q", [this] { screen_.ExitLoopClosure()(); }) }},
			{"Debug", { item("Run", "F5", st("Run")), item("Step Into", "F7", st("Step Into")),
			            item("Step Over", "F8", st("Step Over")), item("Continue", "F9", st("Continue")),
			            item("Pause", "", st("Pause")), item("Reset", "", st("Reset")) }},
			// Enabled in Qt once an instruction is edited; the TUI has no editor yet.
			{"Edit", { item("Recompile", "", nullptr, [] { return false; }) }},
			{"View", { item("Back", "Alt+Left", [this] { back(); }, [this] { return disasm_.canGoBack(); }),
			           item("Forward", "Alt+Right", [this] { forward(); }, [this] { return disasm_.canGoForward(); }), sep(),
			           item("Symbol Sidebar", "Ctrl+B", [this] { sidebarOn_ = !sidebarOn_; }, nullptr, [this] { return sidebarOn_; }), sep(),
			           item("Registers", "", [this] { regsOn_ = !regsOn_; }, nullptr, [this] { return regsOn_; }),
			           item("Stack", "", [this] { stackOn_ = !stackOn_; }, nullptr, [this] { return stackOn_; }),
			           item("Memory", "", [this] { memoryOn_ = !memoryOn_; }, nullptr, [this] { return memoryOn_; }) }},
			{"Tools", { item("Settings" + e3, "", [this] { settings(); }) }},
		};
		// Indexed by Tool; null is disabled (Recompile: the TUI has no editor yet).
		tools_ = {
			[this] { sidebarOn_ = !sidebarOn_; }, [this] { beginOpen(""); },
			st("Run"), st("Step Into"), st("Step Over"), st("Continue"), st("Pause"), st("Reset"),
			nullptr, [this] { if (s_.loaded()) { gotoActive_ = true; goto_.set(""); } }, [this] { settings(); },
		};
	}

	void openMenu(int i) {
		menuOpen_ = barSel_ = i;
		menuSel_ = 0;
		const auto& items = menus_[static_cast<size_t>(i)].items;
		while (menuSel_ < items.size() && items[menuSel_].separator) ++menuSel_;
	}

	bool onMenuEvent(const Event& e) {
		const int n = static_cast<int>(menus_.size());
		auto& items = menus_[static_cast<size_t>(menuOpen_)].items;
		const size_t count = items.size();
		if (e == Event::Escape || e == Event::F10) { menuOpen_ = -1; return true; }
		if (e == Event::ArrowLeft) { openMenu((menuOpen_ + n - 1) % n); return true; }
		if (e == Event::ArrowRight) { openMenu((menuOpen_ + 1) % n); return true; }
		if (const int m = altMenu(e); m >= 0) { openMenu(m); return true; }
		if (e == Event::ArrowUp || e == Event::ArrowDown) {
			const size_t step = e == Event::ArrowUp ? count - 1 : 1;
			size_t i = menuSel_;
			do { i = (i + step) % count; } while (items[i].separator && i != menuSel_);
			menuSel_ = i;
			return true;
		}
		if (e == Event::Return) {
			const MenuItem it = items[menuSel_];
			menuOpen_ = -1;
			if ((!it.enabled || it.enabled()) && it.run) it.run();
			return true;
		}
		return true;   // the open menu owns the keyboard
	}

	bool onOpenEvent(const Event& e) {
		if (e == Event::Escape) { cancelOpen(); showOpen_ = false; return true; }
		if (opening_) return true;
		if (e == Event::Return) { submitOpen(); return true; }
		if (e == Event::Tab) {
			if (!comps_.empty()) { openPath_.set(comps_[compSel_].path); refreshCompletions(); }
			return true;
		}
		if (e == Event::ArrowUp) { if (compSel_ > 0) pickCompletion(compSel_ - 1); return true; }
		// The first Down takes the highlighted entry, the next ones move.
		if (e == Event::ArrowDown) {
			if (!compPicked_ && !comps_.empty()) pickCompletion(compSel_);
			else if (compSel_ + 1 < comps_.size()) pickCompletion(compSel_ + 1);
			return true;
		}
		if (e == Event::CtrlT) { execsOnly_ = !execsOnly_; refreshCompletions(); return true; }
		if (openPath_.handle(e)) { openFailed_ = false; refreshCompletions(); }
		return true;   // modal
	}

	// --- rendering ---------------------------------------------------------------
	Element menuBar() {
		Elements row = { text(" ") };
		for (size_t i = 0; i < menus_.size(); ++i) {
			const std::string& title = menus_[i].title;
			const bool active = static_cast<int>(i) == menuOpen_
				|| (menuOpen_ < 0 && focus_ == Focus::MenuBar && static_cast<int>(i) == barSel_);
			Element cell = hbox({ text(" "), text(title.substr(0, 1)) | underlined, text(title.substr(1)), text(" ") })
				| t_.fg(active ? Role::Bright : Role::Muted) | when(active, t_.bg(Role::AccentBg));
			row.push_back(cell | reflect(hits_.menu[i]));
			row.push_back(text(" "));
		}
		row.push_back(filler());
		// The menus take about 33 cells; the path gets the rest, and keeps its end
		// (the file name) when it does not fit.
		std::string path = cli::termSafe(s_.filePath());
		const int room = std::max(8, size_.dimx - 48);
		if (string_width(path) > room) {
			std::vector<std::string> cells = Utf8ToGlyphs(path);
			size_t from = cells.size() - static_cast<size_t>(room - 3);
			while (from < cells.size() && cells[from].empty()) ++from;
			path = t_.g().ellipsis;
			for (; from < cells.size(); ++from) path += cells[from];
		}
		row.push_back(t_.ink(s_.loaded() ? std::string("voidwalk ") + t_.g().dash + " " + path : "voidwalk", Role::Faint));
		row.push_back(text(" "));
		return hbox(std::move(row));
	}

	Element toolBar() {
		const Glyphs& g = t_.g();
		const bool loaded = s_.loaded();
		const bool hints = size_.dimx >= 132;   // F-key hints only when they fit
		const bool full = size_.dimx >= kFullToolbar;
		auto bar = [&] { return t_.ink(g.v, Role::Line); };
		auto key = [&](const char* k) { return t_.ink(k, Role::Faint); };
		// A button: inverted while it has the toolbar focus, and hit-tested for clicks.
		auto tb = [&](int i, Element el) {
			return el | when(focus_ == Focus::Toolbar && toolSel_ == i, inverted) | reflect(hits_.tool[i]);
		};
		const bool side = loaded && sidebarOn_;

		Elements r = {
			text(" "),
			tb(TSidebar, t_.ink(std::string(" ") + g.sidebar + " ", side ? Role::Bright : Role::Ghost) | when(side, t_.bg(Role::Control))),
			text(" "), bar(), text(" "),
			tb(TOpen, hbox({ t_.ink(std::string("Open") + g.ellipsis, Role::Text), text(" "), key("^O") })), text("  "), bar(), text("  "),
			tb(TRun, hbox({ t_.ink(std::string(" ") + g.run + " Run ", Role::AccentText), t_.ink(hints ? "F5 " : "", Role::Accent) })
				| t_.bg(Role::RunBg)),
			text("  "),
		};
		const std::pair<const char*, const char*> acts[] = {
			{"Step Into", "F7"}, {"Step Over", "F8"}, {"Continue", "F9"}, {"Pause", ""}, {"Reset", ""},
		};
		int i = TStepInto;
		for (const auto& [label, k] : acts) {
			if (!full) break;
			r.push_back(tb(i++, hbox({ t_.ink(label, Role::Text), hints && *k ? hbox({ text(" "), key(k) }) : text("") })));
			r.push_back(text("  "));
		}
		if (full) {
			r.push_back(bar());
			r.push_back(text("  "));
			r.push_back(tb(TRecompile, t_.ink("Recompile", Role::Ghost)));
		}
		r.push_back(filler());
		Element gotoInner = gotoActive_
			? goto_.render(t_, "", true, 17)
			: hbox({ fixed(t_.ink("Go to address", Role::Ghost), 15), t_.ink("^G", loaded ? Role::Faint : Role::Ghost) });
		r.push_back(tb(TGoto, field(t_, gotoInner, loaded)));
		r.push_back(text("  "));
		r.push_back(tb(TSettings, t_.ink("Settings", Role::Text)));
		r.push_back(text(" "));
		return hbox(std::move(r));
	}

	Element body() {
		const int h = std::max(1, bodyBox_.y_max - bodyBox_.y_min + 1);
		const bool loaded = s_.loaded();
		Elements cols;
		if (loaded && sidebarOn_) {
			cols.push_back(symbols_.render(focus_ == Focus::Symbols) | size(WIDTH, EQUAL, 22) | reflect(hits_.pane[idx(Focus::Symbols)]));
			cols.push_back(scrollRule(t_, h, symbols_.scroll()));
		}
		cols.push_back((loaded ? disasm_.render(focus_ == Focus::Disassembly) : welcome()) | flex | reflect(hits_.pane[idx(Focus::Disassembly)]));
		if (regsOn_ || stackOn_) {
			cols.push_back(scrollRule(t_, h, loaded ? disasm_.scroll() : ScrollState{}));
			cols.push_back(rightDock() | size(WIDTH, EQUAL, kRightWidth) | reflect(hits_.pane[idx(Focus::Right)]));
		}
		return hbox(std::move(cols)) | reflect(bodyBox_);
	}

	Element rightDock() {
		const Glyphs& g = t_.g();
		std::vector<std::pair<Tab, const char*>> tabs;
		if (regsOn_) tabs.push_back({Tab::Registers, "Registers"});
		if (stackOn_) tabs.push_back({Tab::Stack, "Stack"});

		Elements head = { text(" ") };
		int x = 1, activeX = 1, activeLen = 0;
		for (const auto& [tab, name] : tabs) {
			const bool active = tab == tab_;
			const int len = static_cast<int>(std::strlen(name));
			head.push_back(t_.ink(name, active ? Role::Bright : Role::Dim) | reflect(hits_.tab[idx(tab)]));
			head.push_back(text("   "));
			if (active) { activeX = x; activeLen = len; }
			x += len + 3;
		}
		head.push_back(filler());
		if (tabs.size() > 1) head.push_back(t_.ink("[ ] ", Role::Faint));   // the switch keys
		// Underline, not folder tabs (QTabBar::tab:selected border-bottom: accent).
		const int lead = activeX - 1, mark = activeLen + 2;
		Element under = hbox({
			t_.ink(repeat(g.h, lead), Role::Line),
			t_.ink(repeat(g.tabRule, mark), Role::Accent),
			t_.ink(repeat(g.h, std::max(0, kRightWidth - lead - mark)), Role::Line),
		});
		Pane& pane = tab_ == Tab::Registers ? static_cast<Pane&>(regs_) : static_cast<Pane&>(stack_);
		return vbox({ hbox(std::move(head)), under, pane.render(focus_ == Focus::Right) | flex });
	}

	// WelcomeWidget, cell for cell: badge, title, hint, default button, chips.
	Element welcome() {
		const Glyphs& g = t_.g();
		Elements chips;
		for (const char* ext : {".exe", ".dll", ".so", ".elf"}) {
			chips.push_back(t_.ink("(", Role::Line));
			chips.push_back(t_.ink(std::string(" ") + ext + " ", Role::Dim));
			chips.push_back(t_.ink(")", Role::Line));
			chips.push_back(text("  "));
		}
		return vbox({
			filler(),
			t_.ink("  01  ", Role::Accent) | bold | t_.bg(Role::AccentBg)
				| borderStyled(LIGHT, t_.colorOf(Role::Accent)) | hcenter,
			text(""),
			t_.ink("Open a binary to begin", Role::Bright) | hcenter,
			text(""),
			t_.ink(std::string("voidwalk analyzes PE and ELF executables ") + g.dash + " sections, disassembly,", Role::Muted) | hcenter,
			t_.ink("and (soon) live debugging. Drop a file here or press Ctrl+O.", Role::Muted) | hcenter,
			text(""),
			t_.ink(std::string("  Open binary") + g.ellipsis + "  ", Role::AccentText) | t_.bg(Role::RunBg) | reflect(hits_.welcome) | hcenter,
			text(""),
			hbox(std::move(chips)) | hcenter,
			filler(),
		});
	}

	Element statusBar() {
		const Glyphs& g = t_.g();
		std::string count, kind;
		if (s_.loaded()) {
			count = " " + std::to_string(s_.rowCount()) + " instr ";
			kind = " " + s_.format() + " " + g.dot + " " + s_.architecture() + " ";
		}
		// The message gives way to the counts, not the other way round.
		const int room = std::max(1, size_.dimx - string_width(count + kind) - 4);
		Elements r = { text(" "), t_.ink(clip(cli::termSafe(s_.status()), static_cast<size_t>(room), g.clip), Role::Muted), filler() };
		if (s_.loaded()) {
			r.push_back(t_.ink(g.v, Role::Line));
			r.push_back(t_.ink(count, Role::Dim));
			r.push_back(t_.ink(g.v, Role::Line));
			r.push_back(t_.ink(kind, Role::Accent));
		}
		return hbox(std::move(r));
	}

	Element menuOverlay() {
		const Glyphs& g = t_.g();
		const Menu& m = menus_[static_cast<size_t>(menuOpen_)];
		int x = 1;
		for (int j = 0; j < menuOpen_; ++j) x += static_cast<int>(menus_[static_cast<size_t>(j)].title.size()) + 3;
		int w = 0;
		for (const MenuItem& it : m.items)
			w = std::max(w, static_cast<int>(it.label.size() + it.shortcut.size()) + 8);

		Elements rows;
		for (size_t i = 0; i < m.items.size(); ++i) {
			const MenuItem& it = m.items[i];
			if (it.separator) { rows.push_back(rule(t_)); continue; }
			const bool en = !it.enabled || it.enabled();
			const bool chk = it.checked && it.checked();
			const bool sel = i == menuSel_;
			Element row = hbox({
				text(" "), text(chk ? g.check : " "), text(" "), text(it.label), filler(),
				t_.ink(it.shortcut, sel && en ? Role::AccentText : Role::Faint), text(" "),
			}) | t_.fg(!en ? Role::Ghost : (sel ? Role::Bright : Role::Text)) | when(sel && en, t_.bg(Role::AccentBg));
			rows.push_back(row | size(WIDTH, EQUAL, w));
		}
		Element box = vbox(std::move(rows)) | borderStyled(LIGHT, t_.colorOf(Role::Line)) | clear_under | reflect(hits_.drop);
		return vbox({
			emptyElement() | size(HEIGHT, EQUAL, 1),
			hbox({ emptyElement() | size(WIDTH, EQUAL, x), box, filler() }),
			filler(),
		});
	}

	Element openDialog() {
		const int W = std::min(70, size_.dimx - 2);
		const Glyphs& g = t_.g();
		Elements r;
		r.push_back(hbox({ text(" "), t_.ink("Open binary", Role::Bright), filler(), t_.ink("Esc", Role::Faint), text(" ") }));
		r.push_back(text(""));
		r.push_back(hbox({ text(" "), fixed(t_.ink("Path", Role::Muted), 6), field(t_, openPath_.render(t_, "path to binary", true, W - 12)) }));
		r.push_back(hbox({ text("         "),
			t_.ink(std::string("Tab completes ") + g.dot + " " + g.arrows + " choose " + g.dot + " Enter opens", Role::Faint) }));

		constexpr size_t kShown = 5;
		const size_t width = static_cast<size_t>(W);
		const size_t start = compSel_ >= kShown ? compSel_ - kShown + 1 : 0;
		Elements list;
		for (size_t k = 0; k < kShown; ++k) {
			const size_t i = start + k;
			if (i >= comps_.size()) { list.push_back(text("")); continue; }
			const Completion& c = comps_[i];
			const bool sel = i == compSel_;
			Element row = hbox({
				text(" "), t_.ink(clip(cli::termSafe(c.path), width - 26, g.clip), sel ? Role::Bright : (c.dir ? Role::Accent : Role::Text)),
				filler(), t_.ink(c.dir ? "dir" : humanSize(c.size), sel ? Role::AccentText : Role::Ghost), text(" "),
			}) | size(WIDTH, EQUAL, W - 12) | when(sel, t_.bg(Role::AccentBg));
			list.push_back(hbox({ text("         "), row }));
		}
		r.push_back(vbox(std::move(list)) | reflect(hits_.comps));
		r.push_back(openFailed_ || opening_
			? hbox({ text(" "), t_.ink(clip(cli::termSafe(s_.status()), width - 2, g.clip), openFailed_ ? Role::Breakpoint : Role::Muted) })
			: text(""));
		r.push_back(hbox({
			text(" "), t_.ink("Files of type:", Role::Muted), text(" "),
			field(t_, hbox({ fixed(t_.ink(!execsOnly_ ? "All files (*)"
			                               : W >= 70 ? "Executables (*.exe *.dll *.so *.elf *.bin)" : "Executables", Role::Text),
			                       W >= 70 ? 43 : 14),
			                 t_.ink(g.drop, Role::Text) })) | reflect(hits_.fileType),
			text(" "), t_.ink("^T", Role::Faint),
		}));
		r.push_back(text(""));
		r.push_back(hbox({
			filler(), t_.ink("  Cancel  ", Role::Text) | t_.bg(Role::Control) | reflect(hits_.cancelBtn), text("  "),
			t_.ink("  Open  ", Role::AccentText) | t_.bg(Role::RunBg) | reflect(hits_.openBtn), text(" "),
		}));
		return vbox(std::move(r)) | size(WIDTH, EQUAL, W) | borderStyled(LIGHT, t_.colorOf(Role::Line));
	}

	static constexpr int kRightWidth = 32;

	Session& s_;
	ScreenInteractive& screen_;
	std::function<Dimensions()> terminalSize_;
	Dimensions size_{80, 24};
	bool noSidebar_ = false, noDock_ = false;   // the last frame was too narrow for it
	const Theme& t_;
	DisassemblyPane disasm_;
	SymbolsPane symbols_;
	RegistersPane regs_;
	StackPane stack_;
	MemoryPane memory_;

	Focus focus_ = Focus::Disassembly;
	Tab tab_ = Tab::Registers;
	bool sidebarOn_ = true, regsOn_ = true, stackOn_ = true, memoryOn_ = true;

	std::vector<Menu> menus_;
	std::vector<std::function<void()>> tools_;
	int toolSel_ = TOpen;
	Hits hits_;
	int menuOpen_ = -1;
	int barSel_ = 0;   // menu title selected while the menu bar has focus
	size_t menuSel_ = 0;

	bool gotoActive_ = false;
	LineEdit goto_;

	bool showOpen_ = false;
	bool openFailed_ = false;
	bool opening_ = false;        // the Session is parsing a file for us
	bool changed_ = false;        // showing changedNotice()
	bool ignoreChange_ = false;   // the user chose to keep looking
	std::chrono::steady_clock::time_point checkedAt_{};
	bool execsOnly_ = true;
	LineEdit openPath_;
	Completions completions_;
	std::vector<Completion> comps_;
	size_t compSel_ = 0;
	bool compPicked_ = false;

	Box bodyBox_;
	uint64_t refreshedGen_ = 0;
	std::atomic<bool> ticking_{true};
};

Component makeAppView(Session& session, ScreenInteractive& screen, std::function<Dimensions()> terminalSize) {
	return Make<AppView>(session, screen, std::move(terminalSize));
}

UI::UI(Session session) : session_(std::move(session)) {}

int UI::start() {
	auto screen = ScreenInteractive::Fullscreen();
	auto app = Make<AppView>(session_, screen, Terminal::Size);

	// FTXUI redraws only on events and the decode worker produces none. Post one
	// ~10x/s while a decode is unfinished (and once at start, so the panes size
	// themselves from the first frame's layout). Declared after `screen`, so it is
	// joined before the screen is destroyed.
	std::jthread ticker([&screen, app](std::stop_token st) {
		bool first = true;
		while (!st.stop_requested()) {
			std::this_thread::sleep_for(std::chrono::milliseconds(100));
			if (first || app->ticking()) screen.PostEvent(Event::Custom);
			first = false;
		}
	});

	screen.Loop(app);
	return 0;
}

} // namespace tui
