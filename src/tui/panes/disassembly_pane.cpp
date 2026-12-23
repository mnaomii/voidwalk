#include "tui/panes/panes.hpp"

#include "tui/syntax.hpp"
#include "cli/term_safe.hpp"

#include <algorithm>

namespace tui {

using namespace ftxui;

namespace {
// Back steps kept; the oldest go first.
constexpr size_t kMaxHistory = 256;
} // namespace

void DisassemblyPane::sync() {
	if (gen_ == s_.decodeGeneration()) return;
	gen_ = s_.decodeGeneration();
	cursor_ = top_ = 0;
	back_.clear();   // its rows were the previous binary's
	forward_.clear();

	uint64_t highest = 0;
	for (const SectionInfo& sec : s_.sections())
		if (sec.kind == SectionKind::Text && sec.size > 0) highest = std::max(highest, sec.vaddr + (sec.size - 1));
	addrDigits_ = 8;
	for (uint64_t rest = highest >> 32; rest != 0; rest >>= 4) ++addrDigits_;
}

void DisassemblyPane::clamp() {
	follow(cursor_, top_, s_.rowCount(), vp_.rows());
}

ScrollState DisassemblyPane::scroll() const {
	return {s_.rowCount(), top_, static_cast<size_t>(vp_.rows())};
}

bool DisassemblyPane::navigateTo(uint64_t vaddr) {
	sync();
	size_t row = 0;
	if (!s_.findRow(vaddr, row)) return false;
	jumpTo(row, {cursor_, top_});
	return true;
}

void DisassemblyPane::jumpTo(size_t row, Location from) {
	// Going nowhere new (a goto to the cursor row, a jump to itself) is no step.
	if (from.row != row) {
		back_.push_back(from);
		if (back_.size() > kMaxHistory) back_.erase(back_.begin());
		forward_.clear();
	}
	cursor_ = row;
	// Centre the row, like scrollTo(..., PositionAtCenter) in the Qt pane.
	const size_t half = static_cast<size_t>(vp_.rows() / 2);
	top_ = cursor_ > half ? cursor_ - half : 0;
	clamp();
}

bool DisassemblyPane::goBack() {
	sync();
	if (back_.empty()) return false;
	forward_.push_back({cursor_, top_});
	cursor_ = back_.back().row;
	top_ = back_.back().top;
	back_.pop_back();
	clamp();
	return true;
}

bool DisassemblyPane::goForward() {
	sync();
	if (forward_.empty()) return false;
	back_.push_back({cursor_, top_});
	cursor_ = forward_.back().row;
	top_ = forward_.back().top;
	forward_.pop_back();
	clamp();
	return true;
}

bool DisassemblyPane::followBranch(int y) {
	sync();
	size_t i = 0;
	if (!rowAt(vp_, y, top_, i) || i >= s_.rowCount()) return false;
	const uint64_t target = s_.rowTarget(i);
	if (target == 0) return false;   // not a branch, or an indirect one

	// Exact hits only, as gui::DisassemblyPane::followBranch().
	size_t at = 0;
	const bool found = s_.findRow(target, at) && s_.rowVaddr(at) == target;
	// Back comes home to the branch itself; the click never moved the cursor there.
	if (found) jumpTo(at, {i, top_});
	if (onFollow) onFollow(target, s_.rowFlow(i) == Instruction::Flow::Call, found);
	return true;
}

bool DisassemblyPane::onEvent(const Event& e) {
	sync();
	if (!moveRows(e, cursor_, s_.rowCount(), vp_.rows())) return false;
	clamp();
	return true;
}

bool DisassemblyPane::click(int, int y) {
	sync();
	size_t i = 0;
	if (!rowAt(vp_, y, top_, i) || i >= s_.rowCount()) return false;
	cursor_ = i;
	return true;
}

Element DisassemblyPane::render(bool focused) {
	sync();
	clamp();
	const Glyphs& g = t_.g();
	const Role cap = focused ? Role::Muted : Role::Faint;

	// Columns: 2-cell gutter, ADDRESS (0x + the digits, +2), BYTES 20 (+2, seven
	// bytes - a RIP-relative LEA), INSTRUCTION takes the slack, NOTES right-aligned.
	// A narrow pane drops BYTES: the instruction matters more than its encoding.
	const int width = vp_.cols();
	const int addrW = addrDigits_ + 4;
	const int bytesW = width >= addrW + 58 ? 22 : 0;
	Elements out;
	out.push_back(hbox({
		text("  "), fixed(t_.ink("ADDRESS", cap), addrW), fixed(t_.ink(bytesW ? "BYTES" : "", cap), bytesW),
		t_.ink("INSTRUCTION", cap), filler(), t_.ink("NOTES", cap), text("  "),
	}));
	out.push_back(rule(t_));
	if (!s_.banner().empty())
		out.push_back(hbox({ text("  "), paragraph(cli::termSafe(s_.banner())) | t_.fg(Role::Muted) }));

	const size_t total = s_.rowCount();
	const size_t end = std::min(total, top_ + static_cast<size_t>(vp_.rows()));
	Elements rows;
	for (size_t i = top_; i < end; ++i) {
		const bool sel = i == cursor_;
		const bool hi = sel && focused;
		const std::string ins = s_.rowText(i);
		const std::string note = s_.rowNote(i);
		const bool branch = s_.rowFlow(i) != Instruction::Flow::None;

		int avail = width - 2 - addrW - bytesW - (note.empty() ? 2 : static_cast<int>(note.size()) + 4);
		if (avail < 1) avail = 1;
		const bool over = static_cast<int>(ins.size()) > avail;
		const int budget = over ? avail - 1 : avail;

		Elements toks;
		int used = 0;
		for (const Token& tk : tokenize(ins, branch)) {
			if (used >= budget) break;
			std::string piece = tk.text;
			if (used + static_cast<int>(piece.size()) > budget)
				piece = piece.substr(0, static_cast<size_t>(budget - used));
			used += static_cast<int>(piece.size());
			// The selected row flattens to bright text: the band carries the emphasis
			// (same rule as DisasmDelegate::paint).
			toks.push_back(t_.ink(piece, sel ? Role::Bright : tk.role));
		}
		if (over) toks.push_back(t_.ink(g.clip, sel ? Role::Bright : Role::SynPunct));

		const Role addrR = hi ? Role::AccentText : (sel ? Role::Bright : Role::Dim);
		const Role bytesR = hi ? Role::AccentText : (sel ? Role::Bright : Role::Faint);
		Element line = hbox({
			text("  "),
			fixed(t_.ink(hex0x(s_.rowVaddr(i), addrDigits_), addrR), addrW),
			fixed(t_.ink(bytesW ? clip(s_.rowBytes(i), 20, g.clip) : std::string(), bytesR), bytesW),
			hbox(std::move(toks)),
			filler(),
			t_.ink(note, hi ? Role::Accent : Role::Ghost),
			text("  "),
		});
		if (hi) line = line | t_.bg(Role::AccentBg);
		rows.push_back(std::move(line));
	}
	out.push_back(vbox(std::move(rows)) | yflex | reflect(vp_.box));
	return vbox(std::move(out));
}

} // namespace tui
