#pragma once
#include "gui/theme/theme.hpp"

#include <QCache>
#include <QStaticText>
#include <QStyledItemDelegate>
#include <cstdint>
#include <vector>

namespace gui {

// Paints the disassembly table with syntax coloring:
//   col 0 (Gutter)      -> execution marker / breakpoint dot
//   col 1 (Address)     -> dim
//   col 2 (Bytes)       -> faint
//   col 3 (Instruction) -> tokenized: mnemonic / jump / register / immediate /
//                          jump target / punctuation, colors from the Theme.
//   col 4 (Notes)       -> ghosted, right-aligned
//
// The current instruction gets a full-row band (accentBg + a 2px accent rule in
// the gutter) drawn under the text, so it stays visible when the selection is
// somewhere else — that pairing is the whole point of the gutter column.
// Editing is untouched — the default QStyledItemDelegate editor still handles
// the Instruction column.
class DisasmDelegate : public QStyledItemDelegate {
	Q_OBJECT
public:
	explicit DisasmDelegate(QObject* parent = nullptr);

	void setTheme(const Theme& theme); // call on theme switch, then viewport()->update()

	// Row that holds the instruction pointer, or -1 for none (no debugger yet,
	// so this stays -1 until MainWindow has a step event to report).
	void setCurrentRow(int row) { currentRow_ = row; }
	// Rows carrying a breakpoint. Set from the pane's gutter click handler when
	// breakpoints land; empty today.
	void setBreakpointRows(std::vector<int> rows) { breakpoints_ = std::move(rows); }

	void paint(QPainter* painter, const QStyleOptionViewItem& option,
	           const QModelIndex& index) const override;

	// Tooltip only for a cell the paint above had to clip. A disassembly is dense
	// enough that a tooltip on every row would be noise, and the model returns the
	// same string for ToolTipRole as for DisplayRole, so the popup is exactly the
	// text that did not fit.
	bool helpEvent(QHelpEvent* event, QAbstractItemView* view,
	               const QStyleOptionViewItem& option, const QModelIndex& index) override;

private:
	struct Token {
		QString text;
		QColor color;
	};
	// `branch`: the row is a call / jump / return (DisassemblyPane::FlowRole).
	std::vector<Token> tokenize(const QString& instruction, bool branch) const;
	bool isBreakpoint(int row) const;

	// Per-font numbers the paint path needs on every cell, computed once per font.
	// charWidth is set only for a fixed-pitch font (the bundled JetBrains Mono): text
	// is then measured by counting characters instead of shaping it, which was most
	// of a repaint's cost. 0 means measure for real.
	struct Metrics {
		QFont font;
		qreal charWidth = 0;
		qreal ascent = 0;
		qreal descent = 0;
		qreal ellipsisWidth = 0;
	};
	const Metrics& metrics(const QFont& font) const;
	qreal advance(const QString& text, const QFont& font) const;

	// Draws `text` in the painter's pen and font with its top-left at `topLeft`,
	// reusing the layout from an earlier frame when the same string was drawn
	// before. At a fractional scale factor Qt repaints every visible row on each
	// scroll step, nearly all of them already drawn the frame before, and laying text
	// out again was the bulk of a repaint.
	void drawLaidOut(QPainter* painter, const QPointF& topLeft, const QString& text) const;

	Theme theme_;
	mutable Metrics metrics_;
	// Laid-out strings by text, for the font in metrics_. A few screens' worth.
	mutable QCache<QString, QStaticText> laidOut_{4096};
	int currentRow_ = -1;
	std::vector<int> breakpoints_;
};

} // namespace gui

