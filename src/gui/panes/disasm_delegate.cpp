#include "gui/panes/disasm_delegate.hpp"

#include "gui/panes/disassembly_pane.hpp"

#include <QAbstractItemView>
#include <QApplication>
#include <QFontInfo>
#include <QFontMetrics>
#include <QHelpEvent>
#include <QPainter>
#include <QRegularExpression>
#include <QSet>
#include <QTextDocument>
#include <QToolTip>
#include <algorithm>

namespace gui {

namespace {
// Words the decoder prints ahead of the mnemonic: LOCK, REP/REPNE, BND, NOTRACK,
// and a segment override no operand used (a branch hint).
bool isPrefixWord(const QString& w) {
	static const QSet<QString> prefixes = {
		QStringLiteral("lock"), QStringLiteral("rep"), QStringLiteral("repne"),
		QStringLiteral("bnd"), QStringLiteral("notrack"),
		QStringLiteral("cs"), QStringLiteral("ds"), QStringLiteral("es"),
		QStringLiteral("fs"), QStringLiteral("gs"), QStringLiteral("ss"),
	};
	return prefixes.contains(w);
}

bool isRegister(const QString& w) {
	static const QSet<QString> regs = {
		// 32-bit GP + segments + eip
		QStringLiteral("eax"), QStringLiteral("ebx"), QStringLiteral("ecx"), QStringLiteral("edx"),
		QStringLiteral("esi"), QStringLiteral("edi"), QStringLiteral("ebp"), QStringLiteral("esp"),
		QStringLiteral("eip"),
		QStringLiteral("cs"), QStringLiteral("ds"), QStringLiteral("ss"), QStringLiteral("es"),
		QStringLiteral("fs"), QStringLiteral("gs"),
		// 16/8-bit forms
		QStringLiteral("ax"), QStringLiteral("bx"), QStringLiteral("cx"), QStringLiteral("dx"),
		QStringLiteral("si"), QStringLiteral("di"), QStringLiteral("bp"), QStringLiteral("sp"),
		QStringLiteral("al"), QStringLiteral("bl"), QStringLiteral("cl"), QStringLiteral("dl"),
		QStringLiteral("ah"), QStringLiteral("bh"), QStringLiteral("ch"), QStringLiteral("dh"),
		QStringLiteral("spl"), QStringLiteral("bpl"), QStringLiteral("sil"), QStringLiteral("dil"),
		// 64-bit
		QStringLiteral("rax"), QStringLiteral("rbx"), QStringLiteral("rcx"), QStringLiteral("rdx"),
		QStringLiteral("rsi"), QStringLiteral("rdi"), QStringLiteral("rbp"), QStringLiteral("rsp"),
		QStringLiteral("rip"), QStringLiteral("st"),
	};
	// R8..R15 at every width (R8, R8D, R8W, R8B), and the MMX / XMM / YMM registers.
	static const QRegularExpression numbered(QStringLiteral("^(r(8|9|1[0-5])[dwb]?|[xy]?mm([0-9]|1[0-5]))$"));
	return regs.contains(w) || numbered.match(w).hasMatch();
}

bool isImmediate(const QString& w) {
	if (w.startsWith(QLatin1String("0x")) || w.startsWith(QLatin1String("-0x")))
		return true;
	bool ok = false;
	w.toLongLong(&ok, 10);
	return ok;
}

bool isWordChar(QChar c) {
	return c.isLetterOrNumber() || c == QLatin1Char('_') || c == QLatin1Char('.');
}

// Horizontal padding the paint path leaves inside a cell, kept here so the
// "does it fit?" test in helpEvent() measures against the same width the text
// is actually drawn into.
constexpr int kCellPadLeft = 8;
constexpr int kCellPadRight = 4;

// Drawn where a cell runs out of room. A real ellipsis, not "...", so it costs
// one character's worth of the column instead of three.
const QString& ellipsis() {
	static const QString kEllipsis = QStringLiteral("\u2026");
	return kEllipsis;
}
} // namespace

DisasmDelegate::DisasmDelegate(QObject* parent)
	: QStyledItemDelegate(parent), theme_(Theme::dark()) {}

void DisasmDelegate::setTheme(const Theme& theme) {
	theme_ = theme;
}

bool DisasmDelegate::isBreakpoint(int row) const {
	return std::find(breakpoints_.begin(), breakpoints_.end(), row) != breakpoints_.end();
}

const DisasmDelegate::Metrics& DisasmDelegate::metrics(const QFont& font) const {
	if (metrics_.ellipsisWidth == 0 || font != metrics_.font) {
		const QFontMetricsF fm(font);
		laidOut_.clear();   // laid out for the old font
		metrics_.font = font;
		metrics_.charWidth = QFontInfo(font).fixedPitch() ? fm.horizontalAdvance(QLatin1Char('0')) : 0;
		metrics_.ascent = fm.ascent();
		metrics_.descent = fm.descent();
		metrics_.ellipsisWidth = fm.horizontalAdvance(ellipsis());
	}
	return metrics_;
}

qreal DisasmDelegate::advance(const QString& text, const QFont& font) const {
	const qreal charWidth = metrics(font).charWidth;
	return charWidth > 0 ? text.size() * charWidth : QFontMetricsF(font).horizontalAdvance(text);
}

void DisasmDelegate::drawLaidOut(QPainter* painter, const QPointF& topLeft, const QString& text) const {
	QStaticText* laidOut = laidOut_.object(text);
	if (!laidOut) {
		laidOut = new QStaticText(text);
		laidOut->setTextFormat(Qt::PlainText);   // never guess at rich text in operands
		laidOut_.insert(text, laidOut);          // cost 1 of 4096: stays valid for this draw
	}
	painter->drawStaticText(topLeft, *laidOut);
}

std::vector<DisasmDelegate::Token> DisasmDelegate::tokenize(const QString& text, bool branch) const {
	std::vector<Token> out;
	bool mnemonicSeen = false;
	const bool jumpContext = branch; // color 0x… as a target after jmp/jcc/call
	bool inComment = false;

	int i = 0;
	while (i < text.size()) {
		const QChar c = text.at(i);

		if (inComment) {
			out.push_back({text.mid(i), theme_.synPunct});
			break;
		}
		if (c == QLatin1Char(';')) {
			inComment = true;
			continue;
		}

		if (isWordChar(c) || (c == QLatin1Char('-') && i + 1 < text.size()
			&& text.at(i + 1) == QLatin1Char('0'))) {
			int start = i;
			if (c == QLatin1Char('-')) ++i;
			while (i < text.size() && isWordChar(text.at(i))) ++i;
			const QString word = text.mid(start, i - start);
			const QString lower = word.toLower();

			QColor color = theme_.text;
			if (!mnemonicSeen) {
				mnemonicSeen = !isPrefixWord(lower);   // prefixes share the mnemonic's color
				color = jumpContext ? theme_.synJump : theme_.synMnemonic;
			}
			else if (isRegister(lower)) color = theme_.synRegister;
			else if (isImmediate(lower)) color = jumpContext ? theme_.synTarget : theme_.synImmediate;
			else if (lower == QLatin1String("dword") || lower == QLatin1String("word")
				|| lower == QLatin1String("qword") || lower == QLatin1String("byte")
				|| lower == QLatin1String("ptr")) color = theme_.textMuted;

			out.push_back({word, color});
			continue;
		}

		// punctuation / whitespace run
		int start = i;
		while (i < text.size() && !isWordChar(text.at(i)) && text.at(i) != QLatin1Char(';')
			&& !(text.at(i) == QLatin1Char('-') && i + 1 < text.size() && text.at(i + 1) == QLatin1Char('0')))
			++i;
		out.push_back({text.mid(start, i - start), theme_.synPunct});
	}
	return out;
}

void DisasmDelegate::paint(QPainter* painter, const QStyleOptionViewItem& option,
                           const QModelIndex& index) const {
	const int row = index.row();
	const int column = index.column();
	const bool isCurrent = row == currentRow_;
	const bool selected = option.state & QStyle::State_Selected;

	// Background (selection, hover, focus) via the style, text by hand. The style is
	// asked only where it draws something: on a plain cell CE_ItemViewItem paints
	// nothing over the viewport's Base, yet through the stylesheet it cost as much
	// as drawing the text. At a fractional scale factor (125%) Qt repaints every
	// visible row on each scroll step, so per-cell cost is what scrolling feels.
	if (option.state & (QStyle::State_Selected | QStyle::State_MouseOver | QStyle::State_HasFocus)) {
		QStyleOptionViewItem opt = option;
		initStyleOption(&opt, index);
		opt.text.clear();
		const QWidget* widget = option.widget;
		QStyle* style = widget ? widget->style() : QApplication::style();
		style->drawControl(QStyle::CE_ItemViewItem, &opt, painter, widget);
	}

	// Execution band: painted over the style's background so it survives whether
	// or not the row is also selected.
	if (isCurrent && !selected)
		painter->fillRect(option.rect, theme_.accentBg);

	// No FontRole, so the option's font is the cell's font.
	const QFont& font = option.font;
	const QString text = column == DisassemblyPane::ColGutter
		? QString() : index.data(Qt::DisplayRole).toString();
	if (column == DisassemblyPane::ColNotes && text.isEmpty()) return;   // most rows

	painter->save();
	painter->setRenderHint(QPainter::TextAntialiasing, true);
	painter->setRenderHint(QPainter::Antialiasing, true);
	painter->setFont(font);

	if (column == DisassemblyPane::ColGutter) {
		if (isCurrent) {
			// 2px rule at the left edge + a small triangle: the rule is what the
			// eye catches while scrolling, the triangle is what confirms it.
			painter->fillRect(QRect(option.rect.left(), option.rect.top(), 2, option.rect.height()),
			                  theme_.accent);
			const QPointF c = QPointF(option.rect.center()) + QPointF(1.5, 0.5);
			const QPolygonF tri({QPointF(c.x() - 3, c.y() - 4),
			                     QPointF(c.x() + 4, c.y()),
			                     QPointF(c.x() - 3, c.y() + 4)});
			painter->setBrush(theme_.accent);
			painter->setPen(Qt::NoPen);
			painter->drawPolygon(tri);
		}
		else if (isBreakpoint(row)) {
			painter->setBrush(theme_.breakpoint);
			painter->setPen(Qt::NoPen);
			painter->drawEllipse(QPointF(option.rect.center()) + QPointF(0.5, 0.5), 3.5, 3.5);
		}
		painter->restore();
		return;
	}

	const QRect r = option.rect.adjusted(kCellPadLeft, 0, -kCellPadRight, 0);

	if (column == DisassemblyPane::ColAddress || column == DisassemblyPane::ColBytes) {
		const QColor base = column == DisassemblyPane::ColAddress ? theme_.textDim : theme_.textFaint;
		painter->setPen(selected || isCurrent ? theme_.accentText : base);
		// Elide rather than let drawText clip at the rect edge: a half-drawn hex
		// digit reads as data, an ellipsis reads as "there is more here" — and
		// helpEvent() then offers the rest on hover. Only when it does not fit:
		// elidedText lays the string out, the same work drawing it does.
		if (advance(text, font) <= r.width()) {
			const Metrics& m = metrics(font);
			drawLaidOut(painter, QPointF(r.left(), r.top() + (r.height() - m.ascent - m.descent) / 2.0), text);
		}
		else {
			painter->drawText(r, Qt::AlignLeft | Qt::AlignVCenter,
			                  QFontMetrics(font).elidedText(text, Qt::ElideRight, r.width()));
		}
	}
	else if (column == DisassemblyPane::ColNotes) {
		painter->setPen(selected || isCurrent ? theme_.accent : theme_.textGhost);
		const QRect notesRect = option.rect.adjusted(0, 0, -12, 0);
		// Right-aligned, so the front of the name is what has to go.
		painter->drawText(notesRect, Qt::AlignRight | Qt::AlignVCenter,
		                  advance(text, font) <= notesRect.width()
		                      ? text : QFontMetrics(font).elidedText(text, Qt::ElideLeft, notesRect.width()));
	}
	else {
		// Tokens are drawn one at a time, so the pen advances by hand. Keep the
		// advance in qreal and draw on a baseline: rounding each token to whole
		// pixels (QFontMetrics/QRect) accumulates across a line and shows up as
		// uneven letter spacing.
		const Metrics& m = metrics(font);
		const qreal baseline = r.top() + (r.height() + m.ascent - m.descent) / 2.0;
		painter->setClipRect(r);

		// Elide by hand: QFontMetrics::elidedText works on a whole string, and this
		// column is painted token by token so each can carry its own color. Reserve
		// the ellipsis's width up front so it lands inside the cell rather than
		// being the thing that gets clipped.
		const bool overflows = advance(text, font) > r.width();
		const qreal limit = overflows ? r.right() - m.ellipsisWidth : static_cast<qreal>(r.right());
		qreal x = r.left();
		const bool branch = index.data(DisassemblyPane::FlowRole).toInt()
			!= static_cast<int>(voidwalk::Instruction::Flow::None);
		for (const Token& tok : tokenize(text, branch)) {
			if (x >= limit) break;
			QString piece = tok.text;
			qreal width = advance(piece, font);
			if (x + width > limit) {
				// Trim this token to whole characters instead of drawing half of one.
				int fits = 0;
				qreal used = 0;
				while (fits < piece.size()) {
					const qreal charWidth = advance(QString(piece.at(fits)), font);
					if (x + used + charWidth > limit) break;
					used += charWidth;
					++fits;
				}
				piece.truncate(fits);
				width = used;
			}
			// A run of spaces (the mnemonic's padding) draws nothing: just move the pen.
			const bool blank = std::all_of(piece.begin(), piece.end(), [](QChar c) { return c.isSpace(); });
			if (!blank) {
				// On the current row every token flattens to bright text: the band
				// already carries the emphasis, and keeping the syntax colors on top
				// of accentBg turned the one row you care about into the noisiest.
				painter->setPen(selected || isCurrent ? theme_.textBright : tok.color);
				drawLaidOut(painter, QPointF(x, baseline - m.ascent), piece);
			}
			x += width;
			if (piece.size() != tok.text.size()) break; // this token was the cut point
		}
		if (overflows) {
			painter->setPen(selected || isCurrent ? theme_.textBright : theme_.synPunct);
			painter->drawText(QPointF(x, baseline), ellipsis());
		}
	}
	painter->restore();
}

bool DisasmDelegate::helpEvent(QHelpEvent* event, QAbstractItemView* view,
                               const QStyleOptionViewItem& option, const QModelIndex& index) {
	if (!event || event->type() != QEvent::ToolTip || !index.isValid()
		|| index.column() == DisassemblyPane::ColGutter)
		return QStyledItemDelegate::helpEvent(event, view, option, index);

	const QString text = index.data(Qt::ToolTipRole).toString();
	// Same padding the paint path uses, so "did it fit" here means the same thing
	// as "did it fit" there.
	const int available = option.rect.width()
		- (index.column() == DisassemblyPane::ColNotes ? 12 : kCellPadLeft + kCellPadRight);
	const QFontMetrics fm(option.font);
	if (!text.isEmpty() && fm.horizontalAdvance(text) > available) {
		QToolTip::showText(event->globalPos(), Qt::convertFromPlainText(text), view);
		return true;
	}
	// It fits, so there is nothing a tooltip could add. Consume the event rather
	// than falling through, which would show the full text on every hover.
	QToolTip::hideText();
	return true;
}

} // namespace gui
