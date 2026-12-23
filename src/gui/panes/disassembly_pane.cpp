#include "gui/panes/disassembly_pane.hpp"

#include "gui/panes/column_fit.hpp"
#include "gui/panes/disasm_delegate.hpp"
#include "gui/plain_text.hpp"
#include "gui/symbols.hpp"

#include <QAbstractItemView>
#include <QEvent>
#include <QFontMetrics>
#include <QHeaderView>
#include <QLabel>
#include <QMouseEvent>
#include <QScrollBar>
#include <QTableView>
#include <QVBoxLayout>

#include <algorithm>
#include <climits>

namespace gui {

namespace {
// 25px at a 13px mono is a 1.9 line-height: enough that a wall of instructions
// has horizontal air, tight enough that a screen still holds ~28 rows. The old
// 24px with an unhinted 13px font left descenders touching the next row's caps.
constexpr int kRowHeight = 25;
// A view's height is an int of pixels; past this many rows it overflows and nothing paints.
constexpr std::size_t kMaxViewRows = (INT_MAX - (1 << 20)) / kRowHeight;
constexpr int kGutterWidth = 26;
constexpr int kNotesWidth = 150;
// Floor for a column the user drags. Low enough that the gutter (26px, and not
// draggable anyway) is not forced wider, high enough that a collapsed column
// still leaves a grab handle you can find.
constexpr int kMinSectionWidth = 26;
// Back steps kept; the oldest go first.
constexpr std::size_t kMaxHistory = 256;

} // namespace

// ---------------------------------------------------------------------------
// DisasmModel
// ---------------------------------------------------------------------------

void DisasmModel::resetRows() {
	beginResetModel();
	rows_ = 0;
	endResetModel();
}

void DisasmModel::syncTo(int n) {
	if (n < 0) n = 0;
	if (n == rows_) return;
	if (n > rows_) {
		beginInsertRows({}, rows_, n - 1);
		rows_ = n;
		endInsertRows();
	} else {
		beginRemoveRows({}, n, rows_ - 1);
		rows_ = n;
		endRemoveRows();
	}
}

void DisasmModel::clearEdits() {
	if (edits_.empty()) return;
	edits_.clear();
	emit editsChanged();
	// Repaint the Instruction column so any override text reverts to the decode.
	if (rows_ > 0)
		emit dataChanged(index(0, DisassemblyPane::ColInstruction),
		                 index(rows_ - 1, DisassemblyPane::ColInstruction),
		                 {Qt::DisplayRole, Qt::EditRole});
}

int DisasmModel::rowCount(const QModelIndex& parent) const {
	return parent.isValid() ? 0 : rows_;
}

int DisasmModel::columnCount(const QModelIndex& parent) const {
	return parent.isValid() ? 0 : DisassemblyPane::ColCount;
}

QString DisasmModel::noteFor(int i) const {
	if (!session_) return {};
	const auto idx = static_cast<std::size_t>(i);
	const uint64_t target = session_->rowTarget(idx);
	if (target == 0) return {};   // not a branch, or an indirect one

	switch (session_->rowFlow(idx)) {
	case Instruction::Flow::Call:
		return QString::fromStdString(functionName(target, session_->entryPoint()));
	case Instruction::Flow::Jump:
	case Instruction::Flow::CondJump:
		// Direction is a fact; calling every backward jump a loop would be a guess.
		return target < session_->rowVaddr(idx) ? tr("backward") : QString();
	default:
		return {};
	}
}

QVariant DisasmModel::data(const QModelIndex& index, int role) const {
	if (!session_ || !index.isValid()) return {};
	if (role == DisassemblyPane::FlowRole)
		return static_cast<int>(session_->rowFlow(static_cast<std::size_t>(index.row())));
	// ToolTipRole answers with the same string as DisplayRole: the delegate asks
	// for it only when it had to clip the cell, so the tooltip is the unclipped
	// text and nothing more.
	if (role != Qt::DisplayRole && role != Qt::EditRole && role != Qt::ToolTipRole) return {};

	const auto row = static_cast<std::size_t>(index.row());
	// Never read past what the view has been told about, nor past the live rows.
	// Each row*() call reads through to the core for this one row only.
	if (index.row() >= rows_ || row >= session_->rowCount()) return {};

	try {
	switch (index.column()) {
	case DisassemblyPane::ColGutter:
		return {}; // delegate paints the marker; no text
	case DisassemblyPane::ColAddress:
		return QStringLiteral("0x%1").arg(session_->rowVaddr(row), 8, 16, QLatin1Char('0'));
	case DisassemblyPane::ColBytes:
		return QString::fromStdString(session_->rowBytes(row));
	case DisassemblyPane::ColInstruction:
		for (const auto& e : edits_)
			if (e.first == row) return QString::fromStdString(e.second);
		return QString::fromStdString(session_->rowText(row));
	case DisassemblyPane::ColNotes:
		return noteFor(index.row());
	}
	}
	catch (const voidwalk::FileChanged&) {
		session_->readFailed();
	}
	return {};
}

QVariant DisasmModel::headerData(int section, Qt::Orientation orientation, int role) const {
	if (role != Qt::DisplayRole || orientation != Qt::Horizontal) return {};
	switch (section) {
	// The gutter header stays blank: a caption over a 26px marker column would be
	// noise, and the column's meaning is obvious the moment a marker appears.
	case DisassemblyPane::ColGutter:      return QString();
	case DisassemblyPane::ColAddress:     return tr("ADDRESS");
	case DisassemblyPane::ColBytes:       return tr("BYTES");
	case DisassemblyPane::ColInstruction: return tr("INSTRUCTION");
	case DisassemblyPane::ColNotes:       return tr("NOTES");
	}
	return {};
}

Qt::ItemFlags DisasmModel::flags(const QModelIndex& index) const {
	Qt::ItemFlags f = Qt::ItemIsEnabled | Qt::ItemIsSelectable;
	// Only the Instruction column is editable; the rest are read-only.
	if (index.isValid() && index.column() == DisassemblyPane::ColInstruction)
		f |= Qt::ItemIsEditable;
	return f;
}

bool DisasmModel::setData(const QModelIndex& index, const QVariant& value, int role) {
	if (!index.isValid() || role != Qt::EditRole
		|| index.column() != DisassemblyPane::ColInstruction)
		return false;

	const auto row = static_cast<std::size_t>(index.row());
	const std::string text = value.toString().toStdString();
	// Closing an editor commits it, changed or not: only a change is an edit, and
	// typing the original back removes one.
	if (value.toString() == data(index, Qt::EditRole).toString()) return false;
	const bool original = session_ && text == session_->rowText(row);
	std::erase_if(edits_, [row](const auto& e) { return e.first == row; });
	if (!original) edits_.emplace_back(row, text);

	emit dataChanged(index, index, {Qt::DisplayRole, Qt::EditRole});
	emit editsChanged();
	return true;
}

// ---------------------------------------------------------------------------
// DisassemblyPane
// ---------------------------------------------------------------------------

DisassemblyPane::DisassemblyPane(QWidget* parent)
	: QWidget(parent) {
	auto* layout = new QVBoxLayout(this);
	layout->setContentsMargins(0, 0, 0, 0);
	layout->setSpacing(0);

	banner_ = new QLabel(this);
	banner_->setObjectName(QStringLiteral("disasmBanner"));
	banner_->setTextFormat(Qt::PlainText);   // the note can quote the file
	banner_->setWordWrap(true);
	banner_->setStyleSheet(QStringLiteral("color: palette(mid); padding: 8px 12px;"));
	banner_->setVisible(false);
	layout->addWidget(banner_);

	model_ = new DisasmModel(this);

	view_ = new QTableView(this);
	view_->setModel(model_);
	view_->setFont(monoFont());
	view_->setSelectionBehavior(QAbstractItemView::SelectRows);
	view_->setSelectionMode(QAbstractItemView::SingleSelection);
	// Only the Instruction column is editable (enforced by the model's flags()).
	// Not SelectedClicked: a second click on a row must not open an editor that
	// swallows the next keys.
	view_->setEditTriggers(QAbstractItemView::DoubleClicked | QAbstractItemView::EditKeyPressed);
	view_->verticalHeader()->setVisible(false);
	view_->verticalHeader()->setDefaultSectionSize(kRowHeight);
	view_->verticalHeader()->setSectionResizeMode(QHeaderView::Fixed);
	view_->setShowGrid(false);
	view_->setFrameShape(QFrame::NoFrame);
	view_->setAlternatingRowColors(false); // flat rows; the delegate carries the color
	view_->setWordWrap(false);
	view_->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
	view_->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);

	QHeaderView* head = view_->horizontalHeader();
	head->setHighlightSections(false);
	// NOTE: no ResizeToContents anywhere. On a virtualized view it would measure
	// every row (O(n)) and bring the freeze straight back. Widths start from the
	// mono font's metrics, every column is draggable from there, and INSTRUCTION
	// absorbs the slack until the user sizes it by hand (see column_fit.h). Below
	// the minimum the view scrolls horizontally instead of clipping, so a narrow
	// window costs a scrollbar rather than the operands.
	const QFontMetrics fm(monoFont());
	installColumnFit(view_, ColInstruction,
	                 fm.horizontalAdvance(QStringLiteral("mov    eax, 0x00000000")) + kCellPadding,
	                 kMinSectionWidth);
	// The gutter is the one exception: 26px of marker strip with nothing in it to
	// widen, so it stays fixed and keeps its handle out of the way.
	head->setSectionResizeMode(ColGutter, QHeaderView::Fixed);
	view_->setColumnWidth(ColGutter, kGutterWidth);
	view_->setColumnWidth(ColAddress, fm.horizontalAdvance(QStringLiteral("0x00000000")) + kCellPadding);   // until a file says
	// Seven bytes, not six: a RIP-relative LEA — the single most common shape in
	// 64-bit code — encodes to exactly seven, and at six every one of those rows
	// opened with an ellipsis.
	view_->setColumnWidth(ColBytes,
	                      fm.horizontalAdvance(QStringLiteral("00 00 00 00 00 00 00")) + kCellPadding);
	view_->setColumnWidth(ColNotes, kNotesWidth);

	delegate_ = new DisasmDelegate(view_);
	view_->setItemDelegate(delegate_);
	layout->addWidget(view_);

	// Mouse events land on the viewport, not the view.
	view_->viewport()->installEventFilter(this);

	// The model owns the edit set (setData is the only place edits arrive); bubble
	// its change signal up so MainWindow's Recompile action tracks it as before.
	connect(model_, &DisasmModel::editsChanged, this, &DisassemblyPane::editsChanged);
}

void DisassemblyPane::setSession(Session* s) {
	session_ = s;
	model_->setSession(s);
}

void DisassemblyPane::setTheme(const Theme& theme) {
	delegate_->setTheme(theme);
	view_->viewport()->update();
}

void DisassemblyPane::refresh() {
	if (!session_ || !session_->loaded()) {
		banner_->setVisible(false);
		model_->resetRows();
		clearHistory();
		lastGen_ = session_ ? session_->decodeGeneration() : 0;
		return;
	}

	// Only once the worker has finished: decodedForReal() is briefly false at the
	// start of every decode, and the note is not readable before that.
	QString note;
	if (!session_->isDecoding()) {
		const QString why = QString::fromStdString(session_->decodeNote());
		if (session_->decodedForReal()) {
			if (!why.isEmpty()) note = tr("Decode stopped: %1").arg(why);
		}
		else if (session_->stubDecoder()) {
			note = tr("%1 decoding is not implemented — showing raw bytes.")
				.arg(QString::fromStdString(session_->architecture()));
		}
		else {
			note = why.isEmpty() ? tr("No instructions could be decoded — showing raw bytes.") : why;
		}
	}
	if (session_->rowCount() > kMaxViewRows)
		note += (note.isEmpty() ? QString() : QStringLiteral(" "))
			+ tr("Listing cut at %1 rows: the view cannot hold more.").arg(kMaxViewRows);
	banner_->setText(visibleText(note));
	banner_->setVisible(!note.isEmpty());

	// A new binary since the last poll: the rows are entirely different content, so
	// reset the model rather than diff counts against the previous binary's rows.
	const uint64_t gen = session_->decodeGeneration();
	if (gen != lastGen_) {
		model_->resetRows();
		clearHistory();   // its rows were the previous binary's
		fitAddressColumn();
		lastGen_ = gen;
	}
	// Append-only growth: the view keeps the rows it has and ingests just the tail.
	model_->syncTo(static_cast<int>(std::min(session_->rowCount(), kMaxViewRows)));
}

void DisassemblyPane::fitAddressColumn() {
	// 8 digits at least; a 64-bit image base makes them 9 and up.
	uint64_t top = 0;
	for (const SectionInfo& s : session_->sections())
		if (s.kind == SectionKind::Text) top = std::max(top, s.vaddr + s.size);
	const qsizetype digits = std::max<qsizetype>(8, QString::number(top, 16).size());
	view_->setColumnWidth(ColAddress, QFontMetrics(monoFont()).horizontalAdvance(
		QStringLiteral("0x") + QString(digits, QLatin1Char('0'))) + kCellPadding);
}

bool DisassemblyPane::navigateTo(uint64_t vaddr) {
	if (!session_ || model_->rowCount() == 0) return false;
	const std::size_t at = rowIndexFor(vaddr);
	if (!session_->rowContains(at, vaddr)) return false;
	jumpTo(static_cast<int>(at), here());
	return true;
}

void DisassemblyPane::commitEditor() {
	view_->setFocus(Qt::OtherFocusReason);   // the editor commits when it loses focus
}

std::size_t DisassemblyPane::rowIndexFor(uint64_t vaddr) const {
	// Only rows the view knows about (rowCount) are navigable; row vaddrs are read
	// through to the core.
	const std::size_t shown = static_cast<std::size_t>(model_->rowCount());
	auto at = [this](std::size_t i) { return session_->rowVaddr(i); };
	// First index in [lo, hi) where `pred` turns false; pred must be true-then-false.
	auto split = [](std::size_t lo, std::size_t hi, auto pred) {
		while (lo < hi) {
			const std::size_t mid = lo + (hi - lo) / 2;
			if (pred(mid)) lo = mid + 1; else hi = mid;
		}
		return lo;
	};

	// The rows are one ascending run per .text section, in section-table order, and
	// each run's rows all start inside that section. So each run's end is a binary
	// search, and so is its last row <= vaddr; the best of those is the target.
	std::size_t best = 0, start = 0;
	uint64_t bestVaddr = 0;
	for (const SectionInfo& s : session_->sections()) {
		if (s.kind != SectionKind::Text || start >= shown) continue;
		const std::size_t end = split(start, shown, [&](std::size_t i) {
			return at(i) >= s.vaddr && at(i) - s.vaddr < s.size;
		});
		const std::size_t k = split(start, end, [&](std::size_t i) { return at(i) <= vaddr; });
		if (k > start && at(k - 1) >= bestVaddr) { best = k - 1; bestVaddr = at(best); }
		start = end;
	}
	return best;
}

void DisassemblyPane::showRow(int row) {
	view_->selectRow(row);
	view_->scrollTo(model_->index(row, ColInstruction), QAbstractItemView::PositionAtCenter);
	view_->setFocus(Qt::OtherFocusReason);
}

void DisassemblyPane::jumpTo(int row, Location from) {
	// Going nowhere new (a goto to the selected row, a jump to itself) is no step.
	if (from.row != row) {
		back_.push_back(from);
		if (back_.size() > kMaxHistory) back_.erase(back_.begin());
		forward_.clear();
		emit historyChanged();
	}
	showRow(row);
}

DisassemblyPane::Location DisassemblyPane::here() const {
	const QModelIndexList selected = view_->selectionModel()->selectedRows();
	return {selected.isEmpty() ? -1 : selected.first().row(), view_->verticalScrollBar()->value()};
}

void DisassemblyPane::restore(const Location& at) {
	if (at.row >= 0 && at.row < model_->rowCount()) view_->selectRow(at.row);
	else view_->clearSelection();
	// After selectRow(), which scrolls the row into view on its own.
	view_->verticalScrollBar()->setValue(at.scroll);
	view_->setFocus(Qt::OtherFocusReason);
}

void DisassemblyPane::goBack() {
	if (back_.empty()) return;
	forward_.push_back(here());
	restore(back_.back());
	back_.pop_back();
	emit historyChanged();
}

void DisassemblyPane::goForward() {
	if (forward_.empty()) return;
	back_.push_back(here());
	restore(forward_.back());
	forward_.pop_back();
	emit historyChanged();
}

void DisassemblyPane::clearHistory() {
	if (back_.empty() && forward_.empty()) return;
	back_.clear();
	forward_.clear();
	emit historyChanged();
}

bool DisassemblyPane::followBranch(int row) {
	if (!session_ || row < 0 || row >= model_->rowCount()) return false;
	const auto i = static_cast<std::size_t>(row);
	const uint64_t target = session_->rowTarget(i);
	if (target == 0) return false;   // not a branch, or an indirect one

	// Exact hits only: the nearest row below the target would be the wrong
	// instruction, and a PLT stub (or any section the sweep skipped) has no row.
	const std::size_t at = rowIndexFor(target);
	const bool found = session_->rowVaddr(at) == target;
	// Back comes home to the branch itself, which the swallowed click never selected.
	if (found) jumpTo(static_cast<int>(at), {row, view_->verticalScrollBar()->value()});
	emit branchFollowed(target, session_->rowFlow(i) == Instruction::Flow::Call, found);
	return true;
}

bool DisassemblyPane::eventFilter(QObject* watched, QEvent* event) {
	if (watched != view_->viewport()) return QWidget::eventFilter(watched, event);

	switch (event->type()) {
	case QEvent::MouseButtonPress:
	case QEvent::MouseButtonDblClick: {
		const auto* mouse = static_cast<QMouseEvent*>(event);
		if (mouse->button() != Qt::LeftButton || !(mouse->modifiers() & Qt::ControlModifier)) break;
		// A double-click's second press lands on whatever row the first one scrolled
		// under the cursor, so it neither follows nor edits.
		if (event->type() == QEvent::MouseButtonDblClick
			|| followBranch(view_->indexAt(mouse->position().toPoint()).row())) {
			swallowClick_ = true;
			return true;
		}
		break;
	}
	// The rest of a followed click. The view never saw its press, and a drag or
	// release handled now would select, or start editing, the row now under the cursor.
	case QEvent::MouseMove:
		if (swallowClick_ && (static_cast<QMouseEvent*>(event)->buttons() & Qt::LeftButton)) return true;
		break;
	case QEvent::MouseButtonRelease:
		if (swallowClick_ && static_cast<QMouseEvent*>(event)->button() == Qt::LeftButton) {
			swallowClick_ = false;
			return true;
		}
		break;
	default:
		break;
	}
	return QWidget::eventFilter(watched, event);
}

} // namespace gui
