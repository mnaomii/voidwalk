#pragma once
#include "gui/session.hpp"
#include "gui/theme/theme.hpp"

#include <QAbstractTableModel>
#include <QWidget>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

class QTableView;
class QLabel;

namespace gui {

class DisasmDelegate;

// Virtualizing model over Session's rows (read through Session::row*()). A QTableView only asks it for
// the cells that are actually on screen, so the disassembly can be millions of
// rows and still paint (and grow) instantly — unlike the old QTableWidget, which
// materialised one heap item per cell whether visible or not and froze the UI on
// a large binary. During a decode the row set only ever grows, so the poll loop
// tells the model the new count via syncTo() and the view ingests just the tail.
//
// Columns match DisassemblyPane::Column (the delegate keys off those names).
class DisasmModel : public QAbstractTableModel {
	Q_OBJECT
public:
	explicit DisasmModel(QObject* parent = nullptr) : QAbstractTableModel(parent) {}

	void setSession(Session* s) { session_ = s; }

	// Grow (or, rarely, shrink) the visible row count to n, wrapped in the
	// begin/end signals the view needs. Append-only during a decode: a shown row's
	// content never changes, so this is all the view has to hear about.
	void syncTo(int n);
	// Full reset — the backing rows are now a different binary's, so drop the lot.
	void resetRows();

	// Edits typed into the Instruction column, as row index -> new text. Kept here
	// (not in Session) because setData() is the only place they arrive, and data()
	// has to hand the edited text back so the change stays on screen.
	std::vector<std::pair<std::size_t, std::string>> pendingEdits() const { return edits_; }
	bool hasEdits() const { return !edits_.empty(); }
	void clearEdits();

	int rowCount(const QModelIndex& parent = {}) const override;
	int columnCount(const QModelIndex& parent = {}) const override;
	QVariant data(const QModelIndex& index, int role) const override;
	QVariant headerData(int section, Qt::Orientation orientation, int role) const override;
	Qt::ItemFlags flags(const QModelIndex& index) const override;
	bool setData(const QModelIndex& index, const QVariant& value, int role) override;
	// No type-to-search: it runs data() on every row from the current one down, which
	// on a big binary re-decodes millions of instructions on one key press.
	QModelIndexList match(const QModelIndex&, int, const QVariant&, int, Qt::MatchFlags) const override { return {}; }

signals:
	void editsChanged();

private:
	// The NOTES text for row i: the callee's name for a direct call, "backward" for
	// a jump that goes back, "" when there is nothing worth saying. Never invents facts.
	QString noteFor(int row) const;

	Session* session_ = nullptr;
	int rows_ = 0; // rows the view has been told about (<= session rows)
	std::vector<std::pair<std::size_t, std::string>> edits_;
};

// Disassembly view: one row per instruction, columns
//   [gutter] | ADDRESS | BYTES | INSTRUCTION | NOTES
//
// A QTableView + DisasmModel (virtualized) so a large binary neither freezes the
// UI nor blocks the progressive fill while the background decode runs. The gutter
// is a fixed 26px column carrying the execution marker and future breakpoint
// dots. NOTES is derived, right-aligned and ghosted. INSTRUCTION is editable and
// MainWindow's Recompile action feeds pendingEdits() to Session::applyPatches()
// (assembler backend is a stub, so edits stay pending).
//
// A banner explains the raw-bytes fallback when the arch decoder is unimplemented
// (Session::decodedForReal()/decodeNote()). Painting goes through DisasmDelegate
// for per-token syntax coloring.
//
// Ctrl+click on a direct call or jump goes to its target's row (branchFollowed()).
// Every jump, that and navigateTo(), is recorded so goBack()/goForward() can walk
// it like a browser's history.
class DisassemblyPane : public QWidget {
	Q_OBJECT
public:
	// Column order, shared with DisasmDelegate and DisasmModel.
	enum Column { ColGutter = 0, ColAddress, ColBytes, ColInstruction, ColNotes, ColCount };
	// The row's Instruction::Flow as an int, for the delegate to color branches by.
	static constexpr int FlowRole = Qt::UserRole;

	explicit DisassemblyPane(QWidget* parent = nullptr);

	void setSession(Session* s);
	void setTheme(const Theme& theme); // forwards to the delegate, repaints

	// Row index -> new instruction text, for every row edited since the last
	// clearPendingEdits(). Index is into Session's rows (Session::rowCount()).
	std::vector<std::pair<std::size_t, std::string>> pendingEdits() const { return model_->pendingEdits(); }
	bool hasPendingEdits() const { return model_->hasEdits(); }
	void clearPendingEdits() { model_->clearEdits(); }
	// Closes an open cell editor, keeping what was typed in it.
	void commitEditor();

	bool canGoBack() const { return !back_.empty(); }
	bool canGoForward() const { return !forward_.empty(); }

public slots:
	void refresh();
	// Scrolls to (and selects) the row at `vaddr` or holding it. False, with nothing
	// moved, when no decoded row does.
	// Wired to SymbolsPane::navigateRequested and the toolbar's address field.
	bool navigateTo(uint64_t vaddr);
	// Back to where the view was before the last jump, selection and scroll both;
	// goForward() undoes it. No-ops at either end of the history.
	void goBack();
	void goForward();

signals:
	void editsChanged();
	// canGoBack() / canGoForward() may have changed.
	void historyChanged();
	// A Ctrl+click followed a direct branch to `target`; `call` says it was a call,
	// so `target` starts a function. `found` is false when no decoded row starts
	// there (a PLT stub, code the sweep skipped), and then the selection did not move.
	void branchFollowed(uint64_t target, bool call, bool found);

protected:
	// Ctrl+click on the view's viewport, taken before the view sees it.
	bool eventFilter(QObject* watched, QEvent* event) override;

private:
	// One history entry: the selected row (-1 for none) and the scroll offset.
	struct Location {
		int row = -1;
		int scroll = 0;
	};

	// Last row the view knows about whose vaddr <= `vaddr`; 0 when there is none.
	std::size_t rowIndexFor(uint64_t vaddr) const;
	void showRow(int row);   // select, centre, focus
	void fitAddressColumn(); // to the highest code address of the loaded file
	// Records `from` in the history, then showRow(row).
	void jumpTo(int row, Location from);
	Location here() const;
	void restore(const Location& at);
	void clearHistory();
	// Follows `row` when it is a direct call or jump. False otherwise, for the view
	// to handle.
	bool followBranch(int row);

	Session* session_ = nullptr;
	QTableView* view_ = nullptr;
	DisasmModel* model_ = nullptr;
	QLabel* banner_ = nullptr;
	DisasmDelegate* delegate_ = nullptr;
	uint64_t lastGen_ = 0; // Session::decodeGeneration() at the last refresh()
	bool swallowClick_ = false; // the press followed a branch: its drag/release are ours too
	std::vector<Location> back_, forward_;   // newest last; reset with the rows
};

} // namespace gui

