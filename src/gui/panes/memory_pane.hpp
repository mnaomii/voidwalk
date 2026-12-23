#pragma once
#include "gui/session.hpp"

#include <QAbstractListModel>
#include <QWidget>
#include <cstdint>

class QTableView;
class QLineEdit;
class QComboBox;

namespace gui {

// One row per 16 bytes of the loaded file, formatted only when the view asks for
// it - so the whole file is browsable for the cost of the rows on screen.
class HexModel : public QAbstractListModel {
public:
	using QAbstractListModel::QAbstractListModel;

	// Characters in one formatted row: "OFFSET  16 hex bytes  |ascii|" (8 + 2 + 48 + 3 + 16 + 1).
	static constexpr int kRowChars = 78;

	void setSession(Session* s) { session_ = s; }
	void reload();   // re-reads the file size; call when the binary changes

	// A view's height is an int of pixels, which a file past a couple of GB overflows
	// (every row then stops painting). So the model is a window of at most this many
	// rows; showFileRow() moves it.
	void setMaxRows(int rows) { maxRows_ = rows; }
	// Model row holding the file's 16-byte row `fileRow`, moving the window to it first.
	int showFileRow(std::uint64_t fileRow);

	int rowCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : rows_; }
	QVariant data(const QModelIndex& index, int role) const override;
	// No type-to-search, which would format every row of the file (see DisasmModel).
	QModelIndexList match(const QModelIndex&, int, const QVariant&, int, Qt::MatchFlags) const override { return {}; }

private:
	void setWindow(std::uint64_t first);

	Session* session_ = nullptr;
	std::uint64_t first_ = 0;   // the file row model row 0 shows
	int maxRows_ = 1 << 24;
	int rows_ = 0;
};

// Hex-dump view of the loaded file. Reads raw bytes via Session::bytes(); the
// addresses shown are *file offsets* (the memory pane hexdumps AddressSpace
// directly), which differ from the disassembly pane's virtual addresses — same
// known inconsistency as the TUI, rational until a debugger provides a loaded
// image. A "Go to" box seeks to an offset; each row is 16 bytes with an ASCII
// gutter, and a "Section" dropdown jumps to any section the core registered.
class MemoryPane : public QWidget {
	Q_OBJECT
public:
	explicit MemoryPane(QWidget* parent = nullptr);

	// Borrows `s`; the caller keeps ownership and must outlive this pane.
	void setSession(Session* s) { session_ = s; model_->setSession(s); }

	// Scrolls so the row holding `offset` is at the top, and selects it.
	// False, saying why through message(), when the offset is past the end of the file.
	bool gotoOffset(std::uint64_t offset);

signals:
	// Something the status bar should say.
	void message(const QString& text);

public slots:
	// Rebuilds the rows and the section dropdown when a new decode has started
	// (a re-open, even of the same path); otherwise does nothing - the view pulls
	// its rows on its own. Called from MainWindow::refreshAll().
	void refresh();

private:
	void populateSections();          // rebuild the dropdown from session sections

	Session* session_ = nullptr;
	HexModel* model_ = nullptr;
	QTableView* view_ = nullptr;
	QLineEdit* gotoBox_ = nullptr;
	QComboBox* sectionBox_ = nullptr;
	std::uint64_t lastGen_ = ~0ull;   // Session::decodeGeneration() the rows belong to
};

} // namespace gui
