#pragma once
#include "gui/session.hpp"
#include "gui/symbols.hpp"
#include "gui/theme/theme.hpp"

#include <QAbstractItemModel>
#include <QWidget>
#include <cstdint>
#include <vector>

class QAction;
class QLabel;
class QLineEdit;
class QTimer;
class QTreeView;

namespace gui {

// The sidebar's rows: one top-level row per non-empty group, its matches under it.
// A model rather than a QTreeWidget: an item object per symbol made every keystroke
// in the filter rebuild tens of thousands of them.
class SymbolsModel : public QAbstractItemModel {
public:
	using QAbstractItemModel::QAbstractItemModel;

	static constexpr int AddrRole = Qt::UserRole + 1;
	static constexpr int StringRole = Qt::UserRole + 2;   // true: AddrRole is a file offset

	// Replaces the rows with the symbols of `list` whose name contains `needle`.
	// `scanning` shows a single "Scanning…" row instead. `list` is borrowed until the
	// next call.
	void show(const SymbolList& list, const QString& needle, bool scanning, const Theme& theme);
	int matches() const { return matches_; }

	QModelIndex index(int row, int column, const QModelIndex& parent = {}) const override;
	QModelIndex parent(const QModelIndex& index) const override;
	int rowCount(const QModelIndex& parent = {}) const override;
	int columnCount(const QModelIndex& = {}) const override { return 2; }
	QVariant data(const QModelIndex& index, int role) const override;
	QVariant headerData(int section, Qt::Orientation orientation, int role) const override;
	Qt::ItemFlags flags(const QModelIndex& index) const override;

private:
	struct Group {
		QString title;
		QColor color;
		bool cut = false;                        // the list was capped
		std::vector<const SymbolInfo*> rows;
	};
	std::vector<Group> groups_;
	Theme theme_ = Theme::dark();
	bool scanning_ = false;
	int matches_ = 0;
};

// Symbol sidebar: FUNCTIONS / IMPORTS / STRINGS, each a collapsible group with
// name on the left and address (or module) on the right. Selecting a function
// emits navigateRequested(vaddr), which MainWindow forwards to the disassembly
// pane; selecting a string emits memoryRequested(fileOffset) for the memory pane.
// That is why the toolbar's field can shrink to raw addresses only — symbol
// lookup lives here, in the filter box, instead of behind a dialog.
//
// Contents come from collectSymbols() (model/symbols.h), so the pane needs no
// core API of its own and empty groups simply don't render. A group whose list was
// capped shows its count with a "+".
//
// The scan runs synchronously on the UI thread: it is one walk of the rows and a
// capped read of the data sections. refresh() is called from MainWindow::refreshAll()
// on the decode's final tick.
class SymbolsPane : public QWidget {
	Q_OBJECT
public:
	explicit SymbolsPane(QWidget* parent = nullptr);

	void setSession(Session* s) { session_ = s; }
	void setTheme(const Theme& theme); // recolors the group headers / string rows

public slots:
	void refresh();

signals:
	void navigateRequested(uint64_t vaddr);
	void memoryRequested(uint64_t fileOffset);

private:
	void rebuild();                       // re-applies filter_ to list_
	void fitAddressColumn();              // wide enough for the longest address listed

	Session* session_ = nullptr;
	Theme theme_ = Theme::dark();
	QLabel* header_ = nullptr;
	QLabel* countLabel_ = nullptr;
	QLineEdit* filter_ = nullptr;
	QTimer* debounce_ = nullptr;          // filter_ keystrokes -> one rebuild()
	QAction* clearAct_ = nullptr;         // filter_'s clear button, shown while it has text
	QTreeView* tree_ = nullptr;
	SymbolsModel* model_ = nullptr;
	SymbolList list_;

	// True between the decode starting and the scan producing its rows, so rebuild()
	// shows "Scanning…" instead of an empty sidebar. UI thread only.
	bool scanning_ = false;
};

} // namespace gui
