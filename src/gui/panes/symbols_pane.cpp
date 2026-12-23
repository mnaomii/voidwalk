#include "gui/panes/symbols_pane.hpp"

#include "gui/panes/column_fit.hpp"
#include "gui/plain_text.hpp"
#include "gui/theme/icons.hpp"
#include "gui/theme/theme.hpp"

#include <QAction>
#include <QFontMetrics>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QTextDocument>
#include <QTimer>
#include <QTreeView>
#include <QVBoxLayout>

#include <algorithm>

namespace gui {

namespace {
constexpr int kRowHeight = 25;      // matches the disassembly row rhythm
constexpr int kFilterDelayMs = 120;
} // namespace

void SymbolsModel::show(const SymbolList& list, const QString& needle, bool scanning, const Theme& theme) {
	beginResetModel();
	theme_ = theme;
	scanning_ = scanning;
	matches_ = 0;
	groups_.clear();

	struct Bucket {
		SymbolInfo::Kind kind;
		QString title;
		QColor color;
		bool cut;
	};
	const Bucket buckets[] = {
		{SymbolInfo::Kind::Function, tr(".TEXT"), theme.text, list.functionsCut},
		{SymbolInfo::Kind::Import, tr("IMPORTS"), theme.text, false},
		{SymbolInfo::Kind::String, tr("STRINGS"), theme.synString, list.stringsCut},
	};
	for (const Bucket& bucket : buckets) {
		if (scanning) break;
		Group group{bucket.title, bucket.color, bucket.cut, {}};
		for (const SymbolInfo& sym : list.symbols) {
			if (sym.kind != bucket.kind) continue;
			if (!needle.isEmpty() && !QString::fromStdString(sym.name).contains(needle, Qt::CaseInsensitive))
				continue;
			group.rows.push_back(&sym);
		}
		if (group.rows.empty()) continue; // an empty group is noise, not information
		matches_ += static_cast<int>(group.rows.size());
		groups_.push_back(std::move(group));
	}
	endResetModel();
}

// A group row has internal id 0; a symbol row has its group's row + 1.
QModelIndex SymbolsModel::index(int row, int column, const QModelIndex& parent) const {
	if (!hasIndex(row, column, parent)) return {};
	return createIndex(row, column, parent.isValid() ? static_cast<quintptr>(parent.row()) + 1 : quintptr{0});
}

QModelIndex SymbolsModel::parent(const QModelIndex& index) const {
	if (!index.isValid() || index.internalId() == 0) return {};
	return createIndex(static_cast<int>(index.internalId()) - 1, 0, quintptr{0});
}

int SymbolsModel::rowCount(const QModelIndex& parent) const {
	if (!parent.isValid()) return scanning_ ? 1 : static_cast<int>(groups_.size());
	if (scanning_ || parent.internalId() != 0 || parent.column() != 0) return 0;
	return static_cast<int>(groups_[static_cast<std::size_t>(parent.row())].rows.size());
}

QVariant SymbolsModel::data(const QModelIndex& index, int role) const {
	if (!index.isValid()) return {};
	const int column = index.column();

	// Say "Scanning…" rather than showing an empty sidebar, which reads as "this
	// binary has no symbols" instead of "the scan hasn't finished".
	if (scanning_) {
		if (column != 0) return {};
		if (role == Qt::DisplayRole) return tr("Scanning…");
		if (role == Qt::ForegroundRole) return theme_.textGhost;
		return {};
	}

	if (index.internalId() == 0) {   // a group heading
		const Group& group = groups_[static_cast<std::size_t>(index.row())];
		const QString count = QString::number(group.rows.size()) + (group.cut ? QStringLiteral("+") : QString());
		switch (role) {
		case Qt::DisplayRole: return column == 0 ? group.title : count;
		case Qt::ForegroundRole: return column == 0 ? theme_.textFaint : theme_.textGhost;
		case Qt::ToolTipRole:
			return group.cut ? tr("The list is cut: the file has more than it shows.") : QVariant();
		case Qt::FontRole: {
			QFont f = monoFont();
			f.setFamilies(QStringList{QStringLiteral("Segoe UI"), QStringLiteral("system-ui")});
			f.setPointSizeF(f.pointSizeF() * 0.85);
			f.setLetterSpacing(QFont::AbsoluteSpacing, 1.0);
			return f;
		}
		case Qt::SizeHintRole: return QSize(0, 22);
		default: return {};
		}
	}

	const Group& group = groups_[static_cast<std::size_t>(index.internalId()) - 1];
	const SymbolInfo& sym = *group.rows[static_cast<std::size_t>(index.row())];
	const bool isString = sym.kind == SymbolInfo::Kind::String;
	switch (role) {
	case Qt::DisplayRole: return QString::fromStdString(column == 0 ? sym.name : sym.detail);
	case Qt::ForegroundRole: return column == 0 ? group.color : theme_.textGhost;
	case Qt::SizeHintRole: return QSize(0, kRowHeight);
	case Qt::ToolTipRole: {
		// Name as well as address: the name is what gets elided in a narrow sidebar,
		// and a string literal's tail is the half worth reading. The name comes from
		// the file and a tooltip renders rich text, so it is converted, never passed on.
		const QString addr = (isString ? tr("file offset ") : QString())
			+ QStringLiteral("0x") + QString::number(sym.addr, 16).toUpper().rightJustified(8, QLatin1Char('0'));
		return Qt::convertFromPlainText(column == 0
			? visibleText(QString::fromStdString(sym.name)) + QLatin1Char('\n') + addr : addr);
	}
	case AddrRole: return QVariant::fromValue<qulonglong>(sym.addr);
	case StringRole: return isString;
	default: return {};
	}
}

QVariant SymbolsModel::headerData(int section, Qt::Orientation orientation, int role) const {
	if (orientation != Qt::Horizontal || role != Qt::DisplayRole) return {};
	return section == 0 ? tr("NAME") : tr("ADDR");
}

Qt::ItemFlags SymbolsModel::flags(const QModelIndex& index) const {
	if (!index.isValid()) return Qt::NoItemFlags;
	// A heading is not a target.
	return index.internalId() == 0 ? Qt::ItemIsEnabled : Qt::ItemIsEnabled | Qt::ItemIsSelectable;
}

SymbolsPane::SymbolsPane(QWidget* parent) : QWidget(parent) {
	setObjectName(QStringLiteral("symbolsPane"));
	setMinimumWidth(180);

	auto* layout = new QVBoxLayout(this);
	layout->setContentsMargins(0, 0, 0, 0);
	layout->setSpacing(0);

	// Header row: label left, count right — the count is the only number here,
	// so it earns the right edge instead of a parenthesis in the label.
	auto* head = new QHBoxLayout;
	head->setContentsMargins(0, 0, 0, 0);
	header_ = new QLabel(tr("SYMBOLS"), this);
	header_->setObjectName(QStringLiteral("symbolsHeader"));
	auto* count = new QLabel(this);
	count->setObjectName(QStringLiteral("symbolsCount"));
	count->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
	head->addWidget(header_);
	head->addStretch(1);
	head->addWidget(count);
	layout->addLayout(head);

	filter_ = new QLineEdit(this);
	filter_->setObjectName(QStringLiteral("symbolsFilter"));
	filter_->setPlaceholderText(tr("Filter"));
	// Our own clear button rather than setClearButtonEnabled(), whose icon comes from
	// the desktop's icon theme (a red disc on GNOME) instead of the app's flat set.
	clearAct_ = filter_->addAction(QIcon(), QLineEdit::TrailingPosition);
	clearAct_->setVisible(false);
	connect(clearAct_, &QAction::triggered, filter_, &QLineEdit::clear);
	debounce_ = new QTimer(this);
	debounce_->setSingleShot(true);
	debounce_->setInterval(kFilterDelayMs);
	connect(debounce_, &QTimer::timeout, this, &SymbolsPane::rebuild);
	connect(filter_, &QLineEdit::textChanged, this, [this](const QString& text) {
		clearAct_->setVisible(!text.isEmpty());
		debounce_->start();
	});
	// The gap around the field lives here, not in the QSS: QLineEdit places its side
	// buttons by the widget's full rect, so a QSS margin pushed the button past the border.
	auto* filterRow = new QHBoxLayout;
	filterRow->setContentsMargins(10, 8, 10, 8);
	filterRow->addWidget(filter_);
	layout->addLayout(filterRow);

	model_ = new SymbolsModel(this);
	tree_ = new QTreeView(this);
	tree_->setModel(model_);
	tree_->setObjectName(QStringLiteral("symbolsTree"));
	tree_->setEditTriggers(QAbstractItemView::NoEditTriggers);
	// The header used to be hidden, which also hid the only handle for resizing
	// the two columns — and with NAME stretched and ADDR sized to its contents,
	// a long string literal or sub_xxxxxx name was clipped in a narrow sidebar
	// with no way to trade width between them. It is a quiet strip (the QSS gives
	// it the same 10px faint caption as the disassembly's) and it earns its row.
	tree_->setRootIsDecorated(true);
	tree_->setUniformRowHeights(true);
	tree_->setFont(monoFont());
	tree_->setFrameShape(QFrame::NoFrame);
	tree_->setSelectionMode(QAbstractItemView::SingleSelection);
	tree_->setTextElideMode(Qt::ElideRight);
	tree_->setIndentation(0); // groups carry their own left padding
	tree_->header()->setHighlightSections(false);

	// NAME takes the slack; ADDR starts at the width of the addresses it holds.
	const QFontMetrics mono(monoFont());
	installColumnFit(tree_, 0, mono.horizontalAdvance(QStringLiteral("sub_000000")) + kCellPadding);
	fitAddressColumn();

	tree_->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
	layout->addWidget(tree_, 1);

	auto activate = [this](const QModelIndex& index) {
		const QModelIndex name = index.siblingAtColumn(0);
		const QVariant addr = name.data(SymbolsModel::AddrRole);
		if (!addr.isValid()) return; // group header
		if (name.data(SymbolsModel::StringRole).toBool()) emit memoryRequested(addr.toULongLong());
		else emit navigateRequested(addr.toULongLong());
	};
	connect(tree_, &QTreeView::activated, this, activate);
	// Single click navigates too: the sidebar is a navigator, not a file picker,
	// so requiring a double click would put a beat between intent and jump.
	connect(tree_, &QTreeView::clicked, this, activate);

	countLabel_ = count;
}

void SymbolsPane::setTheme(const Theme& theme) {
	theme_ = theme;
	clearAct_->setIcon(Icons::icon(QStringLiteral("clear")));   // re-fetched: a theme switch recolors the set
	rebuild();
}

void SymbolsPane::refresh() {
	list_.symbols.clear();   // model_ points into it until the rebuild() below
	list_.functionsCut = list_.stringsCut = false;
	scanning_ = false;

	if (!session_ || !session_->loaded()) {
		rebuild();
		return;
	}

	// The sweep is still running, so most rows do not exist yet: a scan started now
	// would walk a fraction of the binary and be thrown away by the one
	// MainWindow starts on the decode's final tick. Leave "Scanning…" up instead.
	if (session_->isDecoding()) {
		scanning_ = true;
		rebuild();
		return;
	}

	rebuild();   // drop the old rows before anything that can throw

	// A Snapshot is the read-only row view collectSymbols() takes, and it pins the
	// published row count so the scan cannot run past it.
	try {
		list_ = collectSymbols(session_->snapshot());
	}
	catch (const voidwalk::FileChanged&) {
		session_->readFailed();
		return;
	}
	fitAddressColumn();
	rebuild();
}

void SymbolsPane::fitAddressColumn() {
	// 8 digits at least; a 64-bit image base makes them 9 and up.
	qsizetype digits = 8;
	for (const SymbolInfo& sym : list_.symbols)
		digits = std::max<qsizetype>(digits, static_cast<qsizetype>(sym.detail.size()));
	const QFontMetrics mono(monoFont());
	tree_->header()->resizeSection(1, mono.horizontalAdvance(QString(digits, QLatin1Char('0'))) + kCellPadding);
}

void SymbolsPane::rebuild() {
	debounce_->stop();
	model_->show(list_, filter_->text().trimmed(), scanning_, theme_);
	tree_->expandAll();
	countLabel_->setText(model_->matches() > 0 ? QString::number(model_->matches())
		+ (list_.functionsCut || list_.stringsCut ? QStringLiteral("+") : QString()) : QString());
}

} // namespace gui
