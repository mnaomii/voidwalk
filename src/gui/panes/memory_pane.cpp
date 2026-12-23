#include "gui/panes/memory_pane.hpp"

#include "gui/plain_text.hpp"
#include "gui/theme/theme.hpp"

#include <QComboBox>
#include <QFontMetrics>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QSignalBlocker>
#include <QSizePolicy>
#include <QTableView>
#include <QTextDocument>
#include <QVBoxLayout>

#include <algorithm>
#include <climits>

namespace gui {

void HexModel::reload() {
	setWindow(0);
}

void HexModel::setWindow(std::uint64_t first) {
	beginResetModel();
	const std::uint64_t size = (session_ && session_->loaded()) ? session_->binarySize() : 0;
	const std::uint64_t total = size / 16 + (size % 16 != 0);
	first_ = std::min(first, total);
	rows_ = static_cast<int>(std::min<std::uint64_t>(total - first_, static_cast<std::uint64_t>(maxRows_)));
	endResetModel();
}

int HexModel::showFileRow(std::uint64_t fileRow) {
	if (fileRow < first_ || fileRow - first_ >= static_cast<std::uint64_t>(rows_)) {
		const std::uint64_t half = static_cast<std::uint64_t>(maxRows_) / 2;
		setWindow(fileRow > half ? fileRow - half : 0);   // room to scroll both ways
	}
	return static_cast<int>(fileRow - first_);
}

QVariant HexModel::data(const QModelIndex& index, int role) const {
	if (role != Qt::DisplayRole || !session_ || !index.isValid() || index.row() >= rows_) return {};

	const std::uint64_t base = (first_ + static_cast<std::uint64_t>(index.row())) * 16;
	std::vector<uint8_t> data;
	try {
		data = session_->bytes(base, 16);
	}
	catch (const voidwalk::FileChanged&) {
		session_->readFailed();
		return {};
	}

	QString hexPart;
	QString ascii;
	for (std::size_t col = 0; col < 16; ++col) {
		if (col > 0) hexPart += QChar(' ');
		if (col == 8) hexPart += QChar(' '); // extra gap between the two 8-byte groups

		if (col < data.size()) {
			const uint8_t b = data[col];
			hexPart += QString("%1").arg(b, 2, 16, QLatin1Char('0')).toUpper();
			ascii += (b >= 0x20 && b <= 0x7E) ? QChar(b) : QChar('.');
		}
		else {
			hexPart += QStringLiteral("  "); // pad so the ASCII gutter stays aligned
		}
	}
	return QString("%1").arg(base, 8, 16, QLatin1Char('0')).toUpper()
		+ QStringLiteral("  ") + hexPart + QStringLiteral("  |") + ascii + QStringLiteral("|");
}

MemoryPane::MemoryPane(QWidget* parent)
	: QWidget(parent) {
	auto* layout = new QVBoxLayout(this);

	auto* gotoRow = new QHBoxLayout();
	gotoRow->addWidget(new QLabel(tr("Section:"), this));
	sectionBox_ = new QComboBox(this);
	// NOT AdjustToContents: that sizes the box to ".rodata  (off 0x2000, 918264
	// bytes)" and makes it the pane's minimum width, which at a narrow dock pushed
	// the offset field off the edge. Give it a readable minimum instead and let it
	// elide its own label; the popup still shows every entry in full.
	sectionBox_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
	sectionBox_->setMinimumContentsLength(12);
	sectionBox_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
	gotoRow->addWidget(sectionBox_, 1);
	gotoRow->addSpacing(12);
	gotoRow->addWidget(new QLabel(tr("Go to offset:"), this));
	gotoBox_ = new QLineEdit(this);
	gotoBox_->setPlaceholderText(QStringLiteral("0x0"));
	gotoBox_->setMinimumWidth(80);
	gotoRow->addWidget(gotoBox_);
	layout->addLayout(gotoRow);

	populateSections(); // seed with the "Jump to…" placeholder

	model_ = new HexModel(this);
	// A QTableView, not a QListView: a QListView lays out every row up front and
	// keeps two ints per row, ~16 B with growth slack - 257 MB and a 1.4 s stall on a
	// 269 MB file. Fixed-height rows behind a hidden header keep nothing per row.
	view_ = new QTableView(this);
	view_->setModel(model_);
	view_->setFont(monoFont());
	const QFontMetrics metrics(view_->font());
	view_->verticalHeader()->setVisible(false);
	view_->verticalHeader()->setSectionResizeMode(QHeaderView::Fixed);
	view_->verticalHeader()->setDefaultSectionSize(metrics.height() + 4);   // + the theme's 2px item padding
	model_->setMaxRows((INT_MAX - (1 << 20)) / view_->verticalHeader()->defaultSectionSize());
	view_->horizontalHeader()->setVisible(false);
	// One column, never narrower than a full row (+ the theme's 8px side padding),
	// so a narrow dock scrolls sideways instead of cutting off the ASCII gutter.
	view_->horizontalHeader()->setMinimumSectionSize(
		metrics.horizontalAdvance(QString(HexModel::kRowChars, QLatin1Char('0'))) + 16);
	view_->horizontalHeader()->setStretchLastSection(true);
	view_->setShowGrid(false);
	view_->setWordWrap(false);
	view_->setFrameShape(QFrame::NoFrame);   // not via QSS: a border there turns off scroll-by-blit
	view_->setSelectionMode(QAbstractItemView::SingleSelection);
	view_->setSelectionBehavior(QAbstractItemView::SelectRows);
	layout->addWidget(view_);

	connect(sectionBox_, QOverload<int>::of(&QComboBox::activated), this, [this](int idx) {
		if (idx > 0) gotoOffset(sectionBox_->itemData(idx, Qt::UserRole).toULongLong());
	});

	connect(gotoBox_, &QLineEdit::returnPressed, this, [this]() {
		QString text = gotoBox_->text().trimmed();
		if (text.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive))
			text.remove(0, 2);

		bool ok = false;
		const std::uint64_t value = text.toULongLong(&ok, 16);
		if (ok)
			gotoOffset(value);
		else
			emit message(tr("\"%1\" is not a hex offset.").arg(gotoBox_->text().trimmed()));
	});
}

void MemoryPane::populateSections() {
	// Rebuilding fires no activation: block the signal so the reset to index 0
	// doesn't look like a user picking a section.
	const QSignalBlocker block(sectionBox_);
	sectionBox_->clear();
	sectionBox_->addItem(tr("Jump to…"));

	if (session_ && session_->loaded()) {
		for (const SectionInfo& s : session_->sections()) {
			// .bss has no bytes in the file: its offset points at something else.
			if (s.kind == SectionKind::Bss) continue;
			const QString name = s.name.empty() ? tr("(unnamed)") : visibleText(QString::fromStdString(s.name));
			sectionBox_->addItem(QString("%1  (off 0x%2, %3 bytes)")
				.arg(name)
				.arg(s.offset, 0, 16)
				.arg(s.size));
			const int i = sectionBox_->count() - 1;
			// The box elides when the dock is narrow; the tooltip keeps the full
			// entry reachable.
			sectionBox_->setItemData(i, Qt::convertFromPlainText(sectionBox_->itemText(i)), Qt::ToolTipRole);
			sectionBox_->setItemData(i, static_cast<qulonglong>(s.offset), Qt::UserRole);
		}
	}
	sectionBox_->setCurrentIndex(0);
}

void MemoryPane::refresh() {
	const std::uint64_t gen = (session_ && session_->loaded()) ? session_->decodeGeneration() : 0;
	if (gen == lastGen_) return;
	lastGen_ = gen;
	model_->reload();
	populateSections();
	view_->scrollToTop();
}

bool MemoryPane::gotoOffset(std::uint64_t offset) {
	if (model_->rowCount() == 0) return false;
	const std::uint64_t size = session_->binarySize();
	if (offset >= size) {
		emit message(tr("0x%1 is past the end of the file (%2 bytes).").arg(offset, 0, 16).arg(size));
		return false;
	}
	const int row = model_->showFileRow(offset / 16);   // may reset the model
	const QModelIndex idx = model_->index(row);
	view_->setCurrentIndex(idx);
	view_->scrollTo(idx, QAbstractItemView::PositionAtTop);
	return true;
}

} // namespace gui
