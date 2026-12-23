#include "gui/main_window.hpp"

#include "gui/dialogs/settings_dialog.hpp"
#include "gui/panes/ai_chat_pane.hpp"
#include "gui/panes/disassembly_pane.hpp"
#include "gui/panes/memory_pane.hpp"
#include "gui/panes/registers_pane.hpp"
#include "gui/panes/stack_pane.hpp"
#include "gui/panes/symbols_pane.hpp"
#include "gui/plain_text.hpp"
#include "gui/symbols.hpp"
#include "gui/theme/icons.hpp"
#include "gui/theme/theme_manager.hpp"
#include "gui/welcome_widget.hpp"

#include <QAction>
#include <QApplication>
#include <QCloseEvent>
#include <QDockWidget>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QKeySequence>
#include <QLabel>
#include <QLineEdit>
#include <QMenuBar>
#include <QMessageBox>
#include <QPushButton>
#include <QMimeData>
#include <QMouseEvent>
#include <QScreen>
#include <QStackedWidget>
#include <QStatusBar>
#include <QTimer>
#include <QToolBar>
#include <QToolButton>
#include <QUrl>

#include <algorithm>

namespace gui {

namespace {

// The first dropped URL when it is a local regular file, else "". A network path is
// refused before it is so much as stat()ed: a drag from a web page can name any server,
// and Windows would authenticate to it just to answer.
QString droppedFile(const QMimeData* mime) {
	const QList<QUrl> urls = mime->urls();
	if (urls.isEmpty() || !urls.first().isLocalFile() || !urls.first().host().isEmpty()) return {};
	const QString path = urls.first().toLocalFile();
	if (path.startsWith(QLatin1String("//"))) return {};
	return QFileInfo(path).isFile() ? path : QString();
}

} // namespace

MainWindow::MainWindow(QWidget* parent) : QMainWindow(parent) {
	setWindowTitle(tr("voidwalk"));
	// 1200x800 is the layout the panes are sized for, but never larger than the
	// screen: a flat resize() to it on a 1366x768 laptop put the status bar and
	// the memory dock off the bottom edge, which is where "the text is cut off"
	// starts. availableGeometry() already excludes the taskbar/panel.
	if (const QScreen* s = screen()) {
		const QRect avail = s->availableGeometry();
		resize(std::min(1200, avail.width() - 80), std::min(800, avail.height() - 80));
	} else {
		resize(1200, 800);
	}
	// Small enough to be usable on a half-screen split; below this the docks are
	// better closed than squeezed.
	setMinimumSize(720, 480);
	setDockOptions(QMainWindow::AnimatedDocks | QMainWindow::AllowTabbedDocks);
	setAcceptDrops(true);

	settings_ = AppSettings::load();
	applyTheme(); // style/palette/QSS + icon colors, before any widget paints

	disasm_ = new DisassemblyPane(this);
	disasm_->setSession(&session_);
	session_.onReadFailed = [this] { fileFailed(); };
	connect(disasm_, &DisassemblyPane::editsChanged, this, &MainWindow::onEditsChanged);
	connect(disasm_, &DisassemblyPane::branchFollowed, this, [this](uint64_t target, bool call, bool found) {
		// Only a call target is known to start a function; a jump's is just an address.
		const QString name = call
			? QString::fromStdString(functionName(target, session_.entryPoint()))
			: QStringLiteral("0x%1").arg(target, 8, 16, QLatin1Char('0'));
		setStatus(found ? tr("Jumped to %1").arg(name) : tr("%1 is not in the decoded code.").arg(name));
	});

	welcome_ = new WelcomeWidget(this);
	connect(welcome_, &WelcomeWidget::openRequested, this, &MainWindow::onOpen);

	central_ = new QStackedWidget(this);
	central_->addWidget(welcome_);
	central_->addWidget(disasm_);
	setCentralWidget(central_);

	buildActions();
	buildToolBar();
	buildMenus();
	buildDocks();

	connect(disasm_, &DisassemblyPane::historyChanged, this, [this] {
		backAct_->setEnabled(disasm_->canGoBack());
		forwardAct_->setEnabled(disasm_->canGoForward());
	});
	qApp->installEventFilter(this);   // mouse side buttons, see eventFilter()

	countLabel_ = new QLabel(this);
	countLabel_->setObjectName(QStringLiteral("countLabel"));
	countLabel_->setTextFormat(Qt::PlainText);
	archLabel_ = new QLabel(this);
	archLabel_->setTextFormat(Qt::PlainText);
	archLabel_->setObjectName(QStringLiteral("archLabel"));
	statusBar()->addPermanentWidget(countLabel_);
	statusBar()->addPermanentWidget(archLabel_);
	statusBar()->setSizeGripEnabled(false);

	disasm_->setTheme(ThemeManager::current()); // delegate colors (created after applyTheme)
	symbols_->setTheme(ThemeManager::current());

	// Polls the background decode: while the worker fills the instruction vectors,
	// this rebuilds the rows up to the published count and repaints. Stops itself
	// on the first tick that sees the decode finished (that tick shows the full
	// result). Runs only between start()/stop(), so it costs nothing when idle.
	decodeTimer_ = new QTimer(this);
	decodeTimer_->setInterval(100);
	connect(decodeTimer_, &QTimer::timeout, this, &MainWindow::onDecodeTick);
	openTimer_ = new QTimer(this);
	openTimer_->setInterval(20);
	connect(openTimer_, &QTimer::timeout, this, &MainWindow::onOpenTick);

	applyAiVisibility();
	refreshAll();
	setStatus(tr("Ready — open a PE/ELF binary to begin."));
}

void MainWindow::buildActions() {
	openAct_ = new QAction(Icons::icon(QStringLiteral("open")), tr("&Open…"), this);
	openAct_->setShortcut(QKeySequence::Open);
	connect(openAct_, &QAction::triggered, this, &MainWindow::onOpen);

	runAct_ = new QAction(Icons::icon(QStringLiteral("run")), tr("&Run"), this);
	runAct_->setShortcut(Qt::Key_F5);

	stepAct_ = new QAction(Icons::icon(QStringLiteral("step-into")), tr("Step &Into"), this);
	stepAct_->setShortcut(Qt::Key_F7);

	stepOverAct_ = new QAction(Icons::icon(QStringLiteral("step-over")), tr("Step &Over"), this);
	stepOverAct_->setShortcut(Qt::Key_F8);

	continueAct_ = new QAction(Icons::icon(QStringLiteral("continue")), tr("&Continue"), this);
	continueAct_->setShortcut(Qt::Key_F9);

	pauseAct_ = new QAction(Icons::icon(QStringLiteral("pause")), tr("&Pause"), this);

	resetAct_ = new QAction(Icons::icon(QStringLiteral("reset")), tr("&Reset"), this);

	// There is no execution engine yet: looking clickable would be a promise.
	for (QAction* stub : {runAct_, stepAct_, stepOverAct_, continueAct_, pauseAct_, resetAct_}) {
		stub->setEnabled(false);
		stub->setToolTip(tr("%1: not implemented yet").arg(stub->text().remove(QLatin1Char('&'))));
	}

	cancelAct_ = new QAction(tr("Ca&ncel Opening"), this);
	cancelAct_->setShortcut(Qt::Key_Escape);
	cancelAct_->setEnabled(false);
	connect(cancelAct_, &QAction::triggered, this, &MainWindow::onCancelOpen);

	recompileAct_ = new QAction(Icons::icon(QStringLiteral("recompile")), tr("Re&compile"), this);
	recompileAct_->setToolTip(tr("Reassemble the edited instructions"));
	recompileAct_->setEnabled(false); // enabled once an instruction is edited
	connect(recompileAct_, &QAction::triggered, this, &MainWindow::onRecompile);

	settingsAct_ = new QAction(Icons::icon(QStringLiteral("settings")), tr("&Settings…"), this);
	connect(settingsAct_, &QAction::triggered, this, &MainWindow::onSettings);

	// Sidebar toggle. Checkable so the flat toolbar button can show state — with
	// no box at rest, "checked" is the only affordance telling you the pane is
	// open. Wired to the dock in buildDocks().
	sidebarAct_ = new QAction(ThemeManager::sidebarIcon(ThemeManager::current()),
	                          tr("Symbol &Sidebar"), this);
	sidebarAct_->setCheckable(true);
	sidebarAct_->setChecked(true);
	sidebarAct_->setShortcut(QKeySequence(QStringLiteral("Ctrl+B")));
	sidebarAct_->setToolTip(tr("Symbol sidebar — Ctrl+B"));

	// Disassembly history. Enabled by DisassemblyPane::historyChanged.
	backAct_ = new QAction(tr("&Back"), this);
	backAct_->setShortcut(QKeySequence(Qt::ALT | Qt::Key_Left));
	backAct_->setEnabled(false);
	connect(backAct_, &QAction::triggered, disasm_, &DisassemblyPane::goBack);

	forwardAct_ = new QAction(tr("&Forward"), this);
	forwardAct_->setShortcut(QKeySequence(Qt::ALT | Qt::Key_Right));
	forwardAct_->setEnabled(false);
	connect(forwardAct_, &QAction::triggered, disasm_, &DisassemblyPane::goForward);
}

void MainWindow::buildToolBar() {
	auto* tb = addToolBar(tr("Main"));
	tb->setObjectName(QStringLiteral("MainToolBar"));
	tb->setMovable(false);
	tb->setIconSize(QSize(16, 16));

	// Open and Run carry text; the rest are compact icon buttons with tooltips
	// (the shortcut shows in the tooltip and the Debug menu spells them out).
	tb->setToolButtonStyle(Qt::ToolButtonIconOnly);
	tb->addAction(sidebarAct_);
	tb->addSeparator();
	tb->addAction(openAct_);
	tb->addSeparator();
	tb->addAction(runAct_);
	tb->addAction(stepAct_);
	tb->addAction(stepOverAct_);
	tb->addAction(continueAct_);
	tb->addAction(pauseAct_);
	tb->addAction(resetAct_);
	tb->addSeparator();
	tb->addAction(recompileAct_);

	auto* spacer = new QWidget(tb);
	spacer->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
	tb->addWidget(spacer);

	// Raw addresses only — symbol lookup is the sidebar's filter box, so this
	// field no longer has to be a general-purpose search and can stay narrow.
	gotoField_ = new QLineEdit(tb);
	gotoField_->setObjectName(QStringLiteral("gotoField"));
	gotoField_->setPlaceholderText(tr("Go to address"));
	gotoField_->setClearButtonEnabled(true);
	gotoField_->setMaximumWidth(200);
	connect(gotoField_, &QLineEdit::returnPressed, this, &MainWindow::onGotoSubmitted);
	tb->addWidget(gotoField_);

	tb->addAction(settingsAct_);

	// Text on the two primary actions; QSS objectNames pick up the emphasis.
	if (auto* openBtn = qobject_cast<QToolButton*>(tb->widgetForAction(openAct_)))
		openBtn->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
	if (auto* runBtn = qobject_cast<QToolButton*>(tb->widgetForAction(runAct_))) {
		runBtn->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
		runBtn->setObjectName(QStringLiteral("runButton"));
	}
	if (auto* gear = qobject_cast<QToolButton*>(tb->widgetForAction(settingsAct_)))
		gear->setObjectName(QStringLiteral("settingsButton"));
	if (auto* side = qobject_cast<QToolButton*>(tb->widgetForAction(sidebarAct_)))
		side->setObjectName(QStringLiteral("sidebarButton"));
}

void MainWindow::buildMenus() {
	auto* file = menuBar()->addMenu(tr("&File"));
	file->addAction(openAct_);
	file->addAction(cancelAct_);
	file->addSeparator();
	auto* quit = file->addAction(tr("&Quit"));
	quit->setShortcut(QKeySequence::Quit);
	connect(quit, &QAction::triggered, this, &QWidget::close);

	auto* debug = menuBar()->addMenu(tr("&Debug"));
	debug->setToolTipsVisible(true);   // why everything in it is greyed out
	debug->addAction(runAct_);
	debug->addAction(stepAct_);
	debug->addAction(stepOverAct_);
	debug->addAction(continueAct_);
	debug->addAction(pauseAct_);
	debug->addAction(resetAct_);

	auto* edit = menuBar()->addMenu(tr("&Edit"));
	edit->addAction(recompileAct_);

	// View menu: history here, each dock's built-in toggle action after buildDocks().
	auto* view = menuBar()->addMenu(tr("&View"));
	view->addAction(backAct_);
	view->addAction(forwardAct_);
	view->addSeparator();

	auto* tools = menuBar()->addMenu(tr("&Tools"));
	tools->addAction(settingsAct_);
}

void MainWindow::buildDocks() {
	// --- left: symbol sidebar ------------------------------------------------
	symbols_ = new SymbolsPane(this);
	symbols_->setSession(&session_);
	symbolsDock_ = new QDockWidget(tr("Symbols"), this);
	symbolsDock_->setObjectName(QStringLiteral("SymbolsDock"));
	symbolsDock_->setWidget(symbols_);
	// The pane draws its own header, so the dock title bar would repeat it.
	symbolsDock_->setTitleBarWidget(new QWidget(symbolsDock_));
	symbolsDock_->setFeatures(QDockWidget::DockWidgetClosable | QDockWidget::DockWidgetMovable);
	addDockWidget(Qt::LeftDockWidgetArea, symbolsDock_);
	resizeDocks({symbolsDock_}, {208}, Qt::Horizontal);

	connect(symbols_, &SymbolsPane::navigateRequested, this, &MainWindow::jumpTo);
	// Strings are data, not code: show them in the memory pane at their file offset.
	connect(symbols_, &SymbolsPane::memoryRequested, this, [this](uint64_t offset) {
		memoryDock_->show();
		memoryDock_->raise();
		if (memory_->gotoOffset(offset))
			setStatus(tr("Showing file offset 0x%1").arg(offset, 8, 16, QLatin1Char('0')));
	});
	// sidebarAct_ is the user's choice. Closing the dock from Qt's own dock menu
	// un-checks it too; `triggered` fires only for the user, never for applySidebar()
	// hiding the dock, which must not overwrite the choice.
	connect(sidebarAct_, &QAction::toggled, this, &MainWindow::applySidebar);
	connect(symbolsDock_->toggleViewAction(), &QAction::triggered, sidebarAct_, &QAction::setChecked);

	// --- right: registers / stack / AI, tabbed -------------------------------
	registers_ = new RegistersPane(this);
	registers_->setSession(&session_);
	registersDock_ = new QDockWidget(tr("Registers"), this);
	registersDock_->setObjectName(QStringLiteral("RegistersDock"));
	registersDock_->setWidget(registers_);
	addDockWidget(Qt::RightDockWidgetArea, registersDock_);

	stack_ = new StackPane(this);
	stack_->setSession(&session_);
	stackDock_ = new QDockWidget(tr("Stack"), this);
	stackDock_->setObjectName(QStringLiteral("StackDock"));
	stackDock_->setWidget(stack_);
	addDockWidget(Qt::RightDockWidgetArea, stackDock_);

	memory_ = new MemoryPane(this);
	memory_->setSession(&session_);
	memoryDock_ = new QDockWidget(tr("Memory"), this);
	memoryDock_->setObjectName(QStringLiteral("MemoryDock"));
	memoryDock_->setWidget(memory_);
	addDockWidget(Qt::BottomDockWidgetArea, memoryDock_);
	connect(memory_, &MemoryPane::message, this, &MainWindow::setStatus);

	chat_ = new AiChatPane(this);
	chat_->setSession(&session_);
	chat_->setSettings(settings_);
	chatDock_ = new QDockWidget(tr("Assistant"), this);
	chatDock_->setObjectName(QStringLiteral("ChatDock"));
	chatDock_->setWidget(chat_);
	addDockWidget(Qt::RightDockWidgetArea, chatDock_);

	// Stack the right-hand docks as tabs to save space; tabs read better on top.
	setTabPosition(Qt::RightDockWidgetArea, QTabWidget::North);
	tabifyDockWidget(registersDock_, stackDock_);
	tabifyDockWidget(stackDock_, chatDock_);
	registersDock_->raise();
	resizeDocks({registersDock_}, {300}, Qt::Horizontal);
	resizeDocks({memoryDock_}, {214}, Qt::Vertical);

	// The tab bar already names the active pane, so the dock title bar would
	// repeat it in a redundant strip right underneath. Drop that strip by giving
	// each tabified dock an empty title bar widget. Done for the whole tab group
	// (not just Registers/Stack) so the content doesn't shift when switching to a
	// tab that still had one. Panels remain toggleable from the View menu.
	for (QDockWidget* d : {registersDock_, stackDock_, chatDock_})
		d->setTitleBarWidget(new QWidget(d));

	// Populate the View menu with the docks' toggle actions.
	for (QMenu* m : menuBar()->findChildren<QMenu*>()) {
		if (m->title() == tr("&View")) {
			m->addAction(sidebarAct_);
			m->addSeparator();
			m->addAction(registersDock_->toggleViewAction());
			m->addAction(stackDock_->toggleViewAction());
			m->addAction(memoryDock_->toggleViewAction());
			m->addAction(chatDock_->toggleViewAction());
			break;
		}
	}
}

void MainWindow::applyTheme() {
	const Theme theme = Theme::byId(settings_.theme);
	ThemeManager::apply(theme);
	Icons::setColors(theme.textMuted, theme.textGhost);

	// Re-fetch icons: the cache was invalidated with the new colors.
	if (openAct_) {
		openAct_->setIcon(Icons::icon(QStringLiteral("open")));
		runAct_->setIcon(Icons::icon(QStringLiteral("run")));
		stepAct_->setIcon(Icons::icon(QStringLiteral("step-into")));
		stepOverAct_->setIcon(Icons::icon(QStringLiteral("step-over")));
		continueAct_->setIcon(Icons::icon(QStringLiteral("continue")));
		pauseAct_->setIcon(Icons::icon(QStringLiteral("pause")));
		resetAct_->setIcon(Icons::icon(QStringLiteral("reset")));
		recompileAct_->setIcon(Icons::icon(QStringLiteral("recompile")));
		settingsAct_->setIcon(Icons::icon(QStringLiteral("settings")));
		sidebarAct_->setIcon(ThemeManager::sidebarIcon(theme));
	}
	if (disasm_)
		disasm_->setTheme(theme);
	if (symbols_)
		symbols_->setTheme(theme);
}

void MainWindow::applyAiVisibility() {
	// The AI pane is opt-in: hidden entirely unless enabled in Settings.
	chat_->setSettings(settings_);
	chatDock_->setVisible(settings_.aiEnabled);
	chatDock_->toggleViewAction()->setEnabled(settings_.aiEnabled);
	if (settings_.aiEnabled)
		chatDock_->raise();
}

void MainWindow::openPath(const QString& path) {
	if (path.isEmpty()) return;
	session_.beginOpen(path.toStdString());   // cancels an open still under way
	cancelAct_->setEnabled(true);
	openTimer_->start();
	setStatus(tr("Opening %1… (Esc cancels)").arg(path));
}

void MainWindow::onOpenTick() {
	if (session_.isOpening()) return;
	openTimer_->stop();   // first: the question below runs an event loop
	cancelAct_->setEnabled(false);

	// Asked here, not in openPath(): the old binary stays editable while the new one
	// parses, and a file that fails to open costs no edits.
	if (session_.loaded() && !confirmDiscard()) {
		session_.cancelOpen();
		setStatus(tr("Kept the current file."));
		return;
	}
	if (!session_.finishOpen()) {
		setStatus(QString::fromStdString(session_.status()));
		return;
	}
	disasm_->clearPendingEdits();
	fileFailed_ = toldChanged_ = false;

	// decode() runs on a worker thread. If it is still going, poll it so the pane
	// fills in progressively and the final rows land on the tick that sees it stop.
	// If it has ALREADY finished — a small binary decodes in microseconds — pull the
	// finished result now: observing isDecoding()==false is the acquire that makes
	// the whole decode visible, so this refresh() sees every row.
	if (session_.isDecoding()) {
		decodeTimer_->start();
	}
	else {
		decodeTimer_->stop();
		session_.refresh();
		session_.compact();
	}

	refreshAll();
	setStatus(QString::fromStdString(session_.status()));
}

void MainWindow::onCancelOpen() {
	openTimer_->stop();
	session_.cancelOpen();
	cancelAct_->setEnabled(false);
	setStatus(tr("Open cancelled."));
}

bool MainWindow::confirmDiscard() {
	if (const QWidget* focus = QApplication::focusWidget(); focus && disasm_->isAncestorOf(focus))
		disasm_->commitEditor();   // text still in an open editor is an edit too
	if (!disasm_->hasPendingEdits()) return true;

	const int count = static_cast<int>(disasm_->pendingEdits().size());
	QMessageBox box(QMessageBox::Warning, tr("voidwalk"), tr("Discard %n edited instruction(s)?", "", count),
	                QMessageBox::Discard | QMessageBox::Cancel, this);
	box.setTextFormat(Qt::PlainText);
	box.setDefaultButton(QMessageBox::Cancel);
	return box.exec() == QMessageBox::Discard;
}

void MainWindow::closeEvent(QCloseEvent* event) {
	if (!confirmDiscard()) {
		event->ignore();
		return;
	}
	// The decode, if one is running, is stopped and joined by ~Session.
	openTimer_->stop();
	decodeTimer_->stop();
	session_.cancelOpen();
	event->accept();
}

void MainWindow::fileFailed() {
	if (fileFailed_ || !session_.loaded()) return;
	fileFailed_ = true;
	// Queued: this may be inside a paint event, which is no place to tear down models.
	QMetaObject::invokeMethod(this, &MainWindow::onFileFailed, Qt::QueuedConnection);
}

void MainWindow::onFileFailed() {
	// Forget the binary BEFORE asking anything: the dialog's event loop repaints the
	// window, and every row painted from that mapping would fail again.
	const QString path = QString::fromStdString(session_.filePath());
	decodeTimer_->stop();
	session_.close();
	disasm_->clearPendingEdits();
	refreshAll();
	const QString why = tr("%1 changed on disk while it was open and can no longer be read.").arg(path);
	setStatus(why);
	offerReload(path, why);
}

void MainWindow::changeEvent(QEvent* event) {
	QMainWindow::changeEvent(event);
	// Checked when the window comes to the front, not on a timer.
	if (event->type() == QEvent::ActivationChange && isActiveWindow())
		QMetaObject::invokeMethod(this, &MainWindow::checkFileOnDisk, Qt::QueuedConnection);
}

void MainWindow::checkFileOnDisk() {
	if (prompting_ || toldChanged_ || !session_.loaded() || !session_.changedOnDisk()) return;
	toldChanged_ = true;
	const QString path = QString::fromStdString(session_.filePath());
	const QString why = tr("%1 changed on disk since it was opened: the listing may no longer match it.").arg(path);
	setStatus(why);
	offerReload(path, why);
}

void MainWindow::offerReload(const QString& path, const QString& why) {
	prompting_ = true;
	QMessageBox box(QMessageBox::Warning, tr("voidwalk"), visibleText(why), QMessageBox::NoButton, this);
	box.setTextFormat(Qt::PlainText);
	const QPushButton* reload = box.addButton(tr("Reload"), QMessageBox::AcceptRole);
	box.addButton(tr("Not now"), QMessageBox::RejectRole);
	box.exec();
	prompting_ = false;
	if (box.clickedButton() == reload)
		openPath(path);
}

void MainWindow::reportError(const QString& what) {
	setStatus(tr("Error: %1").arg(what));
}

void MainWindow::dragEnterEvent(QDragEnterEvent* event) {
	if (!droppedFile(event->mimeData()).isEmpty())
		event->acceptProposedAction();
}

void MainWindow::dropEvent(QDropEvent* event) {
	const QString path = droppedFile(event->mimeData());
	if (path.isEmpty()) return;
	event->acceptProposedAction();
	openPath(path);
}

bool MainWindow::eventFilter(QObject* watched, QEvent* event) {
	// A quick second press of a side button arrives as a double-click.
	if (event->type() == QEvent::MouseButtonPress || event->type() == QEvent::MouseButtonDblClick) {
		const Qt::MouseButton button = static_cast<QMouseEvent*>(event)->button();
		const auto* widget = qobject_cast<QWidget*>(watched);
		if ((button == Qt::BackButton || button == Qt::ForwardButton) && widget && widget->window() == this) {
			if (button == Qt::BackButton) disasm_->goBack();
			else disasm_->goForward();
			return true;
		}
	}
	return QMainWindow::eventFilter(watched, event);
}

void MainWindow::onDecodeTick() {
	session_.refresh(); // ingest newly-decoded rows (append-only)
	if (session_.isDecoding()) {
		// Only the disassembly grows between polls. The symbol/memory/register panes
		// are fixed at open — refreshing them every 100ms is pure waste (the symbol
		// pane re-scans the binary and rebuilds its whole tree each time). So poke
		// just the disassembly and the count while the worker runs.
		disasm_->refresh();
		setCounts();
	} else {
		decodeTimer_->stop();  // first: a throw below must not repeat every tick
		session_.compact();
		refreshAll();          // final tick: everything reflects the completed decode
	}
}

void MainWindow::onOpen() {
	const QString executables = tr("Executables (*.exe *.dll *.so *.so.* *.elf *.bin)");
	const QString all = tr("All files (*)");
	// Linux binaries mostly have no extension, so there everything comes first.
#ifdef Q_OS_WIN
	const QString filters = executables + QStringLiteral(";;") + all;
#else
	const QString filters = all + QStringLiteral(";;") + executables;
#endif
	openPath(QFileDialog::getOpenFileName(this, tr("Open binary"), QString(), filters));
}

void MainWindow::onGotoSubmitted() {
	const QString raw = gotoField_->text().trimmed();
	if (raw.isEmpty()) return;
	bool ok = false;
	// Accept "401000", "0x401000" and "0X401000" — hex either way; a decimal
	// address is never what someone types into a disassembler.
	const QString digits = raw.startsWith(QLatin1String("0x"), Qt::CaseInsensitive)
		? raw.mid(2) : raw;
	const qulonglong vaddr = digits.toULongLong(&ok, 16);
	if (!ok) {
		setStatus(tr("\"%1\" is not a hex address.").arg(raw));
		return;
	}
	jumpTo(vaddr);
	gotoField_->clearFocus();
}

void MainWindow::jumpTo(uint64_t vaddr) {
	const QString addr = QStringLiteral("0x%1").arg(vaddr, 8, 16, QLatin1Char('0'));
	if (disasm_->navigateTo(vaddr))
		setStatus(tr("Jumped to %1").arg(addr));
	else
		setStatus(tr("%1 is not in the decoded code.").arg(addr));
}

void MainWindow::onRecompile() {
	const auto edits = disasm_->pendingEdits();
	const std::string result = session_.applyPatches(edits);
	setStatus(QString::fromStdString(result));
	// Assembler backend is a stub: edits stay pending, so leave the action live.
}

void MainWindow::onSettings() {
	SettingsDialog dlg(settings_, this);
	if (dlg.exec() == QDialog::Accepted) {
		const QString oldTheme = settings_.theme;
		settings_ = dlg.settings();
		settings_.save();
		if (settings_.theme != oldTheme)
			applyTheme();
		applyAiVisibility();
		setStatus(tr("Settings saved."));
	}
}

void MainWindow::onEditsChanged() {
	recompileAct_->setEnabled(disasm_->hasPendingEdits());
}

void MainWindow::setCounts() {
	if (!session_.loaded()) {
		countLabel_->clear();
		return;
	}
	// A stub decoder's rows are runs of raw bytes, not instructions.
	if (const size_t raw = session_.rawByteCount())
		countLabel_->setText(tr("%1 bytes (raw)").arg(raw));
	else
		countLabel_->setText(tr("%n instr", "", static_cast<int>(session_.rowCount())));
}

void MainWindow::refreshAll() {
	disasm_->refresh();
	symbols_->refresh();
	registers_->refresh();
	stack_->refresh();
	memory_->refresh();

	central_->setCurrentWidget(session_.loaded()
		? static_cast<QWidget*>(disasm_) : static_cast<QWidget*>(welcome_));

	// Nothing to navigate before a binary loads: hide the sidebar and disable the
	// address field rather than presenting two empty controls on the welcome
	// screen. Both come back on their own when a file opens.
	const bool loaded = session_.loaded();
	gotoField_->setEnabled(loaded);
	sidebarAct_->setEnabled(loaded);
	symbolsDock_->toggleViewAction()->setEnabled(loaded);
	applySidebar();

	setCounts();

	if (loaded) {
		archLabel_->setText(tr("%1 · %2")
			.arg(QString::fromStdString(session_.format()),
			     QString::fromStdString(session_.architecture())));
		// "[*]" is Qt's modified-marker placeholder; doubled, it is shown as written.
		setWindowTitle(tr("voidwalk — %1").arg(visibleText(QString::fromStdString(session_.filePath()))
			.replace(QStringLiteral("[*]"), QStringLiteral("[*][*]"))));
	} else {
		archLabel_->clear();
		setWindowTitle(tr("voidwalk"));
	}
}

void MainWindow::applySidebar() {
	symbolsDock_->setVisible(session_.loaded() && sidebarAct_->isChecked());
}

// Paths and error messages end up here, so every one goes through visibleText().
void MainWindow::setStatus(const QString& msg) {
	statusBar()->showMessage(visibleText(msg));
}

} // namespace gui
