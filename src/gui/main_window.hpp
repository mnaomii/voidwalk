#pragma once
#include "gui/dialogs/settings.hpp"
#include "gui/session.hpp"

#include <QMainWindow>
#include <cstdint>

class QAction;
class QDockWidget;
class QLabel;
class QLineEdit;
class QStackedWidget;
class QTimer;

namespace gui {

class DisassemblyPane;
class RegistersPane;
class StackPane;
class MemoryPane;
class AiChatPane;
class SymbolsPane;
class WelcomeWidget;

// Top-level window for voidwalk-gui. Owns the Session view-model and the panes,
// wires the toolbar/menus, and fans a single refreshAll() out to every pane
// after any state change (Open today; debugger steps later).
//
// Appearance: applyTheme() (Fusion + palette + QSS via ThemeManager) runs at
// startup and whenever the theme changes in Settings. Icons come from the
// recolorable SVG set in :/icons (theme/icons.h). The central widget is a
// stack: WelcomeWidget until a binary loads, DisassemblyPane after.
//
// Layout: the symbol sidebar is a left dock (toggle at the head of the toolbar
// and in the View menu, Ctrl+B), so navigation is a visible list rather than a
// dialog; the toolbar keeps a narrow field for raw addresses only. Registers /
// Stack / AI stay tabbed on the right, Memory across the bottom.
//
// Action reality check: Open, Recompile, Settings, symbol navigation and the
// AI-pane toggle are real. The debugger transport (Run/Step/Step Over/Continue/
// Pause/Reset) does not exist yet, so those actions are disabled and their
// tooltips say so.
//
// A file is opened on a worker (Session::beginOpen), so the window never blocks on
// it: openTimer_ collects the result, Esc or another open cancels it.
class MainWindow : public QMainWindow {
	Q_OBJECT
public:
	explicit MainWindow(QWidget* parent = nullptr);

	// Starts loading a binary, replacing the current one once it is parsed. Safe to
	// call with an empty path (no-op). Errors surface in the status bar, not a dialog.
	void openPath(const QString& path);

	// The mapped file can no longer be read (voidwalk::FileChanged): drop the binary
	// and offer to open it again. Safe to call from a paint event, and repeatedly.
	void fileFailed();
	// An exception nothing else caught: say so and carry on.
	void reportError(const QString& what);

protected:
	// A file dropped anywhere on the window opens it. Only a local regular file is
	// accepted, so a directory or FIFO never reaches the loader.
	void dragEnterEvent(QDragEnterEvent* event) override;
	void dropEvent(QDropEvent* event) override;
	// Installed on qApp: the mouse's back/forward side buttons are Back/Forward
	// anywhere in this window, as in a browser.
	bool eventFilter(QObject* watched, QEvent* event) override;
	void closeEvent(QCloseEvent* event) override;   // asks about pending edits
	void changeEvent(QEvent* event) override;       // on activation: changed on disk?

private slots:
	void onOpen();
	void onOpenTick();        // collects the open worker's result
	void onCancelOpen();
	void onFileFailed();
	void checkFileOnDisk();
	void onRecompile();
	void onSettings();
	void onEditsChanged();
	void onGotoSubmitted();   // toolbar address field -> disasm_->navigateTo()
	// Decode poll, every decodeTimer_ interval (100 ms) while a sweep runs.
	//
	// Protocol, in order: ingest the rows published since the last tick; while the
	// worker is still going refresh ONLY the disassembly and the counters, because
	// the other panes are fixed at open and the symbol scan is a full walk of every
	// row. On the tick that sees the worker stopped, compact the stores - this is
	// the one moment the UI thread is provably the only reader - then refresh
	// everything and stop the timer.
	void onDecodeTick();

private:
	void buildActions();
	void buildToolBar();
	void buildMenus();
	void buildDocks();
	void applyTheme();        // Fusion + palette + QSS + icon recolor
	void applyAiVisibility(); // show/hide the AI dock per settings_.aiEnabled
	void refreshAll();
	void setStatus(const QString& msg);
	void setCounts();         // status-bar symbol/instruction counters
	void applySidebar();      // the user's choice, and only once something is loaded
	void jumpTo(uint64_t vaddr);
	// True when there are no pending edits or the user agrees to lose them.
	bool confirmDiscard();
	// Asks whether to open `path` again, `why` saying what happened to it.
	void offerReload(const QString& path, const QString& why);

	Session session_;
	AppSettings settings_;

	QStackedWidget* central_ = nullptr;
	WelcomeWidget* welcome_ = nullptr;
	DisassemblyPane* disasm_ = nullptr;
	RegistersPane* registers_ = nullptr;
	StackPane* stack_ = nullptr;
	MemoryPane* memory_ = nullptr;
	AiChatPane* chat_ = nullptr;
	SymbolsPane* symbols_ = nullptr;

	QDockWidget* symbolsDock_ = nullptr;
	QDockWidget* registersDock_ = nullptr;
	QDockWidget* stackDock_ = nullptr;
	QDockWidget* memoryDock_ = nullptr;
	QDockWidget* chatDock_ = nullptr;

	QAction* openAct_ = nullptr;
	QAction* runAct_ = nullptr;
	QAction* stepAct_ = nullptr;
	QAction* stepOverAct_ = nullptr;
	QAction* continueAct_ = nullptr;
	QAction* pauseAct_ = nullptr;
	QAction* resetAct_ = nullptr;
	QAction* recompileAct_ = nullptr;
	QAction* settingsAct_ = nullptr;
	QAction* sidebarAct_ = nullptr; // checkable: shows/hides symbolsDock_
	QAction* backAct_ = nullptr;    // disassembly history, Alt+Left
	QAction* forwardAct_ = nullptr; // Alt+Right
	QAction* cancelAct_ = nullptr;  // Esc, enabled only while a file is opening

	QLineEdit* gotoField_ = nullptr;
	QLabel* countLabel_ = nullptr; // "N instr"
	QLabel* archLabel_ = nullptr;  // format/arch

	QTimer* decodeTimer_ = nullptr; // drives progressive refresh while decoding
	QTimer* openTimer_ = nullptr;   // polls the open worker
	bool fileFailed_ = false;       // fileFailed() already queued for this binary
	bool toldChanged_ = false;      // "changed on disk" already asked for this binary
	bool prompting_ = false;        // the reload question is on screen
};

} // namespace gui

