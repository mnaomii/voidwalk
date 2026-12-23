#include "gui/gui_main.hpp"
#include "gui/theme/theme.hpp"
#include "gui/main_window.hpp"

#include "address_space.hpp"

#include <QApplication>
#include <iostream>

#ifdef _WIN32
#include <windows.h>
#endif

namespace {

// Qt must not see an exception unwind through its event loop, so whatever a slot or
// event handler lets through ends here: a FileChanged (the file shrank on disk
// mid-session) drops the binary and offers a reload, anything else is reported.
struct App : QApplication {
	using QApplication::QApplication;
	gui::MainWindow* window = nullptr;
	bool notify(QObject* receiver, QEvent* event) override {
		try { return QApplication::notify(receiver, event); }
		catch (const voidwalk::FileChanged&) {
			if (window) window->fileFailed();
		}
		catch (const std::exception& e) {
			std::cerr << "voidwalk: " << e.what() << '\n';
			if (window) window->reportError(QString::fromUtf8(e.what()));
		}
		return true;
	}
};

} // namespace

// GUI entry point. Invoked from main/main.cpp's dispatcher for the "--gui" mode
// (guarded by VOIDWALK_WITH_GUI) rather than being a main() of its own, so the
// GUI compiles into the single bundled voidwalk binary next to the TUI and test
// harness. A binary path may be passed as the last argument to open on startup.
namespace gui {

int start(int argc, char** argv) {
#ifdef _WIN32
	// The bundled binary is a console subsystem app so --ui/--run-tests get a
	// console. That would otherwise leave a stray console window sitting behind
	// the GUI, so detach from it here on the --gui path. Harmless when launched
	// from an existing terminal (that console belongs to the parent shell).
	FreeConsole();
#endif

	App app(argc, argv);
	QApplication::setApplicationName(QStringLiteral("voidwalk-gui"));
	QApplication::setOrganizationName(QStringLiteral("voidwalk"));

	// Register the bundled JetBrains Mono (:/fonts) before any widget exists, so
	// monoFont() resolves to it. A no-op when the font resource isn't compiled in
	// (the TTFs aren't shipped) — monoFont() then falls back to host mono fonts.
	registerBundledFonts();

	MainWindow window;
	app.window = &window;
	window.show();

	// In the bundled binary argv[1] is the "--gui" mode flag, so a real file path
	// is only present when there is an argument beyond it. arguments(), not argv:
	// on Windows it reads the wide command line, so any file name survives.
	const QStringList args = app.arguments();
	if (args.size() > 2)
		window.openPath(args.last());

	const int status = app.exec();
	app.window = nullptr;   // the window is destroyed before the application
	return status;
}

} // namespace gui
