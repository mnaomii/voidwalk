#include "address_space.hpp"
#include "disassembler/disassembler.hpp"
#include "disassembler/format/detect.hpp"


//#include "../tests/runner.h"

#ifdef VOIDWALK_WITH_GUI // defined when the Qt6 GUI is compiled into this binary
#include "gui/gui_main.hpp"
#endif

#ifdef VOIDWALK_WITH_TUI // defined when the FTXUI TUI is compiled into this binary
#include "tui/tui_main.hpp"
#endif


// console utils

#include "cli/console.hpp"
#include "cli/term_safe.hpp"

#include <cstdlib>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#endif

#include <memory>
#include <iostream>
#include <string>
#include <exception>
#include <stdexcept>

// The analysis core lives in namespace voidwalk; main() is the one place that
// stitches core and frontends together, so it names what it needs explicitly.
using voidwalk::AddressSpace;
using voidwalk::Disassembler;
using voidwalk::make_disassembler;

// An exception's message as one line. Messages quote paths and file contents, so
// they are made terminal-safe here.
static std::string message(const std::exception& e) {
    return cli::termSafe(e.what());
}

static void printHelp(const char* exe) {
    std::cout <<
        "voidwalk - binary analysis tool for ELF and PE executables.\n"
        "\n"
        "Usage:\n"
        "  " << exe << " [--gui [binary]]              open the GUI (default when no\n"
        "                                       arguments are given)\n"
        "  " << exe << " [--tui] <binary>              open the terminal UI on <binary>\n"
        "  " << exe << " --tui                         open the terminal UI, pick a file there\n"
        "  " << exe << " --print <binary> [out...]     disassemble to stdout, and to each\n"
        "                                       additional file given\n"
        "  " << exe << " --dump-hex <binary>           hex dump of <binary>\n"
        "  " << exe << " --json <binary>               analysis of <binary> as JSON\n"
        "  " << exe << " --help                        this message\n"
        "\n"
        "The binary format (ELF or PE) and its architecture are detected from the\n"
        "file's magic bytes - there is no flag to select them.\n";
}

// Everything main() used to do, minus the exception handling. Kept as its own
// function so main() can be a thin top-level handler rather than one giant try
// block: a throw from any path below lands in exactly one place.
static int run(int argc, char** argv) {

    std::string mode = (argc > 1) ? argv[1] : "--gui";

    // argv[0] is whatever path the shell used to invoke us; the usage lines are
    // unreadable with an absolute one, so show just the program name.
    std::string exe = "voidwalk";
    if (argc > 0 && argv[0] && *argv[0]) {
        const char* base = argv[0];
        for (const char* c = argv[0]; *c; ++c)
            if (*c == '/' || *c == '\\') base = c + 1;
        if (*base) exe = cli::termSafe(base);
    }
    if (mode == "--help" || mode == "-h") {
        printHelp(exe.c_str());
        return 0;
    }

    // A usage error says how to get help; any other failure just says what failed.
    // Both exit 1.
    std::string path;   // the binary for the GUI or TUI; empty when none was named
    try {
        if (mode == "--print" || mode == "--dump-hex" || mode == "--json") {
            cli::start(argc, argv);
            return 0;
        }
        // "--gui [binary]", "--tui [binary]", or a bare "<binary>".
        const bool bare = argc > 1 && (mode.empty() || mode[0] != '-');
        if (!bare && mode != "--tui" && mode != "--gui")
            throw std::invalid_argument("unknown option '" + mode + "'");
        if (bare && argc != 2)
            throw std::invalid_argument("expected a single <binary>");
        if (argc > 3)
            throw std::invalid_argument(mode + " takes at most one <binary>");
        if (bare) path = argv[1];
        else if (argc == 3) path = argv[2];
        if (bare) mode = "--tui";
    }
    catch (const std::invalid_argument& e) {
        std::cerr << "voidwalk: " << message(e) << "\nTry '" << exe << " --help' for usage.\n";
        return 1;
    }
    catch (const std::exception& e) {
        std::cerr << "voidwalk: " << message(e) << "\n";
        return 1;
    }


    // The GUI needs no pre-opened file - it opens one itself via its file
    // dialog, so branch here before AddressSpace touches the path.
    if (mode == "--gui") {
#ifdef VOIDWALK_WITH_GUI
#if defined(__linux__)
        // Without a display Qt does not fail, it aborts.
        auto set = [](const char* name) { const char* v = std::getenv(name); return v && *v; };
        if (!set("DISPLAY") && !set("WAYLAND_DISPLAY") && !set("QT_QPA_PLATFORM")) {
            std::cerr << "voidwalk: no display for the GUI (DISPLAY and WAYLAND_DISPLAY are unset). "
                         "Use --tui, --print or --dump-hex.\n";
            return 1;
        }
#endif
        return gui::start(argc, argv);
#else
        std::cerr << "voidwalk: the GUI is not built into this binary (VOIDWALK_BUILD_GUI). "
                     "Try '" << exe << " --help'.\n";
        return 1;
#endif
    }

    // The TUI opens its target up front, so a bad file is reported on the shell
    // rather than inside the full-screen UI.
    std::shared_ptr<AddressSpace> data;
    std::shared_ptr<Disassembler> disassembler;
    std::string status;
    if (!path.empty()) {
        try {
            data = std::make_shared<AddressSpace>(path);
        }
        catch (const std::exception& e) {
            std::cerr << "voidwalk: " << message(e) << "\n";   // already names the path
            return 1;
        }
        try {
            status = make_disassembler(*data, &disassembler);
        }
        catch (const std::exception& e) {
            // Was a fixed "Corrupt file." with a zero exit status, which reported
            // an unsupported architecture and a truncated header identically - and
            // told the shell the run had succeeded.
            std::cerr << "voidwalk: cannot parse " << cli::termSafe(path) << " - " << message(e) << "\n";
            return 1;
        }
    }
#ifdef VOIDWALK_WITH_TUI
    return tui::start(path, status, data, disassembler);
#else
    std::cerr << "voidwalk: the TUI is not built into this binary (VOIDWALK_BUILD_TUI). "
                 "Try '" << exe << " --help'.\n";
    return 1;
#endif
}

int main(int argc, char** argv) {
#ifdef _WIN32
    // argv and every path are UTF-8 (src/app.manifest); tell the console too, and
    // give it back its own code page on the way out.
    struct Utf8Console {
        UINT previous = GetConsoleOutputCP();
        Utf8Console() { SetConsoleOutputCP(CP_UTF8); }
        ~Utf8Console() { if (previous) SetConsoleOutputCP(previous); }
    } utf8Console;
#endif
    // Last line of defence. An exception that escapes main() is not an error
    // message - it is std::terminate and a SIGABRT, with no indication of what
    // went wrong. The decoder and both UI paths can still throw from places
    // run() does not wrap individually, so catch here rather than abort.
    try {
        return run(argc, argv);
    }
    catch (const std::exception& e) {
        std::cerr << "voidwalk: unhandled error - " << message(e) << "\n";
        return 1;
    }
    catch (...) {
        std::cerr << "voidwalk: unhandled error of unknown type\n";
        return 1;
    }
}
