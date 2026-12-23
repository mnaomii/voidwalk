// voidwalk-frontend-tests: the CLI and the TUI. Same exit contract as voidwalk-tests.
#include "tests/cli/suites.hpp"
#include "tests/framework/base.hpp"

#include <exception>
#include <iostream>

int main() {
	try {
		test_console::init();
		run_cli_tests();
		run_tui_session_tests();
#ifdef VOIDWALK_WITH_TUI
		run_tui_ui_tests();
#endif
		std::cout << "\n  " << Tests::checks - Tests::failures << " of " << Tests::checks << " checks passed, "
		          << Tests::skipped << " skipped.\n";
		return Tests::failures != 0 ? 1 : 0;
	}
	catch (const std::exception& e) {
		std::cerr << "\nFATAL: test run aborted - " << e.what() << "\n";
		return 1;
	}
}
