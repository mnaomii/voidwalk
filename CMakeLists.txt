cmake_minimum_required(VERSION 3.21)

project(voidwalk
    VERSION 0.1.0
    DESCRIPTION "Binary analysis tool for ELF and PE executables"
    LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# The single voidwalk binary dispatches by argv[1]: --gui, or --tui/<binary>. Each
# frontend is compiled in only when its option is ON. The test suite is a SEPARATE
# executable (voidwalk-tests) so it builds and runs with neither Qt nor FTXUI - that is
# what CI compiles.
option(VOIDWALK_BUILD_TUI   "Compile the FTXUI terminal frontend into voidwalk" ON)
option(VOIDWALK_BUILD_GUI   "Compile the Qt6 GUI frontend into voidwalk"        ON)
option(VOIDWALK_BUILD_TESTS "Build the standalone voidwalk-tests binary"        ON)

enable_testing()

# Sanitizers are set up further down; declared here because hardening depends on it.
option(VOIDWALK_SANITIZE "Build with AddressSanitizer + UndefinedBehaviorSanitizer" OFF)

# ---------------------------------------------------------------------------
# Hardening. voidwalk parses hostile files, so every object in it, FTXUI included,
# gets what the compiler offers against a memory-safety bug being exploitable. Each
# flag is checked first where support varies. It has to come before FetchContent.
# ---------------------------------------------------------------------------
if(MSVC)
    # /sdl turns "deprecated CRT function" (getenv, fopen) into an error without this.
    add_compile_definitions(_CRT_SECURE_NO_WARNINGS)
    add_compile_options(/sdl /guard:cf)
    add_link_options(/guard:cf)
    if(CMAKE_CXX_COMPILER_ARCHITECTURE_ID STREQUAL "x64")
        add_link_options(/CETCOMPAT)
    endif()
else()
    include(CheckCXXCompilerFlag)
    include(CheckLinkerFlag)
    include(CheckPIESupported)

    check_pie_supported()
    set(CMAKE_POSITION_INDEPENDENT_CODE ON)

    # libstdc++ bounds and precondition checks; ignored by other standard libraries.
    add_compile_definitions(_GLIBCXX_ASSERTIONS)
    # Needs optimisation, and gets in the way of ASan.
    if(NOT VOIDWALK_SANITIZE)
        add_compile_options(
            "$<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-U_FORTIFY_SOURCE;-D_FORTIFY_SOURCE=3>")
    endif()

    check_cxx_compiler_flag(-fstack-protector-strong VOIDWALK_HAS_STACK_PROTECTOR)
    if(VOIDWALK_HAS_STACK_PROTECTOR)
        add_compile_options(-fstack-protector-strong)
    endif()
    check_cxx_compiler_flag(-fcf-protection=full VOIDWALK_HAS_CF_PROTECTION)   # x86 CET
    if(VOIDWALK_HAS_CF_PROTECTION)
        add_compile_options(-fcf-protection=full)
    endif()
    foreach(flag IN ITEMS relro now noexecstack)
        check_linker_flag(CXX "-Wl,-z,${flag}" VOIDWALK_HAS_Z_${flag})
        if(VOIDWALK_HAS_Z_${flag})
            add_link_options("-Wl,-z,${flag}")
        endif()
    endforeach()
endif()

# Mirror the Visual Studio projects, which all set <OutDir>exec</OutDir>. On
# multi-config generators CMake appends the config name unless each config is
# pinned explicitly.
set(VOIDWALK_EXEC_DIR "${CMAKE_SOURCE_DIR}/exec")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${VOIDWALK_EXEC_DIR}")
foreach(config IN LISTS CMAKE_CONFIGURATION_TYPES)
    string(TOUPPER "${config}" config_upper)
    set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_${config_upper} "${VOIDWALK_EXEC_DIR}")
endforeach()

# ---------------------------------------------------------------------------
# voidwalk-core — the analysis core shared by every frontend.
#
# Two tiers, and the dependency only ever points down:
#
#   src/address_space.*     raw mapped-file byte access; depends on nothing
#   src/arch/               instruction sets behind the Decoder interface
#   src/disassembler/       ELF/PE containers + the .text sweep
#
# src/arch/ must never include anything from src/disassembler/. That is the rule
# that keeps an instruction set out of the container parser, which is where the x86
# decoder used to live.
# ---------------------------------------------------------------------------

add_library(voidwalk-core STATIC
    src/address_space.cpp
    # arch tier - instruction sets. Depends on address_space only.
    src/arch/decoder.cpp
    src/arch/x86_64/x86_64_decoder.cpp
    src/arch/x86_64/x86_64_tables.cpp
    src/arch/arm32/arm32_decoder.cpp
    src/arch/aarch64/aarch64_decoder.cpp
    # disassembler tier - containers and the sweep. Depends on arch.
    src/disassembler/disassembler.cpp
    src/disassembler/format/elf/elf_disassembler.cpp
    src/disassembler/format/pe/pe_disassembler.cpp
    # frontend seam - the shared view-model both gui::Session and tui::Session extend
    src/analysis_session.cpp)

# Exactly two include roots, and every #include in the project is written relative
# to one of them - no "../" anywhere. src/ is the product root, so a header moving
# between tiers changes only its own path, never the includes inside it; the source
# root is on the list purely so the test tree can say "tests/...".
target_include_directories(voidwalk-core PUBLIC
    "${CMAKE_SOURCE_DIR}/src"
    "${CMAKE_SOURCE_DIR}")

# The core (AddressSpace mutex) and every frontend (the decode worker runs on a
# std::jthread) need the platform threading library. Linking it PUBLIC on the core
# propagates to voidwalk and voidwalk-tests. No-op on MSVC; -pthread on GNU/Linux.
find_package(Threads REQUIRED)
target_link_libraries(voidwalk-core PUBLIC Threads::Threads)

# `--json` reports the version; project() above is its only copy.
target_compile_definitions(voidwalk-core PUBLIC VOIDWALK_VERSION="${PROJECT_VERSION}")

# ---------------------------------------------------------------------------
# voidwalk — one executable that bundles every frontend. src/main.cpp routes
# by argv[1]:
#   voidwalk --gui                -> Qt6 GUI     (needs VOIDWALK_BUILD_GUI)
#   voidwalk --tui <bin> | <bin>  -> FTXUI TUI   (needs VOIDWALK_BUILD_TUI)
# ---------------------------------------------------------------------------

add_executable(voidwalk
    src/main.cpp
    src/machine_info.hpp)
# app.rc is a Windows resource script (the app icon). It is only meaningful with an RC
# compiler, so keep it off non-Windows configures - otherwise a Linux/macOS `cmake -B build`
# fails at generation on an unknown RC source, which would break CI before it builds anything.
if(WIN32)
    target_sources(voidwalk PRIVATE src/app.rc)
endif()
if(MSVC)
    target_sources(voidwalk PRIVATE src/app.manifest)   # UTF-8 argv and paths
endif()
target_link_libraries(voidwalk PRIVATE voidwalk-core)

# --- TUI (FTXUI) -----------------------------------------------------------
if(VOIDWALK_BUILD_TUI)
    # Prefer an FTXUI already provided by a package manager (the vcpkg.json
    # manifest pins it). Fall back to fetching the matching tag so a bare
    # `cmake -B build` works with no package manager installed at all.
    find_package(ftxui 6.1.9 QUIET)

    if(NOT ftxui_FOUND)
        message(STATUS "FTXUI not found locally; fetching v6.1.9")
        include(FetchContent)
        FetchContent_Declare(ftxui
            GIT_REPOSITORY https://github.com/ArthurSonzogni/FTXUI.git
            GIT_TAG 5cfed50702f52d51c1b189b5f97f8beaf5eaa2a6)   # v6.1.9
        set(FTXUI_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
        set(FTXUI_BUILD_DOCS OFF CACHE BOOL "" FORCE)
        set(FTXUI_BUILD_TESTS OFF CACHE BOOL "" FORCE)
        FetchContent_MakeAvailable(ftxui)
    endif()

    target_sources(voidwalk PRIVATE
        src/tui/session.cpp
        src/tui/syntax.cpp
        src/tui/widgets.cpp
        src/tui/panes/disassembly_pane.cpp
        src/tui/panes/symbols_pane.cpp
        src/tui/panes/registers_pane.cpp
        src/tui/panes/stack_pane.cpp
        src/tui/panes/memory_pane.cpp
        src/tui/tui_main.cpp
        src/tui/ui.cpp)

    # Gates the TUI include + default dispatch in src/main.cpp.
    target_compile_definitions(voidwalk PRIVATE VOIDWALK_WITH_TUI)

    target_link_libraries(voidwalk PRIVATE
        ftxui::screen
        ftxui::dom
        ftxui::component)
endif()

# --- GUI (Qt6) -------------------------------------------------------------
# On by default. Qt is the one dependency CMake cannot fetch for you: install
# qt6-base-dev / qt6-svg-dev, or turn it off with -DVOIDWALK_BUILD_GUI=OFF.
if(VOIDWALK_BUILD_GUI)
    find_package(Qt6 REQUIRED COMPONENTS Widgets Svg)

    # The voidwalk target already exists at this point, so
    # qt_standard_project_setup()'s variable tweaks would arrive too late to
    # affect it. Enable Qt autogen (moc/uic/rcc) on the target directly. AUTORCC
    # is what processes src/gui/rsrc/mainWindow.qrc; without it the build still
    # links but every toolbar icon (icons.cpp reads ":/icons/<name>.svg") fails
    # to load at runtime.
    set_target_properties(voidwalk PROPERTIES
        AUTOMOC ON
        AUTOUIC ON
        AUTORCC ON)

    target_sources(voidwalk PRIVATE
        src/gui/gui_main.cpp
        src/gui/session.cpp
        src/gui/symbols.cpp
        src/gui/main_window.cpp
        src/gui/welcome_widget.cpp
        src/gui/ai/ai_client.cpp
        src/gui/dialogs/settings_dialog.cpp
        src/gui/panes/ai_chat_pane.cpp
        src/gui/panes/column_fit.cpp
        src/gui/panes/disasm_delegate.cpp
        src/gui/panes/disassembly_pane.cpp
        src/gui/panes/memory_pane.cpp
        src/gui/panes/registers_pane.cpp
        src/gui/panes/stack_pane.cpp
        src/gui/panes/symbols_pane.cpp
        src/gui/theme/icons.cpp
        src/gui/theme/theme.cpp
        src/gui/theme/theme_manager.cpp
        src/gui/rsrc/mainWindow.qrc)

    # The superseded first pass lives in src/gui/legacy/ (mainWindow.{h,cpp},
    # mainGUI.cpp, mainWindow.ui). It is kept for reference and deliberately not
    # compiled; do not add it back without reviving the .ui.

    # Gates the GUI include + "--gui" dispatch in src/main.cpp.
    target_compile_definitions(voidwalk PRIVATE VOIDWALK_WITH_GUI)

    target_link_libraries(voidwalk PRIVATE
        Qt6::Widgets
        Qt6::Svg)
    if(WIN32)
        target_link_libraries(voidwalk PRIVATE crypt32)   # DPAPI, for the stored API key
    endif()

    # NOTE: intentionally NOT WIN32_EXECUTABLE. The bundled binary is a console
    # app so the TUI and test modes have a console; the trade-off is that on
    # Windows the --gui mode also gets a console window behind it.
endif()

# ---------------------------------------------------------------------------
# voidwalk-tests — the test runner. Links ONLY voidwalk-core (no Qt, no FTXUI),
# so `cmake -B build -DVOIDWALK_BUILD_GUI=OFF -DVOIDWALK_BUILD_TUI=OFF` builds
# and runs it on a bare CI machine. The suites synthesise their own ELF/PE/code
# fixtures at runtime, so nothing under .testing/ is needed.
#
#   cmake --build build --target voidwalk-tests
#   ctest --test-dir build --output-on-failure
# ---------------------------------------------------------------------------
if(VOIDWALK_BUILD_TESTS)
    # One translation unit per suite, so they compile in parallel and editing one
    # check does not rebuild the rest. tests/framework/ stays header-only: it is
    # shared fixtures and the check macros, not suite bodies.
    add_executable(voidwalk-tests
        tests/main.cpp
        tests/runner.cpp
        tests/address_space/address_space_tests.cpp
        tests/arch/x86_64/amd64_tests.cpp
        tests/arch/x86_64/ia32_tests.cpp
        tests/cli/json_output_tests.cpp
        tests/concurrency/async_decode_tests.cpp
        tests/disassembler/elf_sections_tests.cpp
        tests/disassembler/loader_tests.cpp
        tests/disassembler/pe_sections_tests.cpp
        tests/disassembler/sweep_tests.cpp
        tests/integration/real_binary_tests.cpp
        tests/robustness/malformed_tests.cpp
        src/machine_info.hpp)
    target_link_libraries(voidwalk-tests PRIVATE voidwalk-core)

    add_test(NAME voidwalk-tests COMMAND voidwalk-tests)

    # The CLI and TUI, as their own runner: they need their own headers, and the
    # widget and screen checks need FTXUI.
    add_executable(voidwalk-frontend-tests
        tests/cli/main.cpp
        tests/cli/cli_tests.cpp
        tests/tui/session_tests.cpp
        src/tui/session.cpp)
    target_link_libraries(voidwalk-frontend-tests PRIVATE voidwalk-core)
    if(VOIDWALK_BUILD_TUI)
        target_sources(voidwalk-frontend-tests PRIVATE
            tests/tui/ui_tests.cpp
            src/tui/syntax.cpp
            src/tui/widgets.cpp
            src/tui/panes/disassembly_pane.cpp
            src/tui/panes/symbols_pane.cpp
            src/tui/panes/registers_pane.cpp
            src/tui/panes/stack_pane.cpp
            src/tui/panes/memory_pane.cpp
            src/tui/ui.cpp)
        target_compile_definitions(voidwalk-frontend-tests PRIVATE VOIDWALK_WITH_TUI)
        target_link_libraries(voidwalk-frontend-tests PRIVATE
            ftxui::screen ftxui::dom ftxui::component)
    endif()
    add_test(NAME voidwalk-frontend-tests COMMAND voidwalk-frontend-tests)
    # "--target voidwalk-tests" keeps building everything ctest runs.
    add_dependencies(voidwalk-tests voidwalk-frontend-tests)

    # Exit codes and messages of the binary itself. Not with the GUI in it: some of
    # these command lines would open a window.
    if(NOT VOIDWALK_BUILD_GUI)
        add_dependencies(voidwalk-tests voidwalk)
        add_test(NAME voidwalk-dispatch COMMAND ${CMAKE_COMMAND}
            -DVOIDWALK=$<TARGET_FILE:voidwalk> -DWORK=${CMAKE_BINARY_DIR}
            -P "${CMAKE_SOURCE_DIR}/tests/cli/dispatch.cmake")
    endif()
endif()

# ---------------------------------------------------------------------------
# Sanitizers.
#
# The robustness suite asks "does this malformed binary crash us?", and a plain
# build can only answer that for faults that actually fault - reading
# instructionBytes[-1] reads adjacent stack and looks like a pass. Under ASan/UBSan
# the same input aborts and the check fails, which is the point.
#
#   cmake -B build -DVOIDWALK_SANITIZE=ON -DVOIDWALK_BUILD_GUI=OFF -DVOIDWALK_BUILD_TUI=OFF
#   cmake --build build --target voidwalk-tests
#   ./exec/voidwalk-tests
#
# -fno-sanitize-recover=all is not optional here: UBSan otherwise prints a diagnostic
# and continues, so an out-of-bounds index lands in the log while the check still
# passes. With it, detected UB aborts and the suite sees the failure.
#
# MSVC has /fsanitize=address but no UBSan and no -fno-sanitize-recover equivalent,
# so ASan alone is applied there.
# ---------------------------------------------------------------------------
if(VOIDWALK_SANITIZE)
    if(MSVC)
        set(VOIDWALK_SAN_FLAGS /fsanitize=address)
        message(STATUS "Sanitizers: ASan (MSVC has no UBSan)")
    else()
        set(VOIDWALK_SAN_FLAGS
            -fsanitize=address,undefined
            -fno-sanitize-recover=all
            -fno-omit-frame-pointer)
        message(STATUS "Sanitizers: ASan + UBSan, halting on first error")
    endif()

    # PUBLIC on the core: both voidwalk and voidwalk-tests link it, so the flags reach
    # every target that matters without being repeated. Sanitizers must be applied at
    # compile AND link time, hence both calls.
    target_compile_options(voidwalk-core PUBLIC ${VOIDWALK_SAN_FLAGS})
    target_link_options(voidwalk-core PUBLIC ${VOIDWALK_SAN_FLAGS})
endif()

# ---------------------------------------------------------------------------
# Warnings.
#
# On by default rather than opt-in: several known defects are diagnosed by the
# compiler for free - the discarded std::length_error (-Wunused-value), the varargs
# type mismatch in the immediate-size fallback (-Wformat), the malformed bounds-check
# line in readType (-Wmisleading-indentation), and the by-value PE_Sections parameter
# (-Wunused-parameter).
#
# -Wmissing-field-initializers is turned back OFF deliberately. The opcode tables build
# ~4,500 OpcodeInfo/TableOperand aggregates through the P()/OP() macros, each leaving
# trailing members to be value-initialised on purpose. That produces 4,554 warnings
# against about 70 real ones - a ratio at which nobody reads the output and the whole
# flag gets switched off. Suppressing the one noisy category is what keeps the rest
# usable.
#
# Applied to every target, not just the core: main.cpp, the TUI and the GUI are where
# most of the code lives. Qt and FTXUI arrive through imported targets whose includes
# are SYSTEM, so their headers stay quiet.
# ---------------------------------------------------------------------------
if(MSVC)
    set(VOIDWALK_WARN_FLAGS /W4)
else()
    set(VOIDWALK_WARN_FLAGS -Wall -Wextra -Wno-missing-field-initializers)
endif()

foreach(voidwalk_target voidwalk-core voidwalk voidwalk-tests voidwalk-frontend-tests)
    if(TARGET ${voidwalk_target})
        target_compile_options(${voidwalk_target} PRIVATE ${VOIDWALK_WARN_FLAGS})
    endif()
endforeach()

# Opt-in: make the build fail on a warning. Off by default so a new compiler version
# introducing a new diagnostic cannot break a local build, but worth turning on in CI.
option(VOIDWALK_WERROR "Treat compiler warnings as errors" OFF)
if(VOIDWALK_WERROR)
    foreach(voidwalk_target voidwalk-core voidwalk voidwalk-tests voidwalk-frontend-tests)
        if(TARGET ${voidwalk_target})
            target_compile_options(${voidwalk_target} PRIVATE
                $<IF:$<BOOL:${MSVC}>,/WX,-Werror>)
        endif()
    endforeach()
endif()
