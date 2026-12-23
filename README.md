<img src="assets/banner.svg" alt="voidwalk: disassembler and binary analysis for ELF and PE files. Three lines of machine code bytes turn into LEA, MOV and CALL instructions." width="100%">

voidwalk reads ELF and PE executables and shows you the x86 or x86-64 instructions inside them. It has its own disassembler, written from scratch with no disassembly library, and you can use it from the command line, a terminal UI or a Qt 6 desktop app.

[![Latest release](https://img.shields.io/github/v/release/mnaomii/voidwalk?color=35D0E6&labelColor=0E0B16)](https://github.com/mnaomii/voidwalk/releases/latest)
![C++20](https://img.shields.io/badge/C%2B%2B-20-7B4BC4?labelColor=0E0B16)
![Platforms: Linux and Windows](https://img.shields.io/badge/platforms-Linux%20%7C%20Windows-35D0E6?labelColor=0E0B16)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-FF3DF2?labelColor=0E0B16)](LICENSE)

![The voidwalk desktop app with /bin/ls open: a symbol sidebar on the left, colored disassembly in the middle, registers on the right and a hex view of the file along the bottom.](assets/gui.png)

It started as a way to learn how executables and machine code work, and is growing into a static and dynamic analysis toolkit for reverse engineers and security researchers. It is in active development. Today it does static analysis only.

## Quick start

On x86-64 Linux, download the static binary from the [latest release](https://github.com/mnaomii/voidwalk/releases/latest). It is the command line version only, with no terminal UI or desktop app.

```sh
url=https://github.com/mnaomii/voidwalk/releases/latest/download
curl -LO $url/voidwalk-linux-x86_64
curl -LO $url/voidwalk-linux-x86_64.sha256
sha256sum -c voidwalk-linux-x86_64.sha256
chmod +x voidwalk-linux-x86_64
./voidwalk-linux-x86_64 --print /bin/ls
```

The first lines of output for `/bin/ls` on Debian 13:

```text
00004740:  48 8d 0d 21 6f 01 00     LEA         RCX, [RIP + 0x16f21]
00004747:  ba 17 10 00 00           MOV         EDX, 0x1017
0000474c:  48 8d 35 b6 87 01 00     LEA         RSI, [RIP + 0x187b6]
00004753:  48 8d 3d b8 87 01 00     LEA         RDI, [RIP + 0x187b8]
0000475a:  e8 91 fb ff ff           CALL        0x42f0
```

On Windows, or for the terminal UI and desktop app, [build from source](#build-from-source). Release v0.1.0 does not name AES and SHA instructions yet; a source build does.

## What it does

### Loading files

- Tells ELF and PE apart by their magic bytes
- Reads sections from ELF (32 and 64 bit) and PE (PE32 and PE32+)
- Detects the architecture: x86, x86-64, ARM32 or AArch64
- Maps the file into memory and checks the bounds of every read

### Disassembling

- Decodes x86 and x86-64, including x87, MMX, SSE, AVX, AES and SHA
- Disassembles `.text` sections in ELF and executable sections in PE
- Resolves branch and call targets to absolute addresses, and shows the raw bytes of every instruction
- On `/bin/ls` (x86-64, Debian 13), all 22,523 instructions start at the same addresses as in GNU `objdump`

<details>
<summary>Instruction coverage in detail</summary>

| Group | Covered |
|---|---|
| Prefixes | `LOCK`, `REP`/`REPNE`, `BND`, `NOTRACK`, segment overrides |
| One-byte opcodes | The full map, including extension groups and the x87 FPU |
| `0F` map | `Jcc`, `SETcc`, `CMOVcc`, `MOVZX`/`MOVSX`, bit operations, `SYSCALL` and more, plus `ENDBR32`/`ENDBR64` |
| SIMD | MMX, SSE to SSE4.2 (mandatory `66`/`F2`/`F3` forms, `0F 38` and `0F 3A` maps), 3DNow! |
| Crypto | AES, SHA, PCLMULQDQ |
| VEX | AVX, AVX2, FMA, BMI1, BMI2 |
| Long mode | REX, `R8` to `R15`, RIP-relative addressing, 64-bit operand defaults |

AVX-512 (EVEX) instructions are decoded to the right length but shown as `(unknown)`.

</details>

### Three interfaces

| Interface | What you get |
|---|---|
| Command line | Disassembly to the terminal and to files, a hex dump with an ASCII column, and JSON export |
| Terminal UI | Disassembly, symbol, memory, register and stack panes. You can open another file without restarting |
| Desktop app | Syntax-colored disassembly, a symbol sidebar, a hex view of the whole file, a registers pane, go to address, drag and drop, and dark and light themes |

In the desktop app's sidebar, call targets and the entry point jump to code, and strings open in the memory view. Function names such as `sub_0042F0` are generated from addresses, because symbol tables are not read yet. The terminal UI and desktop app both list MMX, SSE, AVX and AVX-512 register groups, but there are no real register or stack values until there is a debugger. Each symbol list stops at 50,000 functions and 50,000 strings, and says so.

## Usage

```text
voidwalk                              open the desktop app
voidwalk --gui [binary]               open the desktop app, optionally loading <binary>
voidwalk [--tui] <binary>             open the terminal UI
voidwalk --tui                        open the terminal UI and pick a file there
voidwalk --print <binary> [out...]    disassemble to stdout (and to each extra file given)
voidwalk --dump-hex <binary>          hex dump
voidwalk --json <binary>              sections and disassembly as one JSON document
voidwalk --help                       show usage
```

The format and architecture are detected from the file, so there is no flag for them. Every error exits with status 1, including a file with no code or an architecture that cannot be decoded yet. For example, `voidwalk --print /bin/ls listing.asm` writes the disassembly to the terminal and to `listing.asm`.

<details>
<summary>JSON output</summary>

Addresses are hex strings. A trimmed excerpt for `/bin/ls`:

```json
{"schemaVersion":1,"voidwalkVersion":"0.1.0","format":"ELF","architecture":"x86_64","entryPoint":"0x6760",
"sections":[{"name":".text","address":"0x4740","size":91566}],
"instructions":[{"address":"0x4740","bytes":"48 8d 0d 21 6f 01 00","mnemonic":"LEA","operands":"RCX, [RIP + 0x16f21]"}]}
```

Output gets very large on big binaries: a 36 MB executable gives about 500 MB of JSON and uses about 770 MB of memory.

</details>

### Keyboard and mouse

| Action | Terminal UI | Desktop app |
|---|---|---|
| Open a file | <kbd>Ctrl</kbd>+<kbd>O</kbd> or <kbd>o</kbd> | <kbd>Ctrl</kbd>+<kbd>O</kbd>, or drag and drop |
| Follow a call or jump | <kbd>Ctrl</kbd>+click | <kbd>Ctrl</kbd>+click |
| Go back or forward | <kbd>Alt</kbd>+<kbd>←</kbd>/<kbd>→</kbd>, or <kbd>-</kbd>/<kbd>=</kbd> | <kbd>Alt</kbd>+<kbd>←</kbd>/<kbd>→</kbd>, or mouse side buttons |
| Go to an address | <kbd>g</kbd> or <kbd>Ctrl</kbd>+<kbd>G</kbd> | Address field in the toolbar |
| Show or hide the symbol sidebar | <kbd>Ctrl</kbd>+<kbd>B</kbd> | <kbd>Ctrl</kbd>+<kbd>B</kbd> |
| Filter symbols | <kbd>/</kbd> | Filter box |
| Move between panes | <kbd>Tab</kbd> or <kbd>Shift</kbd>+<kbd>Tab</kbd> | |
| Switch registers and stack | <kbd>[</kbd> or <kbd>]</kbd> | Tabs |
| Open the menu bar | <kbd>F10</kbd> | |
| Quit | <kbd>q</kbd> or <kbd>Ctrl</kbd>+<kbd>Q</kbd> | File menu |

## Build from source

You need CMake 3.21 or newer and a C++20 compiler with `<format>` and `std::jthread`: GCC 13+, Visual Studio 2022, or Clang with a standard library that has both.

| Dependency | Needed for | How to get it |
|---|---|---|
| [FTXUI](https://github.com/ArthurSonzogni/FTXUI) 6.1.9 | Terminal UI | Downloaded automatically if not installed (needs `git` and network access) |
| Qt 6 (Widgets, Svg) | Desktop app | `qt6-base-dev qt6-svg-dev` on Debian or Ubuntu. On Windows, set `CMAKE_PREFIX_PATH` to your Qt install |

```sh
git clone https://github.com/mnaomii/voidwalk.git
cd voidwalk
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --parallel
```

Binaries are written to `exec/`. If you don't have Qt, add `-DVOIDWALK_BUILD_GUI=OFF` to the first `cmake` command. A Visual Studio solution is also included in [`.vs-project/`](.vs-project).

<details>
<summary>CMake options</summary>

| Option | Default | Effect |
|---|---|---|
| `VOIDWALK_BUILD_GUI` | `ON` | Qt 6 desktop app |
| `VOIDWALK_BUILD_TUI` | `ON` | FTXUI terminal UI |
| `VOIDWALK_BUILD_TESTS` | `ON` | `voidwalk-tests` binary |
| `VOIDWALK_SANITIZE` | `OFF` | AddressSanitizer and UndefinedBehaviorSanitizer (AddressSanitizer only with MSVC) |
| `VOIDWALK_WERROR` | `OFF` | Treat warnings as errors |

</details>

## Architecture

```mermaid
graph TD
    main["main.cpp<br/>picks a frontend from the arguments"]
    cli["cli/<br/>frontend"]
    tui["tui/<br/>frontend"]
    gui["gui/<br/>frontend"]
    session["analysis_session<br/>view-model and decode thread"]
    dis["disassembler/<br/>ELF and PE readers, code sweep"]
    arch["arch/<br/>one decoder per instruction set"]
    base["address_space, chunk_store<br/>file access and storage"]

    main --> cli & tui & gui
    main --> dis
    tui --> session
    gui --> session
    cli --> dis
    tui --> dis
    gui --> dis
    session --> dis
    dis --> arch
    arch --> base
    dis --> base

    classDef default fill:#0E0B16,stroke:#7B4BC4,stroke-width:2px,color:#F4EEFF
    classDef front fill:#0E0B16,stroke:#FF3DF2,stroke-width:2px,color:#F4EEFF
    classDef core fill:#0E0B16,stroke:#35D0E6,stroke-width:2px,color:#F4EEFF
    class cli,tui,gui front
    class dis,arch core
    linkStyle default stroke:#7B4BC4,stroke-width:2px
```

Arrows point from a part to what it includes. They all point down. Direct uses of `address_space` by the upper layers are left out.

- `arch/` never includes from `disassembler/`. This keeps instruction sets out of the file format readers.
- To add an architecture, write one `Decoder` subclass and add one case to `makeDecoder()`.
- File format and architecture are separate. `make_disassembler()` picks `ELF_Disassembler` or `PE_Disassembler` from the magic bytes. Each reader turns its own machine number into an `Arch`, and everything after that works from the enum.
- Opcode maps are `constexpr` tables built at compile time, shared by the decoder and the text output.
- `voidwalk::Session` owns the background decode thread. `gui::Session` and `tui::Session` extend it with presentation.
- Includes are relative to `src/` (or the repository root for `tests/`). No include uses `../`.

The `tests/` folder mirrors `src/`.

## Tests

```sh
cmake -B build -DCMAKE_BUILD_TYPE=Release -DVOIDWALK_BUILD_GUI=OFF -DVOIDWALK_BUILD_TUI=OFF
cmake --build build --config Release --target voidwalk-tests
ctest --test-dir build --build-config Release --output-on-failure
```

The suite needs neither Qt nor FTXUI and has more than 200 checks. They cover the file reader, ELF and PE parsing, IA-32 and AMD64 decoding, whole-sweep integrity, malformed input, the threaded decode and a real system binary. Test inputs are generated when the suite runs.

CI runs the suite on Ubuntu and Windows on every push. Crash-isolated checks, including the concurrency ones, are skipped on Windows. For conclusive memory-safety results, configure with `-DVOIDWALK_SANITIZE=ON`.

## Opening untrusted files

voidwalk only reads the binary and never runs it. Section sizes, counts and offsets are checked against the real file size, and control characters in file names and error messages are shown as text. The build turns on the compiler's hardening options where they are supported. If a file still crashes voidwalk or makes it use far too much memory, please [open an issue](https://github.com/mnaomii/voidwalk/issues).

## Status and roadmap

Linux and Windows are tested in CI. macOS is untested.

The command line, terminal UI, desktop app, ELF and PE parsing, IA-32 and AMD64 decoding and the test suite are in place. These do not work yet:

| Missing | What happens now |
|---|---|
| Debugger | Run and step controls are there but disabled; the register and stack panes have no values to show |
| AI code explanations | The desktop app has an assistant pane and settings (off by default), but no backend |
| Editing instructions | You can edit them in the desktop app, but they cannot be reassembled |
| ARM32 and AArch64 decoding | Files are detected. The desktop app shows their raw bytes; `--print` and `--json` report an error |
| AVX-512 names | Shown as `(unknown)` |
| Symbol and import tables | Not read |

The goal is a complete static and dynamic analysis toolkit, usable from the command line, the terminal and the desktop.

- [ ] Debugger and dynamic tracer: breakpoints, stepping, instruction tracing, branch and import-call logging, memory-access monitoring
- [ ] ARM32 and AArch64 decoding
- [ ] Emulation for foreign architectures, so that (for example) an ARM program can be stepped through on an x86 machine, and the reverse
- [ ] Control-flow view: basic blocks and branch targets as a jump tree, on the command line and as a zoomable view in the desktop app
- [ ] Opt-in AI explanations of the disassembly on screen
- [ ] Program-header fallback for stripped ELF binaries
- [ ] DWARF debug info
- [ ] PE `.reloc` and `.pdata` support
- [ ] Simulated stack view
- [ ] Export an analysis report to a file
- [ ] Lower memory use

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
