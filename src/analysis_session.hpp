#pragma once
#include "address_space.hpp"
#include "disassembler/disassembler.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace voidwalk {

// What a section holds, whatever the file calls it: the four lists of Sections.
enum class SectionKind { Text, Data, ReadOnly, Bss };

// One section as the frontends need it. `name` is the file's own, so it is raw untrusted
// bytes: show it only through cli::termSafe or gui::visibleText. A Bss section has no
// bytes in the file, so `offset` is not somewhere to jump to.
struct SectionInfo {
	std::string name;
	SectionKind kind = SectionKind::Text;
	uint64_t offset = 0;
	uint64_t vaddr = 0;
	uint64_t size = 0;
};

// The sections the parser kept, grouped by kind (several of a kind are each listed),
// without the ones it never filled in.
std::vector<SectionInfo> sectionsOf(const Disassembler& disassembler);

// Cross-thread decode state, held behind a shared_ptr so the worker can reference
// it independently of the Session.
//
// `running` is the acquire/release flag readers poll. `note` is the decode's error
// message and `fileChanged` says the error was a FileChanged; both are written
// before `running` is cleared and therefore readable only once `running` reads false.
struct DecodeState {
	std::atomic<bool> running{false};
	std::string note;
	bool fileChanged = false;
};

// The same handoff for a load: beginOpen()'s worker fills it in, then clears `running`.
// On failure `disassembler` is null and `error` says why.
struct OpenState {
	std::atomic<bool> running{true};
	std::string path;
	std::string format;
	std::string error;
	std::shared_ptr<AddressSpace> space;
	std::shared_ptr<Disassembler> disassembler;
};

// Everything a frontend needs from a loaded binary that is not presentation: the
// address space, the disassembler, and the decode worker. Frontends subclass it and
// add only their own view state.
//
// Lifetime rule: disassembler_ holds an AddressSpace&, so space_ and disassembler_
// are always replaced together. adopt() is the only thing that does so.
class Session {
public:
	// What a frontend's symbol list may hold: at most this many functions and this many
	// strings, read from at most this much of each data section and of all of them.
	static constexpr size_t kMaxSymbols = 50000;
	static constexpr uint64_t kMaxSectionScan = 256 * 1024;
	static constexpr uint64_t kMaxScanBytes = 4 * 1024 * 1024;

	Session() = default;
	virtual ~Session() = default;

	Session(const Session&) = delete;
	Session& operator=(const Session&) = delete;
	Session(Session&&) = default;
	Session& operator=(Session&&) = default;

	// Loads a binary, replacing whatever was loaded before, and starts a decode.
	// Returns false and leaves the previous binary in place on failure, with the
	// reason in status(). `path` is UTF-8. Blocks for the header parse (not the
	// decode); an event loop should use the calls below.
	bool open(const std::string& path);

	// open() without blocking: beginOpen() returns at once, the previous binary stays
	// loaded and usable, and once isOpening() reads false finishOpen() installs the
	// result with open()'s return value and status(). A second beginOpen() cancels the
	// first; cancelOpen() drops it, leaving everything as it was.
	void beginOpen(const std::string& path);
	bool isOpening() const { return openState_ && openState_->running.load(std::memory_order_acquire); }
	bool finishOpen();
	void cancelOpen();

	// True once a binary has been loaded successfully.
	bool loaded() const { return disassembler_ != nullptr; }

	// Path the loaded binary was opened from; empty when nothing is loaded.
	const std::string& filePath() const { return filePath_; }

	// Container format: "ELF", "PE", or "" when nothing is loaded.
	const std::string& format() const { return format_; }

	// Architecture name, e.g. "x86_64"; empty when nothing is loaded.
	std::string architecture() const;

	// True when the loaded target is 64-bit (x86_64 / AArch64).
	bool is64bit() const;

	// Status-bar message. Also carries "not implemented yet" for stub actions.
	const std::string& status() const { return status_; }
	void setStatus(std::string message) { status_ = std::move(message); }

	// True while the decode worker is still running. Poll this to keep refreshing.
	bool isDecoding() const {
		return decodeState_ && decodeState_->running.load(std::memory_order_acquire);
	}

	// Why the decode produced nothing or stopped early; "" if it ran clean.
	// Reads empty while isDecoding() is true: the note is not safe to read until the
	// worker has published it by clearing `running`.
	const std::string& decodeNote() const;

	// Rethrows, on the calling (UI) thread, a FileChanged the decode worker hit, so
	// it exits through the same path as a FileChanged from a UI-thread read.
	void throwIfFileChanged() const;

	// True when the loaded file was modified, replaced or deleted since it was opened: the
	// rows may no longer match its bytes, so offer to open filePath() again. Costs a
	// stat(), so poll it on focus or a slow timer, not per frame.
	bool changedOnDisk() const;

	void compact();

	// Raw file bytes, clamped at end-of-file; empty when nothing is loaded.
	// NOTE: the offset is a *file offset*, while disassembly addresses are *virtual
	// addresses*. They differ until a debugger provides a loaded image.
	std::vector<uint8_t> bytes(uint64_t offset, size_t count) const;

	// Size of the loaded file in bytes; 0 when nothing is loaded.
	size_t binarySize() const;

	// sectionsOf() the loaded binary; empty when nothing is loaded.
	std::vector<SectionInfo> sections() const;

	// File offset of .text; 0 when nothing is loaded or it was not found.
	uint64_t textOffset() const;

	// Virtual address of .text; 0 when nothing is loaded or it was not found.
	uint64_t textVaddr() const;

	// The binary's entry point vaddr; 0 when nothing is loaded.
	uint64_t entryPoint() const { return loaded() ? disassembler_->entryPoint() : 0; }

	// Bumped once per decode start. A view that sees it change knows every row is
	// new content (a re-open, even of the same path) and resets instead of diffing.
	uint64_t decodeGeneration() const { return decodeGeneration_; }

protected:
	// Installs a binary and starts decoding it. `format` is stored as-is so a caller
	// that already knows the detection result does not repeat it.
	void adopt(std::shared_ptr<AddressSpace> space,
	           std::shared_ptr<Disassembler> disassembler,
	           std::string path,
	           std::string format);

	// Stops and joins any previous worker, then launches Disassembler::decode() on a
	// fresh one. Calls onDecodeStarted() after resetting shared state and before the
	// worker is launched.
	void runDecode();

	// Called by runDecode() once per sweep, for subclasses to drop the view state
	// derived from the previous decode. Default does nothing.
	virtual void onDecodeStarted() {}

	std::shared_ptr<AddressSpace> space_;
	std::shared_ptr<Disassembler> disassembler_;
	std::string filePath_;
	std::string format_;
	std::string status_;
	std::shared_ptr<DecodeState> decodeState_;
	uint64_t decodeGeneration_ = 0;
	std::shared_ptr<OpenState> openState_;   // null unless an open is under way

	// Declared LAST so they are destroyed - and therefore joined - before the state,
	// disassembler_ and space_ are torn down.
	std::jthread openThread_;
	std::jthread decodeThread_;
};

} // namespace voidwalk
