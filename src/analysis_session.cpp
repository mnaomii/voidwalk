#include "analysis_session.hpp"

#include "disassembler/format/detect.hpp"

namespace voidwalk {

std::vector<SectionInfo> sectionsOf(const Disassembler& disassembler) {
	std::vector<SectionInfo> out;
	const Sections& s = disassembler.getSections();
	auto add = [&out](SectionKind kind, const std::vector<Header>& list) {
		for (const Header& h : list) {
			if (h.getOffset() == 0 && h.getSize() == 0) continue;
			out.push_back({ h.getName(), kind, h.getOffset(), h.getVaddr(), h.getSize() });
		}
	};
	add(SectionKind::Text, s.text);
	add(SectionKind::Data, s.data);
	add(SectionKind::ReadOnly, s.readOnly);
	add(SectionKind::Bss, s.bss);
	return out;
}

std::vector<SectionInfo> Session::sections() const {
	return loaded() ? sectionsOf(*disassembler_) : std::vector<SectionInfo>{};
}

// Loads a binary and starts decoding it. Keeps the previous binary on failure.
bool Session::open(const std::string& path) {
	beginOpen(path);
	openThread_.join();
	return finishOpen();
}

// Maps and parses `path` on a worker; finishOpen() collects the result.
void Session::beginOpen(const std::string& path) {
	cancelOpen();
	auto opening = std::make_shared<OpenState>();
	opening->path = path;
	// Only the state is captured, never `this`: see runDecode().
	openThread_ = std::jthread([state = opening](std::stop_token stopToken) {
		// std::exception, not runtime_error: AddressSpace throws length_error (a
		// logic_error) for a file it cannot open or that ends mid-header.
		try {
			state->space = std::make_shared<AddressSpace>(state->path);
			make_disassembler(*state->space, &state->disassembler, {}, stopToken);
			bool isElf = false, isPe = false;
			determine_filetype(*state->space, isElf, isPe);
			state->format = isElf ? "ELF" : "PE";
		}
		catch (const std::exception& e) {
			state->error = e.what();
			state->disassembler.reset();
		}
		// Release so a reader that sees running==false also sees everything above.
		state->running.store(false, std::memory_order_release);
	});
	openState_ = std::move(opening);
}

bool Session::finishOpen() {
	if (!openState_ || isOpening()) return false;
	const std::shared_ptr<OpenState> opened = std::move(openState_);
	openState_.reset();
	if (!opened->disassembler) {
		setStatus("Open failed: " + opened->error);
		return false;
	}
	setStatus("Loaded " + opened->path);
	adopt(std::move(opened->space), std::move(opened->disassembler), std::move(opened->path), std::move(opened->format));
	return true;
}

void Session::cancelOpen() {
	openThread_ = {};   // asks it to stop, then joins
	openState_.reset();
}

// Installs a binary and starts a decode sweep over it.
void Session::adopt(std::shared_ptr<AddressSpace> space,
                    std::shared_ptr<Disassembler> disassembler,
                    std::string path,
                    std::string format) {
	// Replace both together: the disassembler holds a reference to the address space.
	space_ = std::move(space);
	disassembler_ = std::move(disassembler);
	filePath_ = std::move(path);
	format_ = std::move(format);
	runDecode();
}

// Launches Disassembler::decode() on a fresh worker thread.
void Session::runDecode() {
	if (!disassembler_) return;
	// Stop and join the previous worker BEFORE touching any shared state. Until it
	// has returned it may still be writing state->note and state->running, and the
	// reset below would race that write (two threads on one std::string). The
	// jthread's move-assignment would have joined it too, but only *after* the new
	// worker had already started, which left both the race and a window where the
	// old sweep's running.store(false) landed on top of the new sweep's true.
	decodeThread_ = {};
	// One DecodeState per sweep, never reused: even if a worker somehow outlived the
	// join above, it would be writing to its own object, kept alive by its own
	// shared_ptr copy. Costs one allocation per opened binary.
	decodeState_ = std::make_shared<DecodeState>();
	++decodeGeneration_;
	onDecodeStarted();
	decodeState_->running.store(true, std::memory_order_release);

	// Capture shared_ptr copies, never `this`: the Session may be moved, and a
	// re-open may replace its pointers, but the worker's copies keep the
	// disassembler and its address space alive either way. The previous decode was
	// already stopped and joined above; decode() polls the stop_token each line, so
	// that returns promptly.
	decodeThread_ = std::jthread(
		[disasm = disassembler_, space = space_, state = decodeState_](std::stop_token stopToken) {
			(void)space; // held only to keep the AddressSpace alive under the worker
			try {
				disasm->decode(stopToken);
				// Not an error to the core, but a view with no rows has to say why.
				if (disasm->readyInstructions() == 0 && !stopToken.stop_requested())
					state->note = "The code section is empty.";
			}
			catch (const FileChanged& e) {
				// Can't cross threads: flag it for throwIfFileChanged() on the UI thread.
				state->note = e.what();
				state->fileChanged = true;
			}
			catch (const std::exception& e) {
				// Partial results survive: whatever decoded before the throw is kept.
				state->note = e.what();
			}
			// Release so a reader that sees running==false also sees note above.
			state->running.store(false, std::memory_order_release);
		});
}

// Architecture name, or "" when nothing is loaded.
std::string Session::architecture() const {
	return loaded() ? disassembler_->getArchitecture() : "";
}

// True for the 64-bit architectures. Format-agnostic.
bool Session::is64bit() const {
	return loaded() && voidwalk::is64Bit(disassembler_->architecture());
}

void Session::throwIfFileChanged() const {
	if (decodeState_ && !isDecoding() && decodeState_->fileChanged)
		throw FileChanged(decodeState_->note);
}

bool Session::changedOnDisk() const {
	return space_ && space_->changedOnDisk();
}

// The worker's error message, readable only once the worker has stopped.
const std::string& Session::decodeNote() const {
	static const std::string kEmpty;
	if (!decodeState_ || isDecoding()) return kEmpty;
	return decodeState_->note;
}

void Session::compact() {
	if (!disassembler_ || isDecoding()) return;
	disassembler_->compact();
}

// Raw file bytes, clamped at end-of-file.
std::vector<uint8_t> Session::bytes(uint64_t offset, size_t count) const {
	std::vector<uint8_t> out;
	if (!space_) return out;
	size_t fileSize = space_->size();
	if (offset >= fileSize) return out;
	if (count > fileSize - offset) count = fileSize - offset;
	out.reserve(count);
	for (size_t i = 0; i < count; ++i)
		out.push_back(space_->read_u8(offset + i));
	return out;
}

// Size of the loaded file, or 0.
size_t Session::binarySize() const {
	return space_ ? space_->size() : 0;
}

// File offset of the first .text section, or 0.
uint64_t Session::textOffset() const {
	if (!loaded()) return 0;
	const auto& text = disassembler_->getSections().text;
	return text.empty() ? 0 : text.front().getOffset();
}

// Virtual address of the first .text section, or 0.
uint64_t Session::textVaddr() const {
	if (!loaded()) return 0;
	const auto& text = disassembler_->getSections().text;
	return text.empty() ? 0 : text.front().getVaddr();
}

} // namespace voidwalk
