#pragma once
#include <cstdint>
#include <filesystem>
#include <string>
#include <cstring>
#include <stdexcept>

namespace voidwalk {

// A binary file mapped read-only into memory, addressed by file offset.
//
// The whole file is mapped once at construction (mmap / MapViewOfFile) and stays
// mapped for the object's lifetime, so seeking backwards costs nothing and no
// read ever copies the file. Every accessor is bounds-checked against the size
// the filesystem reported; nothing here trusts a header field.
//
// All failures - missing file, empty file, failed mapping, out-of-range read -
// are reported as std::length_error. Note that is a logic_error, NOT a
// runtime_error: a catch clause written for runtime_error will let it through.
// Callers that wrap file opening should catch std::exception.
//
// The one exception is FileChanged, below.
//
// Threading: const after construction. Concurrent reads from any number of
// threads are safe; there are no writes.

// Thrown by a read when the mapped bytes are gone: the file shrank on disk (POSIX: the
// read hit SIGBUS) or its share vanished (Windows: an in-page error). A runtime_error, so the decoders' length_error catch - "the
// instruction is truncated" - lets it through to the frontends, which exit.
struct FileChanged : std::runtime_error { using std::runtime_error::runtime_error; };

class AddressSpace {
private:

	// start of the read-only file mapping
	void* mappedData;

	// max file size in bytes from metadata
	size_t fileSize;

	// What changedOnDisk() compares: the file as it was when it was opened.
	struct Stamp {
		std::uintmax_t size = 0;
		std::filesystem::file_time_type modified{};
		bool operator==(const Stamp&) const = default;
	};
	std::string path_;
	Stamp stamp_;
	static Stamp stampOf(const std::string& path);


public:

	// Reads a T at `offset` in host byte order.
	//
	// Only instantiated for the four widths below - the definition lives in
	// address_space.cpp, so any other T fails to link.
	//
	// Throws std::length_error if [offset, offset + sizeof(T)) leaves the file,
	// FileChanged if the file was truncated on disk since it was mapped.
	template <typename T>
	T readType(uint64_t offset);


	// Maps `filePath` (UTF-8 on every platform) read-only for the object's lifetime.
	//
	// Throws std::length_error if the file cannot be opened or stat'd, if it is
	// empty, or if the mapping fails.
	AddressSpace(std::string filePath);

	// Little-endian reads at a file offset, each bounds-checked.
	// Throw std::length_error when the read would run past end-of-file - which is
	// how the decoders detect a truncated instruction.
	uint8_t read_u8(uint64_t offset);
	uint16_t read_u16(uint64_t offset);
	uint32_t read_u32(uint64_t offset);
	uint64_t read_u64(uint64_t offset);

	// Size of the mapped file in bytes. Always > 0 for a constructed object.
	size_t size() noexcept;

	// True when the path no longer leads to the file as it was opened: another size or
	// modification time, or nothing there. Rows decoded before the change may not match the
	// bytes any more, so a frontend should offer to open the file again. One stat() per
	// call; never throws once constructed.
	bool changedOnDisk() const;

	// Non-copyable: the mapping is owned, and the Disassembler holds a reference to
	// it for its whole life (see Session's lifetime rule).
	AddressSpace(const AddressSpace&) = delete;
	AddressSpace& operator=(const AddressSpace&) = delete;

	// Unmaps the file.
	~AddressSpace();
};

} // namespace voidwalk
