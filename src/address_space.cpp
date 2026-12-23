#include "address_space.hpp"
#include <atomic>
#include <cerrno>
#include <filesystem>
#include <stdexcept>
#include <system_error>


#ifdef _WIN32

	#define WIN32_LEAN_AND_MEAN   // skip niche headers
	#define NOMINMAX              // stop windows.h from clobbering std::min/std::max
	#include <windows.h>

#else

	#include <sys/stat.h>
	#include <sys/mman.h>
	#include <fcntl.h>
	#include <unistd.h>
	#include <csetjmp>
	#include <csignal>

#endif

namespace voidwalk {

// The OS's reason for the last failed call (errno / GetLastError), read before
// any cleanup call can overwrite it.
static std::string lastError() {
#ifdef _WIN32
	std::string reason = std::system_category().message(GetLastError());
	// Windows ends its messages with a period and sometimes a newline of its own.
	while (!reason.empty() && (reason.back() == '.' || reason.back() == '\n' || reason.back() == '\r' || reason.back() == ' '))
		reason.pop_back();
	return reason;
#else
	return std::system_category().message(errno);
#endif
}

// Names the file and the reason, so ENOENT, EACCES and a directory read differently.
static std::length_error openError(const std::string& path, const std::string& reason) {
	return std::length_error("cannot open " + path + ": " + reason);
}

static const char* const kFileChanged = "the file changed on disk while it was open - open it again";

// `utf8` as the OS spells a path: UTF-16 on Windows, the same bytes elsewhere. Throws on
// Windows if it is not UTF-8.
static std::filesystem::path nativePath(const std::string& utf8) {
#ifdef _WIN32
	return std::filesystem::path(std::u8string(utf8.begin(), utf8.end()));
#else
	return std::filesystem::path(utf8);
#endif
}

#ifndef _WIN32
// Set only while this thread is inside readType's memcpy.
static thread_local sigjmp_buf* sigbusJump = nullptr;

// What handled SIGBUS before us: the default, a sanitizer, a host application.
static struct sigaction previousSigbus;

// A read touched a page the file no longer has (it shrank on disk): jump back into
// readType, which throws FileChanged. Any other SIGBUS is not ours: put the previous
// action back, so the faulting instruction re-runs and that one gets it.
static void onSigbus(int) {
	if (sigbusJump) siglongjmp(*sigbusJump, 1);
	sigaction(SIGBUS, &previousSigbus, nullptr);
}

// Once per process: a second install would record our own handler as the previous one.
static void installSigbusHandler() {
	[[maybe_unused]] static const bool installed = [] {
		// SA_NODEFER: siglongjmp leaves the handler without unblocking SIGBUS, so it must
		// never be blocked in the first place, or the next truncation kills the process.
		struct sigaction action{};
		action.sa_handler = onSigbus;
		action.sa_flags = SA_NODEFER;
		return sigaction(SIGBUS, &action, &previousSigbus) == 0;
	}();
}
#elif defined(_MSC_VER)
// memcpy that survives the mapping's backing store going away (a file on a vanished
// share): false instead of an in-page error killing the process. Its own function
// because __try cannot share one with objects that need unwinding.
static bool guardedCopy(void* to, const void* from, size_t count) {
	__try { std::memcpy(to, from, count); return true; }
	__except (GetExceptionCode() == EXCEPTION_IN_PAGE_ERROR ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) { return false; }
}
#endif

AddressSpace::Stamp AddressSpace::stampOf(const std::string& path) {
	Stamp stamp;
	std::error_code sizeError, timeError;
	const std::filesystem::path file = nativePath(path);
	stamp.size = std::filesystem::file_size(file, sizeError);
	stamp.modified = std::filesystem::last_write_time(file, timeError);
	return stamp;
}

bool AddressSpace::changedOnDisk() const {
	return stampOf(path_) != stamp_;
}

AddressSpace::AddressSpace(std::string filePath) : mappedData(nullptr), fileSize(0), path_(filePath) { // using mmap - ability to rewind in the file efficiently

	// Before the file is mapped, so a write racing the open counts as a change.
	try { stamp_ = stampOf(filePath); }
	catch (const std::exception&) { throw openError(filePath, "the path is not valid UTF-8"); }

	
#ifdef _WIN32
	
	// open file / get descriptor. Sharing everything: a file an IDE, a linker or an
	// antivirus holds open for writing can still be looked at.
	HANDLE fileHandle = CreateFileW(nativePath(filePath).c_str(), GENERIC_READ,
		FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);

	if (fileHandle == INVALID_HANDLE_VALUE) throw openError(filePath, lastError());
	if (GetFileType(fileHandle) != FILE_TYPE_DISK) {   // NUL, a pipe, a serial port
		CloseHandle(fileHandle);
		throw openError(filePath, "not a regular file");
	}

	LARGE_INTEGER sizeInfo;
	if (!GetFileSizeEx(fileHandle, &sizeInfo))
	{
		const std::string reason = lastError();
		CloseHandle(fileHandle);
		throw openError(filePath, reason);
	}


	// get filesize in bytes
	fileSize = sizeInfo.QuadPart;
	// CreateFileMapping rejects a 0-byte file, so catch it first to match POSIX.
	if (fileSize == 0) { CloseHandle(fileHandle); throw openError(filePath, "empty file"); }

	// windows equivalent of mmap
	HANDLE mappingHandle = CreateFileMapping(fileHandle, nullptr, PAGE_READONLY, 0, 0, nullptr);
	if (mappingHandle == nullptr) {
		const std::string reason = lastError();
		CloseHandle(fileHandle);
		throw openError(filePath, reason);
	}
	mappedData = MapViewOfFile(mappingHandle, FILE_MAP_READ, 0, 0, 0);
	const std::string mapReason = mappedData ? "" : lastError();

	// close handles
	CloseHandle(fileHandle); CloseHandle(mappingHandle);

	if (!mappedData) throw openError(filePath, mapReason);


#else // POSIX ( macOS, Linux )
	

	// open a file / get the descriptor
	int fileDescriptor = open(filePath.c_str(), O_RDONLY | O_NONBLOCK);
	if (fileDescriptor < 0) throw openError(filePath, lastError());

	struct stat fileStats;
	if (fstat(fileDescriptor, &fileStats) < 0) {
		const std::string reason = lastError();
		close(fileDescriptor);
		throw openError(filePath, reason);
	}
	if (!S_ISREG(fileStats.st_mode)) { // reject directories, FIFOs, devices
		close(fileDescriptor);
		throw openError(filePath, S_ISDIR(fileStats.st_mode) ? "is a directory" : "not a regular file");
	}

	// get the size in bytes from the stats
	this->fileSize = fileStats.st_size;
	if (fileSize == 0) {close(fileDescriptor); throw openError(filePath, "empty file");}

	mappedData = mmap(nullptr, fileSize, PROT_READ, MAP_PRIVATE, fileDescriptor, 0);
	const std::string mapReason = mappedData == MAP_FAILED ? lastError() : "";
	close(fileDescriptor);

	if (mappedData == MAP_FAILED) throw openError(filePath, mapReason);

	installSigbusHandler();

#endif

}

// unmaps the file from memory
AddressSpace::~AddressSpace() {
#ifdef _WIN32
	
	UnmapViewOfFile(mappedData);

#else // POSIX

	munmap(mappedData, fileSize);

#endif
}


size_t AddressSpace::size() noexcept {
	return fileSize;
}


template <typename T>
T AddressSpace::readType(uint64_t offset) {


	if (offset > fileSize || sizeof(T) > fileSize - offset) throw std::length_error("read past the end of the file");
	T value{};
#ifndef _WIN32
	sigjmp_buf jumpBuffer;
	if (sigsetjmp(jumpBuffer, 0)) {   // returns 1 here when onSigbus jumps back
		sigbusJump = nullptr;
		throw FileChanged(kFileChanged);
	}
	sigbusJump = &jumpBuffer;
	std::atomic_signal_fence(std::memory_order_seq_cst); // keep the read after the arm
#endif
	const char* const source = static_cast<const char*>(mappedData) + offset;
#ifdef _MSC_VER
	if (!guardedCopy(&value, source, sizeof(T))) throw FileChanged(kFileChanged);
#else
	std::memcpy(&value, source, sizeof(T));
#endif
#ifndef _WIN32
	std::atomic_signal_fence(std::memory_order_seq_cst); // ...and before the disarm
	sigbusJump = nullptr;
#endif
	return value;
}

uint8_t AddressSpace::read_u8(uint64_t offset) {
	return this->readType<uint8_t>(offset);

}
uint16_t AddressSpace::read_u16(uint64_t offset){
	return this->readType<uint16_t>(offset);

}
uint32_t AddressSpace::read_u32(uint64_t offset) {
	return this->readType<uint32_t>(offset);


}
uint64_t AddressSpace::read_u64(uint64_t offset) {
	return this->readType<uint64_t>(offset);

}

} // namespace voidwalk
