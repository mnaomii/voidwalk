#pragma once
// Path completion for the Open dialog. No FTXUI in here, so the tests reach it.

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#include <vector>

namespace tui {

struct Completion {
	std::string path;
	bool dir = false;
	uintmax_t size = 0;
};

inline std::string expandHome(const std::string& p) {
	if (p == "~" || p.rfind("~/", 0) == 0) {
		const char* home = std::getenv("HOME");
		if (!home) home = std::getenv("USERPROFILE");
		if (home) return std::string(home) + p.substr(1);
	}
	return p;
}

// The Qt dialog's "Executables (*.exe *.dll *.so *.elf *.bin)" filter, widened by
// one rule so it is usable on Unix: extensionless files with the exec bit that
// start like an ELF or PE (the bit alone also listed every script).
inline bool looksExecutable(const std::filesystem::path& p) {
	std::string ext = p.extension().string();
	for (char& c : ext) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
	if (ext == ".exe" || ext == ".dll" || ext == ".so" || ext == ".elf" || ext == ".bin") return true;
	if (p.filename().string().find(".so.") != std::string::npos) return true;
	std::error_code ec;
	const auto st = std::filesystem::status(p, ec);
	if (ec || !ext.empty()) return false;
	if ((st.permissions() & std::filesystem::perms::owner_exec) == std::filesystem::perms::none) return false;
	char magic[4]{};
	std::ifstream(p, std::ios::binary).read(magic, 4);
	return (magic[0] == 0x7f && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F')
	    || (magic[0] == 'M' && magic[1] == 'Z');
}

// The directory named by what has been typed is read once, then filtered as the
// name after its last separator grows: not rescanned on every keystroke.
class Completions {
public:
	// Most entries offered at once; taken from the sorted list, not from readdir order.
	static constexpr std::size_t kMax = 500;

	void reset() { scanned_ = false; }   // the next match() reads the directory again

	std::vector<Completion> match(const std::string& typed, bool execsOnly) {
		const auto slash = typed.find_last_of("/\\");
		const std::string base = slash == std::string::npos ? std::string() : typed.substr(0, slash + 1);
		const std::string prefix = slash == std::string::npos ? typed : typed.substr(slash + 1);
		if (!scanned_ || base != base_ || execsOnly != execsOnly_) scan(base, execsOnly);

		std::vector<Completion> out;
		for (const Completion& e : entries_) {   // e.path is the bare name here
			if (e.path.rfind(prefix, 0) != 0) continue;
			if (e.path[0] == '.' && (prefix.empty() || prefix[0] != '.')) continue;
			out.push_back({base + e.path + (e.dir ? "/" : ""), e.dir, e.size});
			if (out.size() == kMax) break;
		}
		return out;
	}

private:
	void scan(const std::string& base, bool execsOnly) {
		namespace fs = std::filesystem;
		scanned_ = true;
		base_ = base;
		execsOnly_ = execsOnly;
		entries_.clear();
		try {
			std::error_code ec;
			fs::directory_iterator it(expandHome(base.empty() ? "." : base), fs::directory_options::skip_permission_denied, ec);
			for (; !ec && it != fs::directory_iterator(); it.increment(ec)) {
				try {
					std::error_code e2;
					const bool isDir = it->is_directory(e2);
					if (!isDir && !it->is_regular_file(e2)) continue;
					if (!isDir && execsOnly && !looksExecutable(it->path())) continue;
					uintmax_t size = 0;
					if (!isDir) { size = it->file_size(e2); if (e2) size = 0; }
					entries_.push_back({it->path().filename().string(), isDir, size});
				}
				catch (const std::exception&) {}   // a name this system cannot convert (Windows)
			}
		}
		catch (const std::exception&) {}           // likewise for the typed directory
		std::sort(entries_.begin(), entries_.end(), [](const Completion& a, const Completion& b) { return a.path < b.path; });
	}

	bool scanned_ = false;
	bool execsOnly_ = false;
	std::string base_;
	std::vector<Completion> entries_;
};

} // namespace tui
