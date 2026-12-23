#pragma once
// Shared by the CLI and the TUI: text that came from outside (file and section
// names, paths, error messages) made safe to print on a terminal.

#include <string>
#include <string_view>

namespace cli {

// Every C0 control, DEL, C1 control and byte that is not part of well-formed UTF-8
// becomes a visible "\xNN". Newlines and tabs too: the result is one line.
inline std::string termSafe(std::string_view text) {
	static constexpr char kHex[] = "0123456789abcdef";
	std::string out;
	out.reserve(text.size());

	for (size_t i = 0; i < text.size();) {
		const auto lead = static_cast<unsigned char>(text[i]);
		size_t length = lead < 0x80 ? 1 : (lead >= 0xC2 && lead <= 0xDF) ? 2
		              : (lead >= 0xE0 && lead <= 0xEF) ? 3 : (lead >= 0xF0 && lead <= 0xF4) ? 4 : 0;
		bool ok = length != 0 && length <= text.size() - i && lead >= 0x20 && lead != 0x7F;
		for (size_t k = 1; ok && k < length; ++k) {
			const auto byte = static_cast<unsigned char>(text[i + k]);
			// Narrower second byte after these leads: no overlong forms, no surrogates,
			// nothing above U+10FFFF. After C2, 80..9F are the C1 controls.
			const unsigned low = k != 1 ? 0x80 : lead == 0xC2 ? 0xA0 : lead == 0xE0 ? 0xA0 : lead == 0xF0 ? 0x90 : 0x80;
			const unsigned high = k != 1 ? 0xBF : lead == 0xED ? 0x9F : lead == 0xF4 ? 0x8F : 0xBF;
			ok = byte >= low && byte <= high;
		}
		if (ok) {
			out += text.substr(i, length);
			i += length;
		} else {
			out += "\\x";
			out += kHex[lead >> 4];
			out += kHex[lead & 15];
			++i;
		}
	}
	return out;
}

} // namespace cli
