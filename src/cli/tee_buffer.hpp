#pragma once
#include <cerrno>
#include <cstdio>
#include <stdexcept>
#include <stop_token>
#include <streambuf>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace cli {

// A stream buffer that writes to every added FILE in 64 KiB chunks. The listing is
// formatted once however many outputs there are, and not through std::cout, which
// on MSVC goes to stdio a character at a time and was 12x slower.
//
// A failed write is remembered, requests stopToken(), and is thrown by finish().
class TeeBuffer : public std::streambuf {
public:
	TeeBuffer() { setp(buffer_, buffer_ + sizeof(buffer_)); }

	TeeBuffer(const TeeBuffer&) = delete;
	TeeBuffer& operator=(const TeeBuffer&) = delete;

	// An exception on the way out still gets the lines written so far.
	~TeeBuffer() override {
		drain();
		for (Sink& s : sinks_)
			if (s.owned) std::fclose(s.file);
	}

	// `owned` files are closed by finish() or the destructor.
	void add(std::FILE* file, std::string name, bool owned = false) {
		sinks_.push_back({ file, std::move(name), owned });
	}

	std::stop_token stopToken() const { return stop_.get_token(); }

	// Flushes and closes everything. Throws std::runtime_error naming the first
	// destination that did not take all of its bytes.
	void finish() {
		drain();
		for (Sink& s : sinks_) {
			errno = 0;
			if (std::fflush(s.file) != 0) fail(s);
			if (s.owned && std::fclose(s.file) != 0) fail(s);
		}
		sinks_.clear();
		if (!error_.empty()) throw std::runtime_error(error_);
	}

protected:
	int_type overflow(int_type c) override {
		drain();
		if (!traits_type::eq_int_type(c, traits_type::eof())) sputc(traits_type::to_char_type(c));
		return traits_type::not_eof(c);
	}

private:
	struct Sink {
		std::FILE* file;
		std::string name;
		bool owned;
	};

	void drain() {
		const size_t n = static_cast<size_t>(pptr() - pbase());
		for (Sink& s : sinks_) {
			errno = 0;
			if (n > 0 && std::fwrite(pbase(), 1, n, s.file) != n) fail(s);
		}
		setp(buffer_, buffer_ + sizeof(buffer_));
	}

	void fail(const Sink& s) {
		if (error_.empty()) error_ = "cannot write " + s.name + ": " + std::generic_category().message(errno);
		stop_.request_stop();
	}

	std::vector<Sink> sinks_;
	std::stop_source stop_;
	std::string error_;
	char buffer_[1 << 16];
};

} // namespace cli
