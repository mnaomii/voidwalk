//
// AddressSpace suite - the file-backed random-access reader every other layer reads
// through. Covers little-endian width reads, size(), boundary reads, and the
// std::length_error that an out-of-range read must raise (it is a logic_error, not a
// runtime_error - a distinction main.cpp's catch clauses actually depend on).
//
#include "tests/framework/base.hpp"
#include "tests/framework/fixtures.hpp"
#include "address_space.hpp"
#include "tests/framework/isolate.hpp"
#include <chrono>
#include <filesystem>
#include <fstream>
#include <stdexcept>

class AddressSpace_Tests : public Tests {

    // Known 10-byte payload; every expected value below is derived from it.
    // bytes: 01 02 03 04 05 06 07 08 ff ee   (offsets 0..9)
    std::vector<uint8_t> payload() {
        return { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0xff, 0xee };
    }

    template <class F>
    bool raisesLengthError(F&& f) {
        try { f(); return false; }
        catch (const std::length_error&) { return true; }
        catch (...) { return false; }   // any other type is the wrong exception
    }

    void testSize() {
        fixtures::TempBinary tmp(payload());
        AddressSpace as(tmp.path());
        expect_eq((long long)as.size(), 10, "size() == byte count");
    }

    void testLittleEndianReads() {
        fixtures::TempBinary tmp(payload());
        AddressSpace as(tmp.path());
        expect_eq((long long)as.read_u8(0),  0x01,               "read_u8 at 0");
        expect_eq((long long)as.read_u8(9),  0xee,               "read_u8 at last byte");
        expect_eq((long long)as.read_u16(0), 0x0201,             "read_u16 little-endian");
        expect_eq((long long)as.read_u16(8), 0xeeff,             "read_u16 across last two bytes");
        expect_eq((long long)as.read_u32(0), 0x04030201LL,       "read_u32 little-endian");
        expect_eq((long long)as.read_u32(6), 0xeeff0807LL,       "read_u32 ending at boundary");
        expect_eq((long long)as.read_u64(0), 0x0807060504030201LL,"read_u64 little-endian");
    }

    void testBoundaries() {
        fixtures::TempBinary tmp(payload());
        AddressSpace as(tmp.path());

        // Reads that end exactly at size() are valid.
        expect(!raisesLengthError([&]{ as.read_u8(9);  }), "read_u8 at size-1 is valid");
        expect(!raisesLengthError([&]{ as.read_u32(6); }), "read_u32 ending at size is valid");
        expect(!raisesLengthError([&]{ as.read_u64(2); }), "read_u64 ending at size is valid");

        // Reads that run past the end throw std::length_error (logic_error), not runtime_error.
        expect(raisesLengthError([&]{ as.read_u8(10);  }), "read_u8 past end throws length_error");
        expect(raisesLengthError([&]{ as.read_u16(9);  }), "read_u16 past end throws length_error");
        expect(raisesLengthError([&]{ as.read_u32(7);  }), "read_u32 past end throws length_error");
        expect(raisesLengthError([&]{ as.read_u64(3);  }), "read_u64 past end throws length_error");
    }

    void testMissingFile() {
        bool threw = false;
        try {
            AddressSpace as("this_path_should_not_exist_voidwalk_test.xyz");
        } catch (const std::exception&) { threw = true; }
        expect(threw, "opening a missing file throws");
    }

    // Paths are UTF-8 on every platform (B17).
    void testNonAsciiPath() {
        fixtures::TempBinary tmp(payload(), u8"\u0163est_\u017d_\u65e5\u672c_");
        std::string error;
        try { AddressSpace as(tmp.path()); error = as.size() == 10 ? "" : "wrong size"; }
        catch (const std::exception& e) { error = e.what(); }
        expect_eq(error, "", "a UTF-8 path opens");
    }

    // A linker or an IDE may hold the file open for writing (B34).
    void testOpenWhileHeldForWriting() {
        fixtures::TempBinary tmp(payload());
        std::ofstream writer(tmp.native(), std::ios::binary | std::ios::app);
        std::string error;
        try { AddressSpace as(tmp.path()); } catch (const std::exception& e) { error = e.what(); }
        expect_eq(error, "", "a file someone else has open for writing opens");
    }

    // Frontends show these as they are (B26).
    void testCleanMessages() {
        std::string error;
        try { AddressSpace as("no_such_file_voidwalk"); } catch (const std::exception& e) { error = e.what(); }
        expect(error.rfind("cannot open no_such_file_voidwalk: ", 0) == 0 && error.back() != '.' && error.back() != '\n',
               "a failed open reads as one clean sentence [" + error + "]");
    }

    void testChangedOnDisk() {
        fixtures::TempBinary tmp(payload());
        AddressSpace as(tmp.path());
        expect(!as.changedOnDisk(), "an untouched file has not changed");
        // Same size, new contents: only the modification time tells.
        { std::fstream f(tmp.native(), std::ios::binary | std::ios::in | std::ios::out); f.put('X'); }
        std::filesystem::last_write_time(tmp.native(), std::filesystem::last_write_time(tmp.native()) + std::chrono::seconds(2));
        expect(as.changedOnDisk(), "a same-size rewrite is a change");
    }

#ifndef _WIN32
    // Truncation is reported every time, and a SIGBUS that is not ours still reaches the
    // handler that was there first, however many files were opened since (B35).
    void testSigbus() {
        const auto truncated = isolate::run([&] {
            for (int i = 0; i < 3; ++i) {
                fixtures::TempBinary tmp(std::vector<uint8_t>(3 * 65536, 1));
                AddressSpace as(tmp.path());
                std::filesystem::resize_file(tmp.native(), 10);
                bool caught = false;
                try { as.read_u8(2 * 65536); } catch (const FileChanged&) { caught = true; }
                if (!caught) std::_Exit(3);
            }
        });
        expect(truncated == isolate::Outcome::Ok, "reading a truncated file throws FileChanged, repeatedly");
    }
#endif

    void runAll() {
        running("testNonAsciiPath");     testNonAsciiPath();
        running("testOpenWhileHeldForWriting"); testOpenWhileHeldForWriting();
        running("testCleanMessages");    testCleanMessages();
        running("testChangedOnDisk");    testChangedOnDisk();
#ifndef _WIN32
        running("testSigbus");           testSigbus();
#endif
        running("testSize");             testSize();
        running("testLittleEndianReads");testLittleEndianReads();
        running("testBoundaries");       testBoundaries();
        running("testMissingFile");      testMissingFile();
    }

public:
    AddressSpace_Tests() { runAll(); }
};


// Entry point for this suite. Declared in tests/suites.hpp; the checks run in
// AddressSpace_Tests's constructor, and the shared Tests counters aggregate the results.
void run_address_space_tests() { AddressSpace_Tests t; }
