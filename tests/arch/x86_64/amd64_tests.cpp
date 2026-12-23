//
// AMD64 (long-mode, is64Bit == true) decoder suite.
//
// Ground truth is objdump's decodes plus direct table traces. Focus
// areas are the long-mode-only mechanics that WORK today: REX.W width, RIP-relative
// addressing, the SPL/BPL/SIL/DIL byte set, d64 default-64 promotion, and 64-bit invalid
// opcodes.
//
// REX.R / REX.B register extension to R8..R15 (testRexRegisterExtension) was carried
// here as expect_xfail while that defect was open. It is fixed - registerOf() now bounds
// on the register index and the byte-register rule rather than on REX.W - so those cases
// are plain expectations again, kept as the regression guard for it. Same for the two
// cases ENDBR64 (testModernPrologue) and unknown-0F length (testUnknownOpcodeLength).
//
// Worth keeping in mind if any of them regress: the fix originally prescribed for it -
// widening the bound to "(r > 15) || (r > 7 && !is64bit)" - is NOT sufficient. The
// REX.B-without-REX.W case below is the one it still gets wrong.
//
#include "tests/arch/x86_64/x86_64_base.hpp"
#include "tests/framework/base.hpp"

class AMD64_Tests : public Tests {
    static constexpr bool M64 = true;   // 64-bit mode

    void eq(const std::vector<uint8_t>& bytes, const std::string& want,
            uint64_t len, const std::string& label) {
        const auto d = x86dec::decodeOne(bytes, M64);
        expect_eq(x86dec::norm(d.text), x86dec::norm(want), label + " text");
        expect_eq((long long)d.length, (long long)len, label + " length");
    }
    // Mnemonic-prefix + length, for opcodes that also carry implicit operands.
    void startsWith(const std::vector<uint8_t>& bytes, const std::string& mne,
                    uint64_t len, const std::string& label) {
        const auto d = x86dec::decodeOne(bytes, M64);
        expect(x86dec::norm(d.text).rfind(mne, 0) == 0, label + " mnemonic '" + mne + "'");
        expect_eq((long long)d.length, (long long)len, label + " length");
    }

    // Operand width is driven by REX.W, not CPU mode: no REX keeps the 32-bit register,
    // REX.W widens it to 64.
    void testRexWidth() {
        eq({0x89, 0xc3},       "MOV EBX, EAX", 2, "89 (no REX) keeps 32-bit width");
        eq({0x48, 0x89, 0xc3}, "MOV RBX, RAX", 3, "48 89 REX.W widens to 64-bit");
    }

    // Memory operands: 64-bit base register, and a SIB base+index*scale.
    void testMemoryForms() {
        eq({0x48, 0x8b, 0x03},       "MOV RAX, [RBX]",        3, "48 8b non-SIB 64-bit base");
        eq({0x48, 0x8b, 0x04, 0xc8}, "MOV RAX, [RAX + RCX*8]",4, "48 8b SIB base+index*scale");
    }

    // RIP-relative addressing: mod==00, rm==101 in long mode is [RIP + disp32].
    void testRipRelative() {
        eq({0x48, 0x8b, 0x05, 0x10, 0x00, 0x00, 0x00},
           "MOV RAX, [RIP + 0x10]", 7, "48 8b 05 RIP-relative");
    }

    // Byte registers reached via REX use the SPL/BPL/SIL/DIL set (a bare REX flips
    // AH..BH to SPL..DIL even with no width bit set).
    void testByteRegisters() {
        eq({0x40, 0x88, 0xe6}, "MOV SIL, SPL", 3, "40 88 REX byte-register set");
    }

    // Mnemonic width selection: text64 under REX.W, text16 under 0x66, and REX.W winning
    // over a 0x66 that precedes it.
    void testMnemonicWidth() {
        eq({0x48, 0x98},       "CDQE", 2, "48 98 text64 (CDQE)");
        startsWith({0x48, 0xab},"STOSQ",2, "48 ab text64 (STOSQ)");
        eq({0x66, 0x98},       "CBW",  2, "66 98 text16 (CBW)");
        eq({0x66, 0x48, 0x98}, "CDQE", 3, "66 48 98 REX.W nullifies 0x66");
    }

    // +r register-in-opcode with a d64 default: 0x50 (PUSH) defaults to 64-bit operand
    // size in long mode even with no REX.W, so PUSH rAX is PUSH RAX.
    void testDefault64Width() {
        eq({0x50}, "PUSH RAX", 1, "50 PUSH +r promotes to 64-bit (d64)");
    }

    // An opcode that is legal in 32-bit but invalid in long mode (0x06 PUSH ES) must
    // render "(bad)" and advance exactly one byte so the sweep resyncs.
    void testInvalidOpcode() {
        const auto d = x86dec::decodeOne({0x06}, M64);
        expect_eq(x86dec::norm(d.text), "(bad)", "06 in long mode -> (bad)");
        expect_eq((long long)d.length, 1, "invalid opcode advances one byte");
    }

    // ---- REX.R / REX.B register extension to R8..R15 -------------------------
    // The defining feature of AMD64 and the single most common thing in any 64-bit
    // .text. registerOf() used to bound the register index on its `is64bit` parameter,
    // which callers pass as REX.W ("render a 64-bit-wide name") rather than "we are in
    // long mode", so every index above 7 raised - a runtime_error that decodeLine's
    // length_error handler does not catch, tearing down the whole sweep. Fixed; these
    // are the regression guard.
    //
    // The last case is the important one: REX.B with NO REX.W. It is what makes this a
    // parameter-meaning bug rather than an off-by-one, and it is the case a fix that
    // only widens the bound to 15 still gets wrong.
    void testRexRegisterExtension() {
        eq({0x4c, 0x89, 0xc0}, "MOV RAX, R8",   3, "4c 89 c0 REX.R -> R8");
        eq({0x49, 0x8b, 0x03}, "MOV RAX, [R11]",3, "49 8b 03 REX.B -> R11");
        eq({0x41, 0x55},       "PUSH R13",      2, "41 55 REX.B +r -> R13");
        eq({0x4d, 0x89, 0xcf}, "MOV R15, R9",   3, "4d 89 cf REX.R+B -> R15,R9");

        // REX.B without REX.W: 32-bit operation on an extended register. Pervasive in
        // compiler output, and the case that survives the bounds fix recorded in this
        // file's header comment.
        eq({0x41, 0x89, 0xf5}, "MOV R13D, ESI", 3,
           "41 89 f5 REX.B without REX.W -> R13D");
    }

    // ---- instructions every modern 64-bit binary opens with ------------------
    // endbr64 is the CET landing pad the compiler puts at the head of essentially every
    // function. It used to split into a bare "REP" plus a separate CLI, so both the text
    // and the length were wrong - and a wrong length in a linear sweep desyncs
    // everything after it. F3 is a mandatory prefix here, not a REP, and FA is a ModRM.
    void testModernPrologue() {
        eq({0xf3, 0x0f, 0x1e, 0xfa}, "ENDBR64", 4, "f3 0f 1e fa ENDBR64");
    }

    // ---- unimplemented opcodes must still be length-correct ------------------
    // A decoder is allowed not to know an instruction. It is not allowed to guess its
    // length: the sweep resyncs on length, so an unknown opcode that under-consumes
    // corrupts every later address. movaps is 0F 29 /r - four bytes with this ModRM,
    // whatever the mnemonic ends up being.
    void testUnknownOpcodeLength() {
        const auto d = x86dec::decodeOne({0x0f, 0x29, 0x44, 0x24, 0x50}, M64);
        expect(d.length == 5, "0f 29 44 24 50 (movaps) consumes 5 bytes, got "
                                  + std::to_string(d.length));
    }

    // ---- group 3 (F6/F7) TEST immediate width -------------------------------
    // TEST Ev, Iz: the immediate is imm16/imm32, never imm64 - under REX.W it is an
    // imm32 sign-extended to 64 bits. The group entry used to inherit the outer row's
    // `v`, so 48 F7 /0 read an 8-byte immediate and desynced the sweep.
    // The F6 case guards the other direction: TEST Eb stays imm8.
    void testGroup3ImmediateWidth() {
        eq({0x48, 0xf7, 0xc0, 0x01, 0x00, 0x00, 0x00}, "TEST RAX, 0x1",  7, "48 f7 /0 REX.W takes imm32");
        eq({0x48, 0xf7, 0xc7, 0x3f, 0x00, 0x00, 0x00}, "TEST RDI, 0x3f", 7, "48 f7 c7 (libc test rdi,0x3f)");
        eq({0xf7, 0xc0, 0x01, 0x00, 0x00, 0x00},       "TEST EAX, 0x1",  6, "f7 /0 no REX takes imm32");
        eq({0x66, 0xf7, 0xc0, 0x01, 0x00},             "TEST AX, 0x1",   5, "66 f7 /0 opsize takes imm16");
        eq({0xf6, 0xc0, 0x01},                         "TEST AL, 0x1",   3, "f6 /0 takes imm8");
    }

    // ---- audit 2026-10-16 decoder bugs (B03-B39), against objdump -M intel ----
    // Length first: a wrong one desyncs every row after it. Text second, in our own
    // spelling (upper case, spaced operators); objdump's differs only in that.
    void len(const std::vector<uint8_t>& bytes, uint64_t n, const std::string& label) {
        const auto d = x86dec::decodeOne(bytes, M64);
        expect_eq((long long)d.length, (long long)n, label + " length");
    }

    // B03: B0-B7 named AL..BH outright, so REX was ignored (41 B0 is R8B, 40 B6 is SIL).
    void testMovReg8Imm() {
        eq({0x41, 0xb0, 0x01}, "MOV R8B, 0x1", 3, "B03 41 b0 REX.B -> R8B");
        eq({0x40, 0xb6, 0x01}, "MOV SIL, 0x1", 3, "B03 40 b6 REX -> SIL, not DH");
        eq({0xb4, 0x01},       "MOV AH, 0x1",  2, "B03 b4 no REX keeps AH");
    }

    // B04: 62 was one bad byte, so the rest of every EVEX instruction decoded as junk.
    // No names yet: the length must hold.
    void testEvexLength() {
        len({0x62, 0xf1, 0x7c, 0x48, 0x10, 0x00},             6, "B04 vmovups zmm0,[rax]");
        len({0x62, 0xf1, 0xfd, 0x48, 0x6f, 0x44, 0x24, 0x01}, 8, "B04 vmovdqa64 SIB + disp8");
        len({0x62, 0xf3, 0x7d, 0x48, 0x0f, 0xc1, 0x05},       7, "B04 vpalignr: map 3 takes an imm8");
        len({0x62, 0xf1, 0x7d, 0x48, 0x73, 0xd0, 0x05},       7, "B04 map 1 73 takes an imm8");
        len({0x62, 0xf5, 0x7c, 0x48, 0x58, 0xc1},             6, "B04 vaddph: map 5");
        len({0x62, 0xf1, 0x7c, 0x48, 0x10, 0x04, 0x25, 0, 0, 0, 0}, 11, "B04 SIB, no base: disp32");
        eq({0x62, 0xf1, 0x7c, 0x48, 0x10, 0x00}, "(unknown)", 6, "B04 EVEX is unnamed, not (bad)");
    }

    // B07: the memory operand's width showed nowhere when no register operand gives it.
    void testMemoryOperandSize() {
        eq({0xc7, 0x00, 0x01, 0x00, 0x00, 0x00}, "MOV DWORD PTR [RAX], 0x1", 6, "B07 c7 dword store");
        eq({0x66, 0xc7, 0x00, 0x01, 0x00},       "MOV WORD PTR [RAX], 0x1",  5, "B07 66 c7 word store");
        eq({0xc6, 0x00, 0x01},                   "MOV BYTE PTR [RAX], 0x1",  3, "B07 c6 byte store");
        eq({0x0f, 0xb6, 0x00},                   "MOVZX EAX, BYTE PTR [RAX]",3, "B07 movzx source width");
        eq({0xd3, 0x20},                         "SHL DWORD PTR [RAX], CL",  2, "B07 CL is no size");
        eq({0xff, 0x15, 0x00, 0x00, 0x00, 0x00}, "CALL QWORD PTR [RIP + 0x0]", 6, "B07 indirect call");
        eq({0xdd, 0x00},                         "FLD QWORD PTR [RAX]",      2, "B07 x87 m64fp");
        eq({0xdb, 0x28},                         "FLD TBYTE PTR [RAX]",      2, "B07 x87 m80fp");
        eq({0x48, 0x8b, 0x03},                   "MOV RAX, [RBX]",           3, "B07 a same-width register says it");
        eq({0x89, 0x08},                         "MOV [RAX], ECX",           2, "B07 store from a register");
    }

    // B08: SHLD / SHRD by CL dropped the CL.
    void testShiftDoubleByCl() {
        eq({0x0f, 0xa5, 0xc8}, "SHLD EAX, ECX, CL", 3, "B08 0f a5 SHLD by CL");
        eq({0x0f, 0xad, 0xc8}, "SHRD EAX, ECX, CL", 3, "B08 0f ad SHRD by CL");
    }

    // B09: 0F ops with no ModRM took the unnamed default and ate one.
    void testNoModRmTwoByte() {
        eq({0x0f, 0x33},       "RDPMC",    2, "B09 0f 33 RDPMC");
        eq({0x0f, 0x30},       "WRMSR",    2, "B09 0f 30 WRMSR");
        eq({0x0f, 0xa0},       "PUSH FS",  2, "B09 0f a0 PUSH FS");
        eq({0x0f, 0xa9},       "POP GS",   2, "B09 0f a9 POP GS");
        eq({0xf3, 0x0f, 0x09}, "WBNOINVD", 3, "B09 f3 0f 09 WBNOINVD");
    }

    // B10: MOV CRn / DRn ignores mod: no SIB or displacement however ModRM reads.
    void testMovControlRegisters() {
        eq({0x0f, 0x20, 0xc0},       "MOV RAX, CR0", 3, "B10 0f 20 c0");
        eq({0x44, 0x0f, 0x20, 0xc0}, "MOV RAX, CR8", 4, "B10 REX.R -> CR8");
        eq({0x0f, 0x22, 0xd8},       "MOV CR3, RAX", 3, "B10 0f 22 d8");
        eq({0x66, 0x0f, 0x23, 0x89}, "MOV DR1, RCX", 4, "B10 mod 10 still the register form");
    }

    // B11: valid instructions printed "(bad)", same as junk.
    void testNamedFamilies() {
        eq({0x66, 0x0f, 0x38, 0x00, 0xc1},       "PSHUFB XMM0, XMM1",        5, "B11 SSSE3 XMM form");
        eq({0x66, 0x0f, 0x3a, 0x0f, 0xc1, 0x05}, "PALIGNR XMM0, XMM1, 0x5",  6, "B11 PALIGNR XMM");
        eq({0x66, 0x0f, 0x38, 0xdc, 0xc1},       "AESENC XMM0, XMM1",        5, "B11 AES-NI");
        eq({0x0f, 0x38, 0xc8, 0xc1},             "SHA1NEXTE XMM0, XMM1",     4, "B11 SHA");
        eq({0x66, 0x0f, 0x38, 0xf6, 0xc0},       "ADCX EAX, EAX",            5, "B11 ADCX");
        eq({0xf3, 0x0f, 0x38, 0xf6, 0xc0},       "ADOX EAX, EAX",            5, "B11 ADOX");
        eq({0x0f, 0x38, 0xf0, 0x00},             "MOVBE EAX, [RAX]",         4, "B11 MOVBE");
        eq({0x0f, 0xc7, 0xf0},                   "RDRAND EAX",               3, "B11 group 9 RDRAND");
        eq({0x48, 0x0f, 0xc7, 0x08},             "CMPXCHG16B OWORD PTR [RAX]", 4, "B11 CMPXCHG16B");
        eq({0x0f, 0x01, 0xd0},                   "XGETBV",                   3, "B11 group 7 XGETBV");
        eq({0x0f, 0x01, 0xf8},                   "SWAPGS",                   3, "B11 group 7 SWAPGS");
        eq({0x0f, 0x01, 0x00},                   "SGDT [RAX]",               3, "B11 group 7 SGDT");
        eq({0x0f, 0x00, 0xc0},                   "SLDT EAX",                 3, "B11 group 6 SLDT reg");
        eq({0x0f, 0x78, 0xc0},                   "VMREAD RAX, RAX",          3, "B11 VMREAD is 64-bit");
        eq({0x66, 0x0f, 0x38, 0x80, 0x00},       "INVEPT RAX, OWORD PTR [RAX]", 5, "B11 INVEPT");
        eq({0x0f, 0x19, 0xc0},                   "NOP EAX",                  3, "B11 hint NOP 0f 19");
        eq({0x66, 0x0f, 0x1a, 0xc1},             "BNDMOV BND0, BND1",        4, "B11 MPX BNDMOV");
        eq({0xf3, 0x0f, 0x1a, 0x00},             "BNDCL BND0, [RAX]",        4, "B11 MPX BNDCL");
        eq({0xc5, 0xf8, 0x90, 0xc1},             "KMOVW K0, K1",             4, "B11 KMOVW");
        eq({0xc5, 0xfb, 0x92, 0xc1},             "KMOVD K0, ECX",            4, "B11 KMOVD from a GPR");
        eq({0xc4, 0xe1, 0xfb, 0x93, 0xc1},       "KMOVQ RAX, K1",            5, "B11 KMOVQ to a GPR");
        eq({0xc5, 0xfc, 0x41, 0xc1},             "KANDW K0, K0, K1",         4, "B11 KANDW");
        eq({0xc4, 0xe3, 0x79, 0x30, 0xc1, 0x01}, "KSHIFTRB K0, K1, 0x1",     6, "B11 KSHIFTRB");
        eq({0xc4, 0xe2, 0x79, 0xdc, 0xc1},       "VAESENC XMM0, XMM0, XMM1", 5, "B11 VAESENC");
        eq({0xc4, 0xe3, 0x79, 0x68, 0xc1, 0x30}, "VFMADDPS XMM0, XMM0, XMM1, XMM3", 6, "B11 FMA4 W0");
        eq({0xc4, 0xe3, 0xf9, 0x68, 0xc1, 0x30}, "VFMADDPS XMM0, XMM0, XMM3, XMM1", 6, "B11 FMA4 W1 swaps sources");
        // Unnamed but measured: "(unknown)", not "(bad)"; undefined opcodes stay "(bad)".
        eq({0x0f, 0x38, 0x50, 0xc0}, "(unknown)", 4, "B11 unnamed 0f 38 row");
        eq({0x0f, 0x04},             "(bad)",     2, "B11 undefined 0f 04");
    }

    // B12: AMD XOP (8F, ModRM.reg != 0) decoded as POP Ev.
    void testXop() {
        eq({0x8f, 0xe9, 0x78, 0xc1, 0xc8},       "VPHADDBW XMM1, XMM0",      5, "B12 XOP map 9");
        eq({0x8f, 0xe8, 0x78, 0xc0, 0xc1, 0x05}, "VPROTB XMM0, XMM1, 0x5",   6, "B12 XOP map 8 imm8");
        eq({0x8f, 0xea, 0x78, 0x10, 0xc1, 0x01, 0x00, 0x00, 0x00}, "BEXTR EAX, ECX, 0x1", 9, "B12 XOP map 10 imm32");
        eq({0x8f, 0xe9, 0x78, 0x90, 0xc1},       "VPROTB XMM0, XMM1, XMM0",  5, "B12 XOP register rotate");
        eq({0x8f, 0xe8, 0x40, 0xa2, 0xc1, 0x30}, "VPCMOV XMM0, XMM7, XMM1, XMM3", 6, "B12 VPCMOV");
        eq({0x8f, 0xe9, 0x78, 0x01, 0xc9},       "BLCFILL EAX, ECX",         5, "B12 TBM group");
        eq({0x8f, 0x00},                         "POP QWORD PTR [RAX]",      2, "B12 8f /0 is still POP");
    }

    // B13: REX.W on CALL / JMP rel read an 8-byte offset.
    void testRexWBranch() {
        eq({0x48, 0xe8, 0x00, 0x00, 0x00, 0x00}, "CALL 0x1006", 6, "B13 48 e8 keeps rel32");
        eq({0x48, 0xe9, 0x00, 0x00, 0x00, 0x00}, "JMP 0x1006",  6, "B13 48 e9 keeps rel32");
    }

    // B36: encodings the CPU rejects were named as valid instructions.
    void testInvalidEncodings() {
        eq({0x8d, 0xc0},             "(bad)", 2, "B36 LEA on a register");
        eq({0xff, 0xd8},             "(bad)", 2, "B36 CALLF on a register");
        eq({0xff, 0xed},             "(bad)", 2, "B36 JMPF on a register");
        eq({0xc6, 0xc8, 0x01},       "(bad)", 3, "B36 c6 /1");
        eq({0xc7, 0x08, 0, 0, 0, 0}, "(bad)", 6, "B36 c7 /1");
        eq({0xf0, 0x01, 0xc0},       "(bad)", 3, "B36 LOCK with a register destination");
        eq({0xf0, 0x90},             "(bad)", 2, "B36 LOCK NOP");
        eq({0xf0, 0x01, 0x00},       "LOCK ADD [RAX], EAX", 3, "B36 LOCK ADD on memory stays");
        eq({0xf0, 0x0f, 0xc7, 0x08}, "LOCK CMPXCHG8B QWORD PTR [RAX]", 4, "B36 LOCK CMPXCHG8B stays");
        // SIMD: a prefix that selects no form, the ModRM form the op lacks, an unused vvvv.
        eq({0xf2, 0x0f, 0xd7, 0xc7}, "(bad)", 4, "B36 F2 on an MMX op is no REPNE");
        eq({0x66, 0x0f, 0x52, 0xc1}, "(bad)", 4, "B36 66 RSQRTPS has no PD form");
        eq({0x66, 0x0f, 0xd7, 0xc1}, "PMOVMSKB EAX, XMM1", 4, "B36 66 PMOVMSKB stays");
        eq({0x0f, 0xd7, 0x00},       "(bad)", 3, "B36 PMOVMSKB takes no memory");
        eq({0x0f, 0x17, 0xc8},       "(bad)", 3, "B36 MOVHPS store takes no register");
        eq({0xc4, 0x61, 0x54, 0x10, 0xc3}, "(bad)", 5, "B36 VMOVUPS with a vvvv it does not use");
        eq({0xc5, 0xf8, 0x10, 0xc1}, "VMOVUPS XMM0, XMM1", 4, "B36 VMOVUPS vvvv 1111 stays");
        eq({0x66, 0x0f, 0x1a, 0x38}, "(bad)", 4, "B36 no BND7");
        eq({0x0f, 0x24, 0xc0},       "(bad)", 3, "B36 MOV TRn is gone in long mode");
        eq({0xc4, 0xe2, 0x79, 0x90, 0x04, 0x88}, "VPGATHERDD XMM0, [RAX + XMM1*4], XMM0", 6, "B36 gather with a SIB stays");
        eq({0xc4, 0xe2, 0x79, 0x90, 0x23}, "(bad)", 5, "B36 gather without a SIB");
        eq({0xc5, 0x54, 0x46, 0xe1}, "(bad)", 4, "B36 no K12 (REX.R on a mask register)");
        eq({0xf3, 0x0f, 0xd6, 0x00}, "(bad)", 4, "B36 MOVQ2DQ takes no memory");
        // VEX.L a row does not have (VEX.128 / VEX.256 / VEX.LZ only), and NP 0F 77.
        eq({0xc5, 0xfd, 0x6e, 0xc0}, "(bad)", 4, "B36 VMOVD is VEX.128 only");
        eq({0xc5, 0xf9, 0x6e, 0xc0}, "VMOVD XMM0, EAX", 4, "B36 VMOVD L0 stays");
        eq({0xc5, 0xfc, 0x12, 0xc1}, "(bad)", 4, "B36 VMOVHLPS is VEX.128 only");
        eq({0xc4, 0xe3, 0x79, 0x18, 0xc1, 0x01}, "(bad)", 6, "B36 VINSERTF128 is VEX.256 only");
        eq({0xc4, 0xe2, 0x79, 0x19, 0xc1}, "(bad)", 5, "B36 VBROADCASTSD is VEX.256 only");
        eq({0xc4, 0xe3, 0xf9, 0x00, 0xc1, 0x01}, "(bad)", 6, "B36 VPERMQ is VEX.256 only");
        eq({0xc4, 0xe2, 0x74, 0xf2, 0xc2}, "(bad)", 5, "B36 ANDN is VEX.LZ");
        eq({0xc4, 0xe2, 0x70, 0xf2, 0xc2}, "ANDN EAX, ECX, EDX", 5, "B36 ANDN L0 stays");
        eq({0x66, 0x0f, 0x77},       "(bad)", 3, "B36 EMMS is NP");
        eq({0x0f, 0x77},             "EMMS",  2, "B36 EMMS stays");
    }

    // B37: names that were wrong or hid the width.
    void testNamingSlips() {
        eq({0xf3, 0x90},             "PAUSE",         2, "B37 f3 90 PAUSE");
        eq({0x41, 0x90},             "XCHG EAX, R8D", 2, "B37 41 90 is XCHG, not NOP");
        eq({0x48, 0x90},             "NOP",           2, "B37 48 90 still NOP");
        eq({0x8c, 0xd8},             "MOV EAX, DS",   2, "B37 Sreg to a register: operand size");
        eq({0x8c, 0x18},             "MOV WORD PTR [RAX], DS", 2, "B37 Sreg to memory: a word");
        eq({0x48, 0x0f, 0x07},       "SYSRETQ",       3, "B37 SYSRETQ");
        eq({0x48, 0xcb},             "RETFQ",         2, "B37 RETFQ");
        eq({0x66, 0xc3},             "RETW",          2, "B37 RETW");
        eq({0xc3},                   "RET",           1, "B37 plain RET");
        eq({0x66, 0x68, 0x01, 0x00}, "PUSHW 0x1",     4, "B37 PUSHW imm16");
        eq({0xf3, 0x0f, 0xae, 0xe8}, "INCSSPD EAX",   4, "B37 CET INCSSP");
        eq({0xf3, 0x0f, 0xae, 0x30}, "CLRSSBSY QWORD PTR [RAX]", 4, "B37 CET CLRSSBSY");
        eq({0xf3, 0x0f, 0xae, 0xc0}, "RDFSBASE EAX",  4, "B37 RDFSBASE, not REP");
        eq({0x0f, 0x18, 0xc2},       "NOP EDX",       3, "B37 0f 18 register form is a NOP");
    }

    // B38: 66 0F 8x read a rel16 while 66 E8 / E9 read a rel32 - now both rel32 (Intel).
    void testOpsize16Jcc() {
        eq({0x66, 0x0f, 0x84, 0x00, 0x00, 0x00, 0x00}, "JZ 0x1007", 7, "B38 66 0f 84 keeps rel32");
    }

    // B39: a bad VEX map ate 3 bytes; SSE4a EXTRQ / INSERTQ came out 2 short.
    void testVexMapAndSse4a() {
        eq({0xc4, 0xc0, 0x01},                   "(bad)", 1, "B39 VEX map 0 is one bad byte");
        eq({0x66, 0x0f, 0x78, 0xc0, 0x01, 0x02}, "EXTRQ XMM0, 0x1, 0x2", 6, "B39 EXTRQ imm pair");
        eq({0xf2, 0x0f, 0x78, 0xc1, 0x01, 0x02}, "INSERTQ XMM0, XMM1, 0x1, 0x2", 6, "B39 INSERTQ imm pair");
        eq({0x66, 0x0f, 0x79, 0xc1},             "EXTRQ XMM0, XMM1", 4, "B39 EXTRQ by register");
        eq({0xf2, 0x0f, 0x2b, 0x00},             "MOVNTSD [RAX], XMM0", 4, "B39 MOVNTSD");
        eq({0xf3, 0x0f, 0x2b, 0x00},             "MOVNTSS [RAX], XMM0", 4, "B39 MOVNTSS");
    }

    void runAll() {
        running("testRexWidth");            testRexWidth();
        running("testMemoryForms");         testMemoryForms();
        running("testRipRelative");         testRipRelative();
        running("testByteRegisters");       testByteRegisters();
        running("testMnemonicWidth");       testMnemonicWidth();
        running("testDefault64Width");      testDefault64Width();
        running("testInvalidOpcode");       testInvalidOpcode();
        running("testRexRegisterExtension");testRexRegisterExtension();
        running("testModernPrologue");      testModernPrologue();
        running("testUnknownOpcodeLength"); testUnknownOpcodeLength();
        running("testGroup3ImmediateWidth");testGroup3ImmediateWidth();
        running("testMovReg8Imm");          testMovReg8Imm();
        running("testEvexLength");          testEvexLength();
        running("testMemoryOperandSize");   testMemoryOperandSize();
        running("testShiftDoubleByCl");     testShiftDoubleByCl();
        running("testNoModRmTwoByte");      testNoModRmTwoByte();
        running("testMovControlRegisters"); testMovControlRegisters();
        running("testNamedFamilies");       testNamedFamilies();
        running("testXop");                 testXop();
        running("testRexWBranch");          testRexWBranch();
        running("testInvalidEncodings");    testInvalidEncodings();
        running("testNamingSlips");         testNamingSlips();
        running("testOpsize16Jcc");         testOpsize16Jcc();
        running("testVexMapAndSse4a");      testVexMapAndSse4a();
    }

public:
    AMD64_Tests() { runAll(); }
};


// Entry point for this suite. Declared in tests/suites.hpp; the checks run in
// AMD64_Tests's constructor, and the shared Tests counters aggregate the results.
void run_amd64_tests() { AMD64_Tests t; }
