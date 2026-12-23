#include "arch/x86_64/x86_64_decoder.hpp"

#include "arch/x86_64/x86_64_instruction.hpp"
#include "arch/x86_64/x86_64_mnemonic.hpp"

namespace voidwalk {

namespace {

// LOCK is legal only on a read-modify-write of memory: the arithmetic and logic ops, the
// bit test-and-sets, XCHG, XADD and the compare-exchanges. Anywhere else the CPU raises #UD.
bool takesLock(const x86_64::Fields& fields, const x86_64_Mnemonic::Simd& simd) {
	if (simd.vex) return false;
	const uint8_t opcode = fields.opcode, reg = fields.reg & 7;
	// AMD's alternative CR8 encoding: LOCK MOV CR0 means CR8, on a register.
	if (simd.map == 1 && (opcode == 0x20 || opcode == 0x22)) return true;
	if (!fields.hasModRM || fields.mod == 3) return false;
	if (simd.map == 0) {
		if (opcode < 0x40) return (opcode & 6) == 0 && (opcode & 0x38) != 0x38;   // ADD..XOR Eb,Gb / Ev,Gv, not CMP
		switch (opcode) {
		case 0x80: case 0x81: case 0x82: case 0x83: return reg != 7;          // group 1, not CMP
		case 0x86: case 0x87: return true;                                    // XCHG
		case 0xF6: case 0xF7: return reg == 2 || reg == 3;                    // NOT, NEG
		case 0xFE: case 0xFF: return reg <= 1;                                // INC, DEC
		default: return false;
		}
	}
	if (simd.map == 1) switch (opcode) {
		case 0xAB: case 0xB3: case 0xBB: return true;                         // BTS, BTR, BTC
		case 0xBA: return reg >= 5;                                           // BTS / BTR / BTC imm
		case 0xB0: case 0xB1: case 0xC0: case 0xC1: return true;              // CMPXCHG, XADD
		case 0xC7: return reg == 1;                                           // CMPXCHG8B / 16B
		default: return false;
	}
	return false;
}

// SIMD ops the CPU takes in one ModRM form only: 1 = a register (mod 11) - PMOVMSKB,
// PEXTRW, MASKMOVQ, MOVMSKPS, the shift-by-imm groups, EXTRQ / INSERTQ, the mask ops;
// 2 = memory - the non-temporal stores, the MOVLPS / MOVHPS / MOVLPD / MOVHPD halves,
// LDDQU, MOVNTDQA, KMOV to memory. 0 = either. `simd.pp` is the column the row took.
int requiredForm(const x86_64::Fields& fields, const x86_64_Mnemonic::Simd& simd) {
	const bool vex = simd.vex == 0xC4 || simd.vex == 0xC5;
	if (simd.vex && !vex) return 0;   // EVEX / XOP rows are not named yet
	const uint8_t opcode = fields.opcode, pp = simd.pp;
	if (simd.map == 1) {
		switch (opcode) {
		case 0x50: case 0x71: case 0x72: case 0x73: case 0xC5: case 0xD7: case 0xF7: return 1;
		case 0x78: case 0x79: return (!vex && (pp == 1 || pp == 3)) ? 1 : 0;   // not VMREAD / VMWRITE
		case 0xD6: return (!vex && pp >= 2) ? 1 : 0;                            // MOVQ2DQ / MOVDQ2Q
		case 0x13: case 0x17: case 0x2B: case 0xE7: return 2;
		case 0x12: case 0x16: return (pp == 1) ? 2 : 0;                         // MOVLPD / MOVHPD
		case 0xF0: return (pp == 3) ? 2 : 0;                                    // LDDQU
		default: break;
		}
		if (vex && ((opcode >= 0x41 && opcode <= 0x4B) || opcode == 0x92 || opcode == 0x93 || opcode == 0x98 || opcode == 0x99)) return 1;
		if (vex && opcode == 0x91) return 2;
	}
	if (simd.map == 2 && opcode == 0x2A && pp == 1) return 2;                   // MOVNTDQA
	if (simd.map == 3 && vex && opcode >= 0x30 && opcode <= 0x33) return 1;     // KSHIFT
	return 0;
}

// The VEX.L a row demands, from the SDM's VEX.128 / VEX.256 / VEX.LZ forms: 0 = L must be
// 0 (VMOVD, VPINSRW, the MOVLPS halves, BMI...), 1 = L must be 1 (VINSERTF128, VPERMQ,
// VBROADCASTSD...), -1 = either (most rows; the scalar rows are LIG). maskOp() checks
// the mask ops' L itself. Anything else is #UD, and objdump has it as (bad).
int requiredL(const x86_64::Fields& fields, const x86_64_Mnemonic::Simd& simd) {
	if (simd.vex != 0xC4 && simd.vex != 0xC5) return -1;
	const uint8_t opcode = fields.opcode, pp = simd.pp;
	if (simd.map == 1) {
		if (pp <= 1 && (opcode == 0x12 || opcode == 0x13 || opcode == 0x16 || opcode == 0x17)) return 0;   // VMOVLPS / HPS / LPD / HPD
		if (pp == 0 && opcode == 0xAE) return 0;                                                            // VLDMXCSR / VSTMXCSR
		if (pp == 1 && (opcode == 0x6E || opcode == 0x7E || opcode == 0xC4 || opcode == 0xC5
		                || opcode == 0xD6 || opcode == 0xF7)) return 0;            // VMOVD / VMOVQ, VPINSRW, VPEXTRW, VMASKMOVDQU
		if (pp == 2 && opcode == 0x7E) return 0;                                   // VMOVQ
	}
	if (simd.map == 2) {
		if (opcode >= 0xF2) return 0;                                              // BMI1 / BMI2, ANDN to SHRX
		if (pp == 1 && (opcode == 0x41 || opcode == 0xDB)) return 0;               // VPHMINPOSUW, VAESIMC
		if (pp == 1 && (opcode == 0x16 || opcode == 0x19 || opcode == 0x1A || opcode == 0x36 || opcode == 0x5A))
			return 1;                                       // VPERMPS, VBROADCASTSD / F128, VPERMD, VBROADCASTI128
	}
	if (simd.map == 3) {
		if (opcode == 0xF0) return 0;                                              // RORX
		if (pp == 1) switch (opcode) {
		case 0x14: case 0x15: case 0x16: case 0x17:                                // VPEXTRB / W / D / Q, VEXTRACTPS
		case 0x20: case 0x21: case 0x22:                                           // VPINSRB, VINSERTPS, VPINSRD / Q
		case 0x41: case 0x60: case 0x61: case 0x62: case 0x63: case 0xDF: return 0;   // VDPPD, VPCMPxSTRx, VAESKEYGENASSIST
		case 0x00: case 0x01: case 0x06: case 0x46:                                // VPERMQ / PD, VPERM2F128 / I128
		case 0x18: case 0x19: case 0x38: case 0x39: return 1;                      // VINSERT / VEXTRACT F128 / I128
		default: break;
		}
	}
	return -1;
}

} // namespace

// Sweep: the row keeps the length and control flow; the Fields are dropped unrendered.
uint64_t X86Decoder::decodeLine(AddressSpace& contents,
                                uint64_t fileOffset,
                                uint64_t vaddr,
                                Row& row) {
	x86_64::Fields fields;
	x86_64_Mnemonic::Simd simd;
	const uint64_t next = parse(contents, fileOffset, vaddr, fields, simd);
	if (next <= fileOffset) return next;
	row.length = fields.length;
	x86_64::controlFlow(fields, simd, row.flow, row.target);
	return next;
}

// Display: the same parse, then the x86_64 constructor renders it.
std::string X86Decoder::decodeLineString(AddressSpace& contents,
                                         uint64_t fileOffset,
                                         uint64_t vaddr) {
	x86_64::Fields fields;
	x86_64_Mnemonic::Simd simd;
	if (parse(contents, fileOffset, vaddr, fields, simd) <= fileOffset) return "(bad)";
	return std::move(x86_64(fields, simd).decodeLineString());
}

// Decodes one x86/x86-64 instruction: prefixes, REX or VEX, opcode (including the 0F
// and 0F 38 / 0F 3A escapes), ModRM, SIB, displacement and immediates, resolved into
// `fields` and `simd`.
//
// Returns the offset just past the instruction, or `fileOffset` unchanged if the
// instruction ran past end-of-file. Never reads more than 15 bytes: one that needs
// more is a "(bad)" row of the 15 it had.
uint64_t X86Decoder::parse(AddressSpace& contents,
                           uint64_t fileOffset,
                           uint64_t vaddr,
                           x86_64::Fields& fields,
                           x86_64_Mnemonic::Simd& simd) const {
	using M = x86_64_Mnemonic;
	using ADDRESSING = M::ADDRESSING;
	using SIZE = M::SIZE;
	using Default64 = M::OpcodeInfo::Default64;
	struct TooLong {};

	fields.is64Bit = is64Bit_;

	// Every byte goes through here, so fields.bytes always holds exactly what was consumed.
	auto nextByte = [&]() -> uint8_t {
		if (fields.length == 15) throw TooLong{};
		fields.bytes[fields.length] = contents.read_u8(fileOffset + fields.length);
		return fields.bytes[fields.length++];
	};
	auto readLittleEndian = [&](unsigned byteCount) {   // little-endian, byteCount bytes
		uint64_t value = 0;
		for (unsigned i = 0; i < byteCount; ++i) value |= static_cast<uint64_t>(nextByte()) << (8 * i);
		return value;
	};
	auto signExtend = [](uint64_t value, unsigned byteCount) { const unsigned shift = 64 - 8 * byteCount; return static_cast<int64_t>(value << shift) >> shift; };
	auto mask = [](unsigned bits) { return (bits == 64) ? ~0ull : (1ull << bits) - 1; };
	auto finish = [&] { return fileOffset + fields.length; };   // where the next instr begins

	try {
		// --- PREFIXES. A REX counts only as the last byte before the opcode: the CPU
		// ignores one followed by a legacy prefix, and the last of several wins.
		bool hasOpSizePrefix = false, hasAddrSizePrefix = false;
		uint8_t currentByte = nextByte();
		for (;; currentByte = nextByte()) {
			if (is64Bit_ && (currentByte & 0xF0) == 0x40) { fields.rexPrefix = currentByte; continue; }
			if (!M::isPrefix(currentByte)) break;
			fields.rexPrefix = 0;
			switch (currentByte) {
			case 0x66: hasOpSizePrefix = true; break;
			case 0x67: hasAddrSizePrefix = true; break;
			case 0xF0: fields.hasLock = true; break;
			case 0xF2: case 0xF3: fields.repPrefix = currentByte; break;
			default: fields.segmentPrefix = currentByte; break;
			}
		}

		// --- OPCODE
		fields.opcode = currentByte;
		if (currentByte == 0x0F) {
			simd.map = 1;
			fields.opcode = nextByte();
			// 0F 38 / 0F 3A are escapes into the three-byte maps: the byte after them is
			// the opcode, not a ModRM.
			if (fields.opcode == 0x38 || fields.opcode == 0x3A) {
				simd.map = (fields.opcode == 0x38) ? 2 : 3;
				fields.opcode = nextByte();
			}
			// In these maps a 66 / F2 / F3 may be the opcode's mandatory prefix rather than
			// a modifier (F2/F3 win over 66): the column the row lookup tries.
			simd.pp = (fields.repPrefix == 0xF2) ? 3 : (fields.repPrefix == 0xF3) ? 2 : hasOpSizePrefix ? 1 : 0;
		}
		// C4 / C5 open a 3- / 2-byte VEX prefix: always in long mode, and in legacy mode
		// when the next byte cannot be LES / LDS's ModRM (those take memory, mod != 11).
		// 62 opens EVEX by the same rule against BOUND.
		else if (currentByte == 0x62 && (is64Bit_ || contents.read_u8(fileOffset + fields.length) >= 0xC0)) {
			// P0 = R X B R' 0 m m m, P1 = W v v v v 1 p p, P2 = z L' L b V' a a a. Only the
			// shape matters for now (no names yet): ModRM always, an imm8 by map / opcode.
			const uint8_t p0 = nextByte(), p1 = nextByte(), p2 = nextByte();
			simd.vex = 0x62;
			simd.map = p0 & 0x07;
			simd.pp = p1 & 0x03;
			simd.W = p1 >> 7;
			simd.L = (p2 >> 5) & 3;
			simd.vvvv = (~p1 >> 3) & (is64Bit_ ? 15 : 7);
			if (is64Bit_) fields.rexPrefix = 0x40 | simd.W << 3 | ((~p0 >> 5) & 7);
			if (simd.map == 0 || simd.map == 4 || simd.map == 7) {   // no such map: one bad byte, as objdump has it
				fields.isInvalid = true;
				fields.length = 1;
				return finish();
			}
			fields.opcode = nextByte();
		}
		// 8F with a ModRM.reg other than 0 (POP Ev's only one) opens AMD's 3-byte XOP prefix,
		// laid out like C4's: RXB.mmmmm, then W.vvvv.L.pp. Maps 8-10 exist.
		else if (currentByte == 0x8F && ((contents.read_u8(fileOffset + fields.length) >> 3) & 7) != 0) {
			const uint8_t xop1 = nextByte(), xop2 = nextByte();
			simd.vex = 0x8F;
			simd.map = xop1 & 0x1F;
			simd.pp = xop2 & 0x03;
			simd.W = xop2 >> 7;
			simd.L = (xop2 >> 2) & 1;
			simd.vvvv = (~xop2 >> 3) & (is64Bit_ ? 15 : 7);
			if (is64Bit_) fields.rexPrefix = 0x40 | simd.W << 3 | ((~xop1 >> 5) & 7);
			if (simd.map < 8 || simd.map > 10) {
				fields.isInvalid = true;
				fields.length = 1;
				return finish();
			}
			fields.opcode = nextByte();
		}
		else if ((currentByte == 0xC4 || currentByte == 0xC5) && (is64Bit_ || contents.read_u8(fileOffset + fields.length) >= 0xC0)) {
			const bool threeByteVex = currentByte == 0xC4;
			const uint8_t vex1 = nextByte();
			const uint8_t vex2 = threeByteVex ? nextByte() : vex1;   // C5's one byte is laid out like C4's second
			simd.vex = currentByte;
			simd.map = threeByteVex ? (vex1 & 0x1F) : 1;
			simd.pp = vex2 & 0x03;
			simd.W = threeByteVex && (vex2 & 0x80);
			simd.L = (vex2 >> 2) & 1;
			simd.vvvv = (~vex2 >> 3) & (is64Bit_ ? 15 : 7);
			// R, X, B are stored inverted. Folded into a REX they extend ModRM and SIB as usual.
			if (is64Bit_) fields.rexPrefix = 0x40 | simd.W << 3 | ((~vex1 >> 5) & (threeByteVex ? 7 : 4));
			if (simd.map < 1 || simd.map > 3) {   // no such map: one bad byte, as objdump has it
				fields.isInvalid = true;
				fields.length = 1;
				return finish();
			}
			fields.opcode = nextByte();
		}
		else if (is64Bit_ && M::opcodeTable()[currentByte].isInvalid) {
			fields.isInvalid = true;
			return finish();
		}

		// --- MOD R/M, then the real row it selects.
		const bool hasModRM = (simd.vex == 0x62 || simd.vex == 0x8F) ? true          // every EVEX / XOP opcode
		                    : simd.vex ? !(simd.map == 1 && fields.opcode == 0x77)   // all VEX but VZEROUPPER / VZEROALL
		                    : (simd.map == 0) ? M::opcodeTable()[fields.opcode].hasRMByte
		                    : (simd.map == 1) ? M::twoByteTable()[fields.opcode].hasRMByte
		                    : true;   // every 0F 38 / 0F 3A opcode
		uint8_t modRM = 0;
		if (hasModRM) {
			modRM = nextByte();
			fields.hasModRM = true;
			fields.mod = modRM >> 6;
			fields.reg = ((modRM >> 3) & 7) | (fields.rexPrefix & 4) << 1;   // REX.R
			fields.rm  = (modRM & 7) | (fields.rexPrefix & 1) << 3;          // REX.B
			// MOV to / from CRn / DRn is always the register form: the CPU ignores mod, so
			// there is no SIB or displacement to read whatever it says.
			if (!simd.vex && simd.map == 1 && ((fields.opcode & 0xFC) == 0x20 || (fields.opcode & 0xFD) == 0x24)) fields.mod = 3;
		}
		// Pass the whole ModRM byte: groups key on reg internally, x87 needs it all.
		fields.info = (simd.vex == 0x62) ? M::evexRow(simd.map, fields.opcode)
		       : (simd.vex == 0x8F) ? M::xopResolvedInfo(fields.opcode, modRM, simd)
		       : simd.vex ? M::vexResolvedInfo(fields.opcode, modRM, simd)
		       : (simd.map == 0) ? M::resolvedInfo(fields.opcode, modRM, is64Bit_)
		       : (simd.map == 1) ? M::twoByteResolvedInfo(fields.opcode, modRM, simd)
		       : M::threeByteResolvedInfo(fields.opcode, simd);

		// One-byte rows a prefix renames: F3 90 is PAUSE, not REP NOP, and 90 with REX.B is
		// XCHG R8, rAX - only plain 90 (XCHG rAX, rAX) is the NOP.
		if (!simd.vex && simd.map == 0 && fields.opcode == 0x90) {
			static constexpr M::OpcodeInfo pause{ "PAUSE", "", false, {}, -1 };
			if (fields.rexPrefix & 1) fields.info = M::opcodeTable()[0x91];   // its +r register comes from the opcode: R8
			else if (fields.repPrefix == 0xF3) { fields.info = pause; fields.repPrefix = 0; }
		}

		// --- WIDTHS. A mandatory prefix is part of the opcode: it neither prints nor resizes.
		// VEX.pp always is one; a legacy column only when the row took it. Untaken, it is no column.
		simd.mandatory = simd.vex ? simd.pp != 0 : fields.info.mandatoryPrefix != 0;
		if (!simd.mandatory) simd.pp = 0;
		else if (simd.pp == 1) hasOpSizePrefix = false;
		else fields.repPrefix = 0;
		const bool rexW = fields.rexPrefix & 8;
		const Default64 default64 = is64Bit_ ? fields.info.default64 : Default64::None;
		fields.opSize = (rexW || default64 == Default64::f64) ? 64 : hasOpSizePrefix ? 16 : (default64 == Default64::d64) ? 64 : 32;
		// Long mode's 67 selects 32-bit addressing; only legacy mode drops to 16.
		fields.addrSize = is64Bit_ ? (hasAddrSizePrefix ? 32 : 64) : (hasAddrSizePrefix ? 16 : 32);
		// CMPXCHG8B under REX.W is CMPXCHG16B (the row's text64): an m128.
		if (!simd.vex && simd.map == 1 && fields.opcode == 0xC7 && rexW && fields.info.text == "CMPXCHG8B")
			fields.info.operands[0].size = SIZE::o;

		// --- ENCODINGS THE CPU REJECTS (#UD), though their length is well defined: the
		// sweep steps over them whole and shows "(bad)". A memory-only operand (M) given a
		// register - LEA, LES, far CALL / JMP through FF /3 /5, MOVBE...; C6 / C7 with a
		// ModRM.reg other than 0 (bar XABORT / XBEGIN); a LOCK where none can go.
		bool memoryOnly = false;
		for (const auto& operand : fields.info.operands) memoryOnly |= operand.addressingMode == ADDRESSING::M;
		if (fields.hasModRM && fields.mod == 3 && memoryOnly) fields.isInvalid = true;
		if (!simd.vex && simd.map == 0 && (fields.opcode == 0xC6 || fields.opcode == 0xC7) && (fields.reg & 7) != 0 && modRM != 0xF8)
			fields.isInvalid = true;
		if (fields.hasLock && !takesLock(fields, simd)) fields.isInvalid = true;
		// The 386's MOV TRn is gone in long mode.
		if (is64Bit_ && !simd.vex && simd.map == 1 && (fields.opcode & 0xFD) == 0x24) fields.isInvalid = true;
		// A SIMD op given the ModRM form it does not have.
		if (fields.hasModRM && !M::isUnnamed(fields.info.text)) {
			const int form = requiredForm(fields, simd);
			if ((form == 1 && fields.mod != 3) || (form == 2 && fields.mod == 3)) fields.isInvalid = true;
			const int L = requiredL(fields, simd);
			if (L >= 0 && simd.L != L) fields.isInvalid = true;
		}
		// EMMS is NP 0F 77: a 66 / F2 / F3 in front is #UD.
		if (!simd.vex && simd.map == 1 && fields.opcode == 0x77 && (hasOpSizePrefix || fields.repPrefix)) fields.isInvalid = true;
		// MPX has four bound registers (BND4-7 do not exist), AVX-512 eight mask registers.
		for (const auto& operand : fields.info.operands)
			if ((operand.addressingMode == ADDRESSING::Bg && fields.reg > 3)
			    || (operand.addressingMode == ADDRESSING::Be && fields.mod == 3 && fields.rm > 3)
			    || (operand.addressingMode == ADDRESSING::Kg && fields.reg > 7)
			    || (operand.addressingMode == ADDRESSING::Kh && simd.vvvv > 7))
				fields.isInvalid = true;
		// VEX / XOP.vvvv must be 1111 (here: 0) on a row that takes no register from it.
		if ((simd.vex == 0xC4 || simd.vex == 0xC5 || simd.vex == 0x8F) && simd.vvvv != 0 && !M::isUnnamed(fields.info.text)) {
			bool usesVvvv = fields.info.nds;
			for (const auto& operand : fields.info.operands)
				usesVvvv |= operand.addressingMode == ADDRESSING::H || operand.addressingMode == ADDRESSING::Kh;
			if (!usesVvvv) fields.isInvalid = true;
		}

		// --- SIB / DISPLACEMENT
		if (fields.hasModRM && fields.mod != 3) {
			const uint8_t rmField = modRM & 7;
			unsigned displacementSize = (fields.mod == 1) ? 1 : 0;
			if (fields.addrSize == 16) {
				if (fields.mod == 2 || (fields.mod == 0 && rmField == 6)) displacementSize = 2;
			}
			else {
				if (rmField == 4) {
					const uint8_t sib = nextByte();
					fields.hasSIB = true;
					fields.scale = 1 << (sib >> 6);                        // 00/01/10/11 -> *1/*2/*4/*8
					fields.index = ((sib >> 3) & 7) | (fields.rexPrefix & 2) << 2;    // REX.X
					fields.base  = (sib & 7) | (fields.rexPrefix & 1) << 3;           // REX.B
				}
				if (fields.mod == 2 || (fields.mod == 0 && (rmField == 5 || (fields.hasSIB && (fields.base & 7) == 5)))) displacementSize = 4;
			}
			if (displacementSize) {
				fields.hasDisplacement = true;
				fields.displacement = signExtend(readLittleEndian(displacementSize), displacementSize);
			}
		}

		// A gather's vector index lives in the SIB byte: without one there is none.
		for (const auto& operand : fields.info.operands)
			if (operand.addressingMode == ADDRESSING::VSIB && !fields.hasSIB) fields.isInvalid = true;

		// 3DNow! (0F 0F /r ib): the trailing byte is no immediate but the real opcode.
		if (!simd.vex && simd.map == 1 && fields.opcode == 0x0F) fields.info = M::threeDNowTable()[nextByte()];

		// --- IMMEDIATE(s), in operand order. L is a register number in an imm8's top bits.
		int immIndex = 0;
		for (const auto& operand : fields.info.operands) {
			const ADDRESSING mode = operand.addressingMode;
			if ((mode != ADDRESSING::I && mode != ADDRESSING::J && mode != ADDRESSING::A && mode != ADDRESSING::O
			     && mode != ADDRESSING::L && mode != ADDRESSING::I2) || immIndex == 2)
				continue;

			unsigned byteCount;
			switch (operand.size) {
			case SIZE::b: case SIZE::bs: byteCount = 1; break;   // bs occupies 1 byte too
			case SIZE::w: byteCount = 2; break;
			case SIZE::d: byteCount = 4; break;
			case SIZE::v: byteCount = rexW ? 8 : (fields.opSize == 16) ? 2 : 4; break;
			default:      byteCount = (fields.opSize == 16) ? 2 : 4; break;   // z, and p's offset
			}
			if (mode == ADDRESSING::O) byteCount = fields.addrSize / 8;
			if (mode == ADDRESSING::L) byteCount = 1;    // a register number in an imm8, whatever its size names
			if (mode == ADDRESSING::I2) byteCount = 2;   // two imm8s, kept together
			if (mode == ADDRESSING::J && byteCount > 4) byteCount = 4;   // REX.W never widens a branch offset past rel32

			uint64_t value = readLittleEndian(byteCount);
			if (mode == ADDRESSING::A)
				value |= readLittleEndian(2) << 32;   // ptr16:16 / ptr16:32: the segment follows the offset
			else if (mode == ADDRESSING::J) {
				// rel is counted from the END of the instruction - it is always the last
				// field, so fields.length is now the full length. IP wraps at the operand width.
				value = vaddr + fields.length + signExtend(value, byteCount);
				if (!is64Bit_) value &= mask(fields.opSize == 16 ? 16 : 32);
			}
			else if (mode == ADDRESSING::I && (operand.size == SIZE::bs || (operand.size == SIZE::z && fields.opSize == 64)))
				value = static_cast<uint64_t>(signExtend(value, byteCount)) & mask(fields.opSize);   // the CPU sign-extends these
			fields.immediates[immIndex++] = value;
		}

		return finish();
	}
	catch (const std::length_error&) { return fileOffset; }
	catch (const TooLong&) {
		fields.isInvalid = true;
		return finish();
	}
}

} // namespace voidwalk
