#pragma once
#include <cstdint>
#include <array>
#include <string>
#include <string_view>


namespace voidwalk {

// The x86 / x86-64 encoding tables and the lookups over them.
//
// All static: this is a namespace with a class's access control, holding no state.
// The tables themselves are built once in x86_64_tables.cpp and handed out by
// const reference (see the accessor block below for why they are functions).
//
// Table layout mirrors the encoding's own structure:
//   opcodeTable    the 256 one-byte opcodes
//   twoByteTable   the 256 opcodes behind the 0F escape
//   prefixedTable  the 0F rows a 66 / F3 / F2 mandatory prefix selects (SSE, POPCNT...)
//   threeByteTable the 0F 38 / 0F 3A rows (SSSE3's MMX forms, SSE4.1, SSE4.2)
//   threeDNowTable 3DNow!, keyed by the byte after 0F 0F's operands
//   vexTable       the VEX-encoded rows (AVX, AVX2, FMA, BMI1/2)
//   grp1..grp5     group escapes, selected by ModRM.reg
//   x87Mem/Reg     the x87 maps, selected by the whole ModRM byte
//
// Callers should not index these directly. A raw row may be a group escape, whose
// `text` is a placeholder - go through resolvedInfo() / twoByteResolvedInfo(),
// which follow the escape to the real entry.
//
// The tables are shared between the 32- and 64-bit decode; entries that do not
// exist in long mode are flagged isInvalid rather than removed.
class x86_64_Mnemonic{
public:

//   E=modrm r/m, G=modrm reg, I=imm, J=rel offset, O=moffs, S=seg reg, M=memory,
//   A=far ptr, Z=register in low 3 bits of opcode (+r), AL/eAX/DX/CL/One=implicit
//   X/Y=string source [rSI] / destination [rDI]
//   ST=x87 operand whose text is baked into value (ST / ST(i) / AX): the renderer's
//   value fallback prints it verbatim, so no operand-switch case is needed - the
//   mode only has to be non-None (so it joins) and non-immediate (so it eats no bytes).
//   V=XMM in ModRM.reg, W=XMM or memory in ModRM.rm, P=MMX in ModRM.reg, Q=MMX or memory in ModRM.rm
//   H=VEX.vvvv register, L=vector register in imm8[7:4], VSIB=memory with a vector index (gathers)
//   V/W/H/L are YMM under VEX.L unless sized dq; H sized y is a general register
//   Cr/Dr/Tr=control / debug / test register in ModRM.reg (MOV CRn / DRn, the 386's MOV TRn)
//   Bg=MPX bound register in ModRM.reg, Be=bound register or memory in ModRM.rm
//   Kg/Ke/Kh=AVX-512 mask register in ModRM.reg / ModRM.rm (or memory) / VEX.vvvv
//   I2=two imm8s printed apart (SSE4a EXTRQ / INSERTQ's length, index)
enum class ADDRESSING : uint8_t {
	None, E, G, I, J, O, S, M, A, Z, AL, eAX, DX, CL, One,
	eCX, eDX, eBX, eSP, eBP, eSI, eDI,
	ES, CS, SS, DS,
	X, Y, F,
	DL, BL, AH, CH, DH, BH,
	ST,
	V, W, P, Q,
	H, L, VSIB,
	Cr, Dr, Bg, Be, Kg, Ke, Kh, I2, Tr
};
// b=8 w=16 d=32 v=16/32/64 (operand size) z=16/32 (never 64) p=far a=bound;
// bs=imm8 sign-extended to operand size (83/6B/6A); y=32/64 (never 16); dq=always XMM, even under VEX.L
// q=64 t=80 (x87 m80, far m16:64) o=128 (CMPXCHG16B, INVEPT); wv=w in memory, v as a register
// (MOV Sreg, SLDT, LAR: "Mw/Rv"); adr=the address size (MOVDIR64B's destination register)
// Memory operands print a size (DWORD PTR) only from these; None and dq leave it unsaid.
enum class SIZE : uint8_t { None, b, w, v, z, p, a, bs, d, y, dq, q, t, o, wv, adr };

enum class REGISTER : uint16_t {
	AX = 0x00,
	CX = 0x01,
	DX = 0x02,
	BX = 0x03,
	SP = 0x04,    // also AH
	BP = 0x05,   // also CH
	SI = 0x06,  // also DH
	DI = 0x07  // also BH
};

enum class Prefix : uint16_t {
	LOCK = 0xF0,
	REPNE = 0xF2,
	REP = 0xF3,

	// ---segment override

	CS = 0x2E,
	SS = 0x36,
	DS = 0x3E,
	ES = 0X26,
	FS = 0x64,
	GS = 0x65,

	// ---

	HLT = 0xF4,
	CMC = 0xF5,
	INT1 = 0xF1,
	OPSIZE = 0x66,

	// ---branch hints

	NT = 0x2E,
	T = 0x3E,

	// ---

	ADDRSIZE = 0x67


};

	// One operand slot of an opcode-table row. Purely static table data - it
	// describes what the operand IS, never what a particular instruction decoded to.
	struct TableOperand {
		ADDRESSING addressingMode;   // E, G, I, J, M, Z, None, ...
		SIZE       size;             // b, v, z, bs, ... (None = inherit)

		// Text of an operand the row names outright - "AL", "DX", "1", "ST(1)". Empty
		// when the operand comes from the bytes, or (eAX-class, X/Y) from the operand
		// or address width.
		std::string_view value;
	};

	// One row of an opcode table: everything known about an opcode before any
	// instruction bytes are looked at.
	struct OpcodeInfo {

		// Long-mode default operand size.
		//   None  32-bit default, REX.W promotes to 64
		//   d64   64-bit default, but a 0x66 prefix drops it to 16 (PUSH/POP)
		//   f64   forced 64-bit, 0x66 ignored entirely (near branches)
		// Ignored by a 32-bit decode.
		enum class Default64 { None, d64, f64 };

		std::string_view text;    // default mnemonic
		std::string_view text16;  // mnemonic at 16-bit operand size; empty means use `text`
		bool hasRMByte;           // a ModRM byte follows the opcode

		// Up to three operands, in printed order. The first slot whose
		// addressingMode is ADDRESSING::None ends the list.
		TableOperand operands[3];

		// > 0 when this opcode is a group escape whose real meaning comes from
		// ModRM.reg (or the whole ModRM byte, for x87); -1 when it is not a group.
		// Callers must resolve through resolvedInfo() rather than reading this row.
		int groupNumber;

		// The opcode does not exist in 64-bit mode. The tables are shared with the
		// 32-bit decode, which ignores this.
		bool isInvalid;

		std::string_view text64;  // mnemonic at 64-bit operand size; empty means use `text`
		Default64 default64;

		// The 66 / F3 / F2 this row takes as part of its opcode (prefixedTable rows);
		// 0 for none. Such a prefix is neither printed nor applied to the operand size.
		uint8_t mandatoryPrefix;

		// VEX rows: the vvvv register is an extra operand right after the first one, of
		// the same class and width (VADDPS ymm1, ymm2, ymm3). Rows that put it anywhere
		// else name it outright with an H operand.
		bool nds = false;
	};

	// SIMD details the decoder found; the renderer needs them to pick the name.
	struct Simd {
		uint8_t map = 0;        // which opcode table: 0 = one-byte, 1 = 0F, 2 = 0F 38, 3 = 0F 3A;
		                        // EVEX adds 5 / 6 (FP16), XOP has 8 / 9 / 10 (its own maps)
		uint8_t pp = 0;         // which prefix column: 0 = none, 1 = 66, 2 = F3, 3 = F2
		bool mandatory = false; // the 66/F3/F2 was part of the opcode, not a normal prefix
		uint8_t vex = 0;        // AVX: 0xC4 or 0xC5, AVX-512: 0x62, AMD XOP: 0x8F, otherwise 0
		uint8_t vvvv = 0;       // AVX: number of the extra register
		uint8_t L = 0;          // AVX: 0 = XMM, 1 = YMM (EVEX: 2 = ZMM)
		uint8_t W = 0;          // AVX: 1 picks a row's text64 name (PD over PS, Q over D)
	};

	// A row that names no instruction: "(bad)" for an encoding the CPU rejects, "(unknown)"
	// for one whose length is known but whose name the tables do not have. Either renders
	// as the bare word, with no operands and no control flow.
	static bool isUnnamed(std::string_view text) { return text.empty() || text == "(bad)" || text == "(unknown)"; }

	// Register `regNumber` (0-15, REX bits already folded in) at `bits` wide. Without a REX
	// prefix 8-bit regs 4-7 are AH/CH/DH/BH; with any REX they are SPL/BPL/SIL/DIL.
	// Never throws: an index the encoding cannot produce names "(bad)".
	static std::string registerOf(unsigned regNumber, unsigned bits, bool hasREX) {
		static constexpr std::string_view r8[] = { "AL","CL","DL","BL","AH","CH","DH","BH" };

		static constexpr std::string_view r8Rex[] = { "AL","CL","DL","BL" ,
													   "SPL", "BPL", "SIL", "DIL",
													   "R8B", "R9B", "R10B", "R11B", "R12B", "R13B", "R14B", "R15B" };

		static constexpr std::string_view r16[] = { "AX","CX","DX","BX","SP","BP","SI","DI" ,
													"R8W", "R9W", "R10W", "R11W", "R12W", "R13W", "R14W", "R15W" };

		static constexpr std::string_view r32[] = { "EAX","ECX","EDX","EBX","ESP","EBP","ESI","EDI",
											"R8D", "R9D", "R10D", "R11D", "R12D", "R13D", "R14D", "R15D" };

		static constexpr std::string_view r64[] = { "RAX","RCX","RDX","RBX","RSP","RBP","RSI","RDI",
											"R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15" };

		if (regNumber > 15 || (bits == 8 && !hasREX && regNumber > 7)) return "(bad)";

		switch (bits) {
		case 8:  return std::string(hasREX ? r8Rex[regNumber] : r8[regNumber]);
		case 16: return std::string(r16[regNumber]);
		case 64: return std::string(r64[regNumber]);
		default: return std::string(r32[regNumber]);
		}
	}


	// ModRM.reg as a segment register (MOV Ew,Sw / MOV Sw,Ew). reg 6 and 7 name no
	// segment register, so the encoding is invalid - but a linear sweep of .text runs
	// over data and over opcodes we cannot decode yet, so invalid encodings are normal
	// and must not kill the run. Mark them the way objdump does instead of throwing.
	static std::string segmentOf(uint16_t regNumber) {
		constexpr std::string_view names[8] = { "ES", "CS", "SS", "DS", "FS", "GS", "(bad)", "(bad)" };
		return std::string(names[regNumber & 0x07]);
	}

	// ---------------------------------------------------------------------
	// Opcode tables. Defined in x86_64_tables.cpp - see that file for why.
	//
	// Each accessor returns a reference to a function-local `static constexpr`
	// array, so the table is built at compile time and the call is a plain
	// address load with no guard variable.
	// ---------------------------------------------------------------------
	static const std::array<std::string_view, 256>& prefixTable();
	static const std::array<OpcodeInfo, 256>& opcodeTable();
	static const std::array<OpcodeInfo, 8>& grp1Table();
	static const std::array<OpcodeInfo, 8>& grp2Table();
	static const std::array<OpcodeInfo, 8>& grp3Table();
	static const std::array<OpcodeInfo, 8>& grp4Table();
	static const std::array<OpcodeInfo, 8>& grp5Table();
	static const std::array<OpcodeInfo, 8>& groupTableOf(uint32_t opcode);
	static const OpcodeInfo& groupEntryOf(uint32_t opcode, uint8_t reg);
	static const std::array<OpcodeInfo, 64>& x87MemTable();
	static const std::array<OpcodeInfo, 512>& x87RegTable();
	// x87 (opcodes D8..DF): picks the memory map on mod != 11 and the register map
	// otherwise, both keyed by the full ModRM byte rather than just reg.
	static OpcodeInfo x87ResolvedInfo(uint32_t opcode, uint8_t modRM);

	// The real table row for one-byte opcode `opcode`. Follows a group escape through
	// ModRM.reg and an x87 opcode through the whole ModRM byte; returns the plain
	// row for everything else. Pass the entire ModRM byte, not just reg. `modRM` is
	// unused when the opcode is neither a group nor x87, so 0 is fine there.
	static OpcodeInfo resolvedInfo(uint32_t opcode, uint8_t modRM, bool is64Bit = false);

	// Stand-in row for a 0F 38 / 0F 3A opcode (legacy or VEX) the tables do not name.
	// `hasImm8` selects the 0F 3A variant, whose encodings carry a trailing imm8.
	// It exists so the length the decoder computes and the name the renderer prints
	// stay consistent for opcodes neither of them really knows.
	static const OpcodeInfo& threeByteRow(bool hasImm8);
	// The 0F 38 / 0F 3A rows, indexed ((map - 2) * 2 + slot) * 256 + opcode, slot 0 = no
	// prefix (SSSE3's MMX forms), 1 = 66 (SSE4.1 / SSE4.2).
	static const std::array<OpcodeInfo, 1024>& threeByteTable();
	// The real row for `opcode` in simd.map 2 (0F 38) or 3 (0F 3A) under the simd.pp
	// column; threeByteRow() for one the tables do not name.
	static OpcodeInfo threeByteResolvedInfo(uint8_t opcode, const Simd& simd);
	// 3DNow! (0F 0F /r ib), indexed by that trailing byte, which is the real opcode.
	static const std::array<OpcodeInfo, 256>& threeDNowTable();
	// VEX rows, indexed ((map - 1) * 4 + pp) * 256 + opcode: map is VEX.mmmmm (1 = 0F,
	// 2 = 0F 38, 3 = 0F 3A), pp is VEX.pp (0 none, 1 = 66, 2 = F3, 3 = F2). A row's
	// text64 is its name under VEX.W1.
	static const std::array<OpcodeInfo, 3072>& vexTable();
	// The real VEX row: the vexTable() row at simd.map / simd.pp with its group and
	// ModRM / L / W special cases resolved; threeByteRow() for one the table does not name.
	static OpcodeInfo vexResolvedInfo(uint8_t opcode, uint8_t modRM, const Simd& simd);
	// AMD XOP (8F, maps 8-10), indexed (map - 8) * 256 + opcode. Map 8 rows carry an imm8,
	// map 10 rows an imm32.
	static const std::array<OpcodeInfo, 768>& xopTable();
	// The real XOP row: groups, and the operand swap XOP.W makes; an "(unknown)" row of
	// the map's shape for one the table does not name.
	static OpcodeInfo xopResolvedInfo(uint8_t opcode, uint8_t modRM, const Simd& simd);
	// EVEX (62): no names yet, only the shape - ModRM, plus an imm8 in map 3 and on the
	// few map 1 opcodes that take one - so the length holds.
	static const OpcodeInfo& evexRow(uint8_t map, uint8_t opcode);
	static const std::array<OpcodeInfo, 256>& twoByteTable();
	// The 0F rows behind a mandatory prefix, indexed (pp - 1) * 256 + opcode, pp being
	// the Simd column (1 = 66, 2 = F3, 3 = F2). An empty `text` means the prefix selects
	// nothing there.
	static const std::array<OpcodeInfo, 768>& prefixedTable();
	// The 0F groups, indexed (groupNumber - 8) * 8 + ModRM.reg. 0F AE's register forms
	// (the fences) sit under the pseudo group 17, 0F 0D (3DNow! PREFETCH) under 18, and
	// the VEX groups past it: 19-21 VEX 0F 71-73, 22 VEX 0F AE, 23 VEX 0F 38 F3 (BMI1).
	static const std::array<OpcodeInfo, 128>& twoByteGroupTable();
	// The real 0F row for `opcode`: the prefixedTable row when the simd.pp column (the
	// 66 / F3 / F2 in force) selects one, else the plain row; then any group resolved
	// through `modRM`. Check mandatoryPrefix on the result for whether the prefix was taken.
	static OpcodeInfo twoByteResolvedInfo(uint32_t opcode, uint8_t modRM, const Simd& simd);



	// > 0 when the opcode is a group: the mnemonic must still be resolved from ModRM.reg.
	static int groupNoOf(uint32_t opcode) { return opcodeTable()[opcode].groupNumber; }
	static bool isGroup(uint32_t opcode) { return opcodeTable()[opcode].groupNumber > 0; }

	// A legacy prefix: LOCK, REP/REPNE, a segment override, 66 or 67. REX is not one.
	static bool isPrefix(uint8_t opcode) { return !prefixTable()[opcode].empty(); }



		// No group entry's mnemonic moves with the operand size, so the 16-bit name is always empty here.
#define G(reg,text, hasRM, op1, op2, op3, group) n[reg] = OpcodeInfo{text,"", hasRM, op1, op2, op3, group}
#define GT(reg,text,group) G(reg, text, true, NOP_, NOP_, NOP_, group)
#define a(name) ADDRESSING::name
#define s(name) SIZE::name
#define OP(mode,sz,val) TableOperand{ a(mode), s(sz), val }
#define NOP_ OP(None,None,"")

	// 0x80-0x83

	// 0xC0/0xC1 (by Ib), 0xD0-0xD3 (by 1 / by CL). /6 SAL is an undocumented alias of /4 SHL.

	// 0xF6 (Eb) / 0xF7 (Ev). Only /0 and /1 take an immediate; /1 is an undocumented
	// alias of /0. /4../7 use AL/eAX implicitly - that is not encoded here. A size of None
	// on the operands means "the width the outer row records" (b for 0xF6, v for 0xF7) -
	// except the immediate, which resolvedInfo() caps at z: 0xF7 is TEST Ev, Iz.

	// 0xFE. /2../7 are illegal.

	// 0xFF. /3 and /5 are the far forms (m16:32); /7 is illegal.

#undef NOP_
#undef OP
#undef s
#undef a
#undef GT
#undef G


	// The group table an opcode extends. Throws if the opcode is not a group.



	// --- x87 FPU instructions

	// Memory forms, indexed (op-0xD8)*8 + reg. Empty rows (invalid /reg) stay "(bad)".

	// Register forms (mod == 11), indexed (op-0xD8)*64 + (ModRM & 0x3F), i.e. reg*8+rm.
	// Regular families (a reg selects the op, rm selects ST(i)) are filled by a loop;
	// the E0-FF individuals (one mnemonic per rm, mostly no operand) are set explicitly.


	static bool isX87(uint32_t opcode) { return opcode >= 0xD8 && opcode <= 0xDF; }

	// Full-ModRM resolution for an x87 escape opcode: memory row by reg, or the
	// register row by the whole reg:rm pair.

	// Merge the flat one-byte row with the entry ModRM selects. Takes the WHOLE ModRM
	// byte now: groups still key on reg (bits 3-5), but x87 needs the full byte, so the
	// dispatch happens here rather than in the caller.


	// Two-byte (0F-escape) opcode map. A SEPARATE 256-entry table keyed by the byte
	// after 0F: 0F B6 is MOVZX, unrelated to one-byte B6. Never index opcodeTable()
	// with an 0F pair - that array is 0x00-0xFF and 0x0Fxx runs off the end.
	//
	// Unpopulated slots are filled in at the end of this function with hasRMByte =
	// true and the name "(unknown)" - see the comment there. Groups 6 / 7 / 9 are
	// named in code, in twoByteResolvedInfo().

	// Stand-in rows for the three-byte maps (0F 38 xx / 0F 3A xx) where they are not
	// named. No name, but the right shape: 0F 38 rows are ModRM-addressed with no
	// immediate, 0F 3A rows are ModRM + imm8. Enough to stay length-correct through
	// an extension the tables do not cover (AES, SHA...) instead of desynchronising.


	// 0F BA group 8: /4 BT /5 BTS /6 BTR /7 BTC (/0../3 illegal). Names only - the
	// operands (Ev, Ib) come from the outer 0F BA row, like one-byte grp1/2.


	// Same contract as resolvedInfo(), for the 0F map: a plain row for a non-group
	// opcode, or that row merged with the group entry ModRM.reg selects. Takes the
	// whole ModRM byte to match resolvedInfo()'s shape; the 0F map has no x87, so it
	// just extracts reg. Go through this from both the byte-eater and the printer so
	// they agree on length.


enum class OPCODE : uint32_t { // value is orientative
	ADD_EbGb = 0x00,
	ADD_EvGv = 0x01,
	ADD_GbEb = 0x02,
	ADD_GvEv = 0x03,
	ADD_ALIb = 0x04,
	ADD_eAXIv = 0x05,

	PUSH_ES = 0x06,
	POP_ES = 0x07,

	OR_EbGb = 0x08,
	OR_EvGv = 0x09,
	OR_GbEb = 0x0A,
	OR_GvEv = 0x0B,
	OR_ALIb = 0x0C,
	OR_eAXIv = 0x0D,

	PUSH_CS = 0x0E,
	TWOBYTE = 0x0F,

	ADC_EbGb = 0x10,
	ADC_EvGv = 0x11,
	ADC_GbEb = 0x12,
	ADC_GvEv = 0x13,
	ADC_ALIb = 0x14,
	ADC_eAXIv = 0x15,

	PUSH_SS = 0x16,
	POP_SS = 0x17,

	SBB_EbGb = 0x18,
	SBB_EvGv = 0x19,
	SBB_GbEb = 0x1A,
	SBB_GvEv = 0x1B,
	SBB_ALIb = 0x1C,
	SBB_eAXIv = 0x1D,

	PUSH_DS = 0x1E,
	POP_DS = 0x1F,

	AND_EbGb = 0x20,
	AND_EvGv = 0x21,
	AND_GbEb = 0x22,
	AND_GvEv = 0x23,
	AND_ALIb = 0x24,
	AND_eAXIv = 0x25,

	ES = 0x26,
	DAA = 0x27,

	SUB_EbGb = 0x28,
	SUB_EvGv = 0x29,
	SUB_GbEb = 0x2A,
	SUB_GvEv = 0x2B,
	SUB_ALIb = 0x2C,
	SUB_eAXIv = 0x2D,

	CS = 0x2E,
	DAS = 0x2F,


	XOR_EbGb = 0x30,
	XOR_EvGv = 0x31,
	XOR_GbEb = 0x32,
	XOR_GvEv = 0x33,
	XOR_ALIb = 0x34,
	XOR_eAXIv = 0x35,

	SS = 0x36,
	AAA = 0x37,

	CMP_EbGb = 0x38,
	CMP_EvGv = 0x39,
	CMP_GbEb = 0x3A,
	CMP_GvEv = 0x3B,
	CMP_ALIb = 0x3C,
	CMP_eAXIv = 0x3D,

	DS = 0x3E,
	AAS = 0x3F,

	INC_eAX = 0x40,
	INC_eCX = 0x41,
	INC_eDX = 0x42,
	INC_eBX = 0x43,
	INC_eSP = 0x44,
	INC_eBP = 0x45,
	INC_eSI = 0x46,
	INC_eDI = 0x47,

	DEC_eAX = 0x48,
	DEC_eCX = 0x49,
	DEC_eDX = 0x4A,
	DEC_eBX = 0x4B,
	DEC_eSP = 0x4C,
	DEC_eBP = 0x4D,
	DEC_eSI = 0x4E,
	DEC_eDI = 0x4F,


	PUSH_eAX = 0x50,
	PUSH_eCX = 0x51,
	PUSH_eDX = 0x52,
	PUSH_eBX = 0x53,
	PUSH_eSP = 0x54,
	PUSH_eBP = 0x55,
	PUSH_eSI = 0x56,
	PUSH_eDI = 0x57,


	POP_eAX = 0x58,
	POP_eCX = 0x59,
	POP_eDX = 0x5A,
	POP_eBX = 0x5B,
	POP_eSP = 0x5C,
	POP_eBP = 0x5D,
	POP_eSI = 0x5E,
	POP_eDI = 0x5F,

	PUSHA = 0x60,
	POPA = 0x61,

	BOUND_GvMa = 0x62,
	ARPL_EwGw = 0x63,
	FS = 0x64,
	GS = 0x65,
	OPSIZE = 0x66,
	ADSIZE = 0x67,

	PUSH_Iv = 0x68,
	IMUL_GvEvIv = 0x69,
	PUSH_Ib = 0x6A,
	IMUL_GvEvIb = 0x6B,

	INSB_YbDX = 0x6C,
	INSW_YzDX = 0x6D,
	OUTSB_DXXb = 0x6E,
	OUTSW_DXXv = 0x6F,

	// jumps

	JO = 0x70,
	JNO = 0x71,
	JB = 0x72,
	JNB = 0x73,
	JZ = 0x74,
	JNZ = 0x75,
	JBE = 0x76,
	JA = 0x77,
	JS = 0x78,
	JNS = 0x79,
	JP = 0x7A,
	JNP = 0x7B,
	JL = 0x7C,
	JNL = 0x7D,
	JLE = 0x7E,
	JNLE = 0x7F,


	// Group 1: ADD/OR/ADC/SBB/AND/SUB/XOR/CMP — mnemonic comes from ModRM.reg (/0../7)
	GRP1_EbIb  = 0x80,   // Eb, Ib
	GRP1_EvIz  = 0x81,   // Ev, Iz
	GRP1_EbIb2 = 0x82,   // Eb, Ib (undocumented alias of 0x80, invalid in 64-bit)
	GRP1_EvIb  = 0x83,   // Ev, Ib (imm8 sign-extended)

	TEST_EbGb = 0x84,
	TEST_EvGv = 0x85,

	XCHG_EbGb = 0x86,
	XCHG_EvGv = 0x87,

	MOV_EbGb = 0x88,
	MOV_EvGv = 0x89,
	MOV_GbEb = 0x8A,
	MOV_GvEv = 0x8B,
	MOV_EwSw = 0x8C,

	LEA_GvM = 0x8D,

	MOV_SwEw = 0x8E,

	POP_Ev = 0x8F,

	NOP = 0x90,
	XCHG_eAXeCX = 0x91,
	XCHG_eAXeDX = 0x92,
	XCHG_eAXeBX = 0x93,
	XCHG_eAXeSP = 0x94,
	XCHG_eAXeBP = 0x95,
	XCHG_eAXeSI = 0x96,
	XCHG_eAXeDI = 0x97,

	CBW = 0x98,
	CWD = 0x99,
	CALL_Ap = 0x9A,
	FWAIT = 0x9B,
	PUSHF_Fv = 0x9C,
	POPF_Fv = 0x9D,
	SAHF = 0x9E,
	LAHF = 0x9F,

	// MOV to/from accumulator (direct offset)
	MOV_ALOb = 0xA0,
	MOV_eAXOv = 0xA1,
	MOV_ObAL = 0xA2,
	MOV_OveAX = 0xA3,

	// string operations
	MOVSB_XbYb = 0xA4,
	MOVSW_XvYv = 0xA5,
	CMPSB_XbYb = 0xA6,
	CMPSW_XvYv = 0xA7,
	TEST_ALIb = 0xA8,
	TEST_eAXIv = 0xA9,
	STOSB_YbAL = 0xAA,
	STOSW_YveAX = 0xAB,
	LODSB_ALXb = 0xAC,
	LODSW_eAXXv = 0xAD,
	SCASB_ALYb = 0xAE,
	SCASW_eAXYv = 0xAF,

	// MOV immediate to byte register
	MOV_ALIb = 0xB0,
	MOV_CLIb = 0xB1,
	MOV_DLIb = 0xB2,
	MOV_BLIb = 0xB3,
	MOV_AHIb = 0xB4,
	MOV_CHIb = 0xB5,
	MOV_DHIb = 0xB6,
	MOV_BHIb = 0xB7,

	// MOV immediate to word/dword register
	MOV_eAXIv = 0xB8,
	MOV_eCXIv = 0xB9,
	MOV_eDXIv = 0xBA,
	MOV_eBXIv = 0xBB,
	MOV_eSPIv = 0xBC,
	MOV_eBPIv = 0xBD,
	MOV_eSIIv = 0xBE,
	MOV_eDIIv = 0xBF,

	// shift / rotate (Group 2) and other control flow
	GRP2_EbIb = 0xC0,
	GRP2_EvIb = 0xC1,
	RET_Iw = 0xC2,
	RET = 0xC3,
	LES_GvMp = 0xC4,
	LDS_GvMp = 0xC5,
	MOV_EbIb = 0xC6,
	MOV_EvIv = 0xC7,
	ENTER_IwIb = 0xC8,
	LEAVE = 0xC9,
	RETF_Iw = 0xCA,
	RETF = 0xCB,
	INT3 = 0xCC,
	INT_Ib = 0xCD,
	INTO = 0xCE,
	IRET = 0xCF,

	// shift / rotate (Group 2) – by 1 or CL
	GRP2_Eb1 = 0xD0,
	GRP2_Ev1 = 0xD1,
	GRP2_EbCL = 0xD2,
	GRP2_EvCL = 0xD3,

	AAM_Ib = 0xD4,
	AAD_Ib = 0xD5,
	SALC = 0xD6,
	XLAT = 0xD7,

	// x87 FPU escape opcodes
	ESC0 = 0xD8,
	ESC1 = 0xD9,
	ESC2 = 0xDA,
	ESC3 = 0xDB,
	ESC4 = 0xDC,
	ESC5 = 0xDD,
	ESC6 = 0xDE,
	ESC7 = 0xDF,

	// loop and I/O
	LOOPNZ_Jb = 0xE0,
	LOOPZ_Jb = 0xE1,
	LOOP_Jb = 0xE2,
	JeCXZ_Jb = 0xE3,
	//JCXZ_Jb = 0x67E3,   // prefix+opcode, not a table index: resolved at decode time from the 67 prefix
	IN_ALIb = 0xE4,
	IN_eAXIb = 0xE5,
	OUT_IbAL = 0xE6,
	OUT_IbeAX = 0xE7,

	// call / jump
	CALL_Jv = 0xE8,
	JMP_Jv = 0xE9,
	JMP_Ap = 0xEA,
	JMP_Jb = 0xEB,

	// I/O via DX
	IN_ALDX = 0xEC,
	IN_eAXDX = 0xED,
	OUT_DXAL = 0xEE,
	OUT_DXeAX = 0xEF,

	// prefixes / misc (also appear as opcode bytes)
	LOCK = 0xF0,
	INT1 = 0xF1,
	REPNE = 0xF2,
	REP = 0xF3,

	HLT = 0xF4,
	CMC = 0xF5,

	// unary arithmetic / l ogical (Group 3)
	GRP3_Eb = 0xF6,
	GRP3_Ev = 0xF7,

	// flag operations
	CLC = 0xF8,
	STC = 0xF9,
	CLI = 0xFA,
	STI = 0xFB,
	CLD = 0xFC,
	STD = 0xFD,

	// INC / DEC byte r/m (Group 4) and indirect call/jmp (Group 5)
	GRP4 = 0xFE,
	GRP5 = 0xFF,

};


};

} // namespace voidwalk
