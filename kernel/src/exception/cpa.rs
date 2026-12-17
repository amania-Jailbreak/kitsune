//! `FEAT_CPA`: the four checked pointer arithmetic instructions, and what a core
//! without the feature must compute when it meets one at EL0.
//!
//! Everything here comes from `specs/arm64_cpa_emulation.jsonl`:
//!
//! * `insn_encoding` — the `mask`/`value` pair of each of the four words. The
//!   two-operand forms (`ADDPT`, `SUBPT`) leave exactly the operand fields free
//!   — `Rm`, `imm3`, `Rn` and `Rd`, 2^18 words each — and differ only in bit 30.
//!   The three-source forms (`MADDPT`, `MSUBPT`) free `Rm`, `Ra`, `Rn` and `Rd`
//!   and differ only in bit 15. Both masks are the architectural ones: a
//!   narrower mask would leave part of the family fatal, a wider one would
//!   consume `ADC`/`SBC` or the plain `MADD`/`MSUB` space
//!   (`encoding_disjointness`).
//! * `checked_result_rule` — `PointerCheckAtEL`, with the `cpta_policy` the
//!   specification requires pinned at 0. The rule is written out, but at that
//!   policy it never rewrites the result: what is stored is the untagged
//!   arithmetic result, which is what a core with `FEAT_CPA` and without
//!   `FEAT_CPA2` produces.
//! * `emulation_procedure` — read the operands out of the saved frame, compute
//!   in 64 bits so bits shifted out are discarded, resume at the word `+ 4`, and
//!   leave `PSTATE.NZCV` and every other saved register alone. The write back
//!   differs per form: `ADDPT`/`SUBPT` write `X[Rd]`, or the saved stack pointer
//!   when `Rd` is `0b11111`, while `MADDPT`/`MSUBPT` write nothing at all when
//!   `Rd` is `0b11111` — the result is discarded and the saved stack pointer
//!   keeps its value (`operand_0b11111_table`, rows 1 and 4).
//! * `sp_operand_rules` — `Rn = 0b11111` reads the stack pointer and
//!   `Rd = 0b11111` writes it in the two-operand forms, and `Rm = 0b11111` there
//!   is `XZR`: a word that names that field reads zero, never the stack pointer.
//!   In the three-source forms no operand names `SP` at all: the three source
//!   fields read the zero register and a destination of `0b11111` is `XZR`, so
//!   the result is discarded. One rule shared by all four words is therefore
//!   wrong in one direction whichever way it is chosen.
//!
//! License: MIT OR Apache-2.0.

use crate::arch::saved_state::ArmSavedState64;
use crate::exception::esr;

/// Which of the four operations a rule describes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Form {
    /// `X[d] = X[n] + (X[m] LSL imm3)`.
    Add,
    /// `X[d] = X[n] - (X[m] LSL imm3)`.
    Sub,
    /// `X[d] = X[a] + (X[n] * X[m])[63:0]`.
    MulAdd,
    /// `X[d] = X[a] - (X[n] * X[m])[63:0]`.
    MulSub,
}

/// One encoding: a masked word and the operation it performs.
#[derive(Clone, Copy)]
pub struct Rule {
    /// Bits of the word the encoding fixes.
    pub mask: u32,
    /// The values those bits must hold.
    pub value: u32,
    pub mnemonic: &'static str,
    pub form: Form,
}

/// `ADDPT` — dispatch row 2 of `arm64_undefined_insn_emulation.jsonl`.
pub const ADDPT: u32 = 0x9a00_2000;
/// `SUBPT` — dispatch row 3; `ADDPT` with bit 30 set.
pub const SUBPT: u32 = 0xda00_2000;
/// `MADDPT` — `FEAT_CPA`'s three-source add.
pub const MADDPT: u32 = 0x9b60_0000;
/// `MSUBPT` — `MADDPT` with bit 15 set.
pub const MSUBPT: u32 = 0x9b60_8000;

/// Mask of the two-operand forms: opcode and sub-opcode fixed, operands free.
pub const MASK_ADD_SUB: u32 = 0xffe0_e000;
/// Mask of the three-source forms: opcode and the `0b011` group select fixed.
pub const MASK_MUL_ADD: u32 = 0xffe0_8000;

/// The four rules, in the order the dispatch table lists the family: the two
/// rows of the entry specification first, then the two three-source forms of the
/// same record (`emulation_requirement` names all four).
pub const RULES: [Rule; 4] = [
    Rule {
        mask: MASK_ADD_SUB,
        value: ADDPT,
        mnemonic: "ADDPT",
        form: Form::Add,
    },
    Rule {
        mask: MASK_ADD_SUB,
        value: SUBPT,
        mnemonic: "SUBPT",
        form: Form::Sub,
    },
    Rule {
        mask: MASK_MUL_ADD,
        value: MADDPT,
        mnemonic: "MADDPT",
        form: Form::MulAdd,
    },
    Rule {
        mask: MASK_MUL_ADD,
        value: MSUBPT,
        mnemonic: "MSUBPT",
        form: Form::MulSub,
    },
];

/// `checked_result_rule.policy` — the value the specification requires, fixed at
/// compile time so a word always produces the same result
/// (`policy.requirement`): check disabled, the untagged result is written.
const CPTA_POLICY: u8 = 0;

/// `Rm` in the two-operand forms: the assembler refuses to name `SP` there and
/// the word reads the zero register (`insn_encoding`, note on `Rm`). The same
/// field value is the zero register in every source position of the
/// three-source forms, where no operand may name `SP` at all
/// (`sp_operand_rules`).
const ZR: u32 = 31;

/// Find the rule a word matches, if any: `word & rule.mask == rule.value` under
/// the rule's own full mask.
pub fn decode(word: u32) -> Option<&'static Rule> {
    RULES.iter().find(|r| word & r.mask == r.value)
}

/// Where the result of a `FEAT_CPA` word goes.
///
/// The same five-bit value means two different things in the group, which is why
/// the destination is recorded as an outcome and not as a register number: a
/// trace that printed `sp = …` for a three-source word with `Rd = 0b11111` would
/// report a write that never happens
/// (`arm64_cpa_emulation.jsonl`, `operand_0b11111_table` rows 1 and 4).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dest {
    /// The value was written to this general register.
    Reg(u32),
    /// The value was written to the saved stack pointer (`Rd = 0b11111` of
    /// `ADDPT`/`SUBPT`).
    StackPointer,
    /// The value was discarded and no register was written (`Rd = 0b11111` of
    /// `MADDPT`/`MSUBPT`).
    Discard,
}

/// A word the kernel executed on behalf of EL0, for the trace record.
#[derive(Clone, Copy)]
pub struct Applied {
    pub mnemonic: &'static str,
    /// The 32-bit instruction word that matched.
    pub insn: u32,
    /// Address of the undefined word (`ELR_EL1` on entry).
    pub pc: u64,
    /// Where EL0 continues: the address of the word `+ 4`.
    pub resume: u64,
    /// Destination field (`0b11111` writes the saved stack pointer in the
    /// two-operand forms and discards the result in the three-source forms).
    pub rd: u32,
    /// Where the result went, which is not the same thing as `rd`.
    pub dest: Dest,
    /// The value the word computes; it is written only where the form writes.
    pub value: u64,
}

/// `PointerCheckAtEL` with `cpta_policy` fixed at [`CPTA_POLICY`].
///
/// `cpta_detected` reports that the top byte of the result left the base tag,
/// `cptm_detected` the product overflow of the three-source forms. At policy 0
/// neither can fire, so the untagged `result` is what gets written — the same
/// value a `FEAT_CPA`-only core produces, and the value the specification's test
/// vector 6 expects for a sum that crosses the tag boundary.
fn pointer_check_at_el(result: u64, base: u64, cptm_detected: bool) -> u64 {
    if CPTA_POLICY != 0 {
        let previous_detection = ((base >> 55) & 1) != ((base >> 54) & 1);
        let cpta_detected = (result >> 56) != (base >> 56) || previous_detection;
        if cpta_detected || cptm_detected {
            // result[63:55] = base[63:55]; result[54] = NOT(result[55]).
            let top = base & 0xff80_0000_0000_0000;
            let bit55 = (top >> 55) & 1;
            let forced = top | ((1 - bit55) << 54);
            return forced | (result & 0x003f_ffff_ffff_ffff);
        }
    }
    result
}

/// `ADDPT`/`SUBPT`: base, optionally shifted offset, and the write back.
fn two_operand(rule: &Rule, word: u32, frame: &ArmSavedState64) -> u64 {
    let rm = (word >> 16) & 0x1f;
    let imm3 = (word >> 10) & 0x7;
    let rn = (word >> 5) & 0x1f;
    // `Rn == 31` is the stack pointer; `Rm == 31` is the zero register.
    let base = frame.read_reg(rn);
    let xm = if rm == ZR { 0 } else { frame.read_reg(rm) };
    let offset = xm << imm3;
    let result = match rule.form {
        Form::Sub => base.wrapping_sub(offset),
        _ => base.wrapping_add(offset),
    };
    pointer_check_at_el(result, base, false)
}

/// `MADDPT`/`MSUBPT`: addend, the low half of a 128-bit product, and the write
/// back. `cptm_detected` is the product's own overflow out of 64 bits.
///
/// The three-source forms have no stack-pointer operand (`sp_operand_rules`,
/// `insn_encoding` note on `Rd`): a source field of `0b11111` reads the zero
/// register, in all three source positions. `read_reg` maps field `31` to the
/// saved stack pointer, which is the reading the two-operand forms need for
/// `Rn` and must not happen here.
fn three_source(rule: &Rule, word: u32, frame: &ArmSavedState64) -> u64 {
    let rm = (word >> 16) & 0x1f;
    let ra = (word >> 10) & 0x1f;
    let rn = (word >> 5) & 0x1f;
    // `0b11111` is `XZR` in every source position of this form.
    let source = |field: u32| if field == ZR { 0 } else { frame.read_reg(field) };
    let product = (source(rn) as u128) * (source(rm) as u128);
    let low = product as u64;
    let overflow = product > u64::MAX as u128;
    let addend = source(ra);
    let result = match rule.form {
        Form::MulSub => addend.wrapping_sub(low),
        _ => addend.wrapping_add(low),
    };
    pointer_check_at_el(result, addend, overflow)
}

/// Execute one of the four words if the frame holds one, and move the frame to
/// the following instruction.
///
/// Returns `None` — leaving `frame` untouched — when the feature is implemented
/// (the core runs the word itself, so the handler must not consume it) or when
/// no rule matches under its full mask. The caller keeps treating those events
/// as fatal.
pub fn apply(word: u32, frame: &mut ArmSavedState64) -> Option<Applied> {
    // `emulation_requirement`: emulate only while the feature is absent.
    if crate::arch::cpu::cpa_implemented() {
        return None;
    }
    let rule = decode(word)?;
    let value = match rule.form {
        Form::Add | Form::Sub => two_operand(rule, word, frame),
        Form::MulAdd | Form::MulSub => three_source(rule, word, frame),
    };
    let rd = word & 0x1f;
    let dest = match rule.form {
        // `ADDPT`/`SUBPT`: `Rd == 0b11111` names the stack pointer, so the sum
        // or difference lands in the saved stack pointer.
        Form::Add | Form::Sub => {
            frame.write_reg(rd, value);
            if rd == ZR {
                Dest::StackPointer
            } else {
                Dest::Reg(rd)
            }
        }
        // `MADDPT`/`MSUBPT`: `Rd == 0b11111` is `XZR`. The product and the
        // addend are summed, the sum is destroyed, no register is written and
        // the saved stack pointer keeps its value (`operand_0b11111_table`).
        Form::MulAdd | Form::MulSub => {
            if rd != ZR {
                frame.write_reg(rd, value);
                Dest::Reg(rd)
            } else {
                Dest::Discard
            }
        }
    };
    let pc = frame.pc;
    let resume = pc.wrapping_add(esr::INSN_SIZE);
    frame.pc = resume;
    Some(Applied {
        mnemonic: rule.mnemonic,
        insn: word,
        pc,
        resume,
        rd,
        dest,
        value,
    })
}
