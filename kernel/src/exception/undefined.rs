//! The ordered `EC` 0 dispatch table: which word at `ELR_EL1` an EL0 undefined
//! instruction may be turned into, and which word stays fatal.
//!
//! Everything here comes from `specs/arm64_undefined_insn_emulation.jsonl`:
//!
//! * `gate_conditions` — the event must come from EL0 in AArch64 state, carry
//!   `EC` 0, `IL` 1 and `ISS` 0, point `ELR_EL1` at a 4-byte aligned address,
//!   match exactly one row of `dispatch_table` after that row's own full mask,
//!   and belong to a feature this implementation reports as absent. Conditions 1
//!   to 4 and 6 are enforced here and in the caller; a relaxed mask is never
//!   used, because the entry specification forbids it (`must_not_relax`).
//! * `dispatch_table` — rows are evaluated first to last and the first match
//!   wins. Row 1 is `FEAT_PAuth_LR` ([`crate::exception::pauth_lr`]), rows 2 and
//!   3 are the `FEAT_CPA` two-operand forms and rows 4 and 5 the system-register
//!   group ([`crate::exception::cpa`] adds the two three-source forms of the
//!   same record, which `emulation_requirement` of the companion file covers).
//!   The rows are pairwise disjoint, so "first match" and "exactly one match"
//!   are the same statement.
//! * `sysreg_access` with `emulation_policy` — three encodings the implementation
//!   does not decode. A read writes zero to `Xt` (and discards it when `Xt` is
//!   `0b11111`), a write drops its source register, and both resume at the
//!   following instruction. The policy is an exception for these encodings only:
//!   any other unknown `MRS`/`MSR` word matches no row and stays fatal, as does
//!   every word of `not_emulated_group` (`TCHANGEF`/`TCHANGEB`).
//! * `recovery_rule` — `ELR_EL1 += 4` for every family here, no saved register
//!   other than the destination is modified, and an event that matches no row is
//!   not partially consumed.
//!
//! An `EC` 0 event taken at EL1 is always fatal (`fatal_by_default`); the origin
//! check in [`crate::exception::rust_exception_handler`] is what keeps this
//! table away from it.
//!
//! License: MIT OR Apache-2.0.

use crate::arch::saved_state::ArmSavedState64;
use crate::exception::{cpa, esr, pauth_lr};

/// A word the kernel executed on behalf of EL0.
pub enum Consumed {
    /// Dispatch row 1: one of the six `FEAT_PAuth_LR` link-register forms.
    PauthLr(pauth_lr::Applied),
    /// Dispatch rows 2 and 3 and the two three-source forms: `FEAT_CPA`.
    Pointer(cpa::Applied),
    /// Dispatch rows 4 and 5: a system register encoding, read or written.
    SysReg(SysReg),
}

/// A consumed system-register access, for the trace record.
#[derive(Clone, Copy)]
pub struct SysReg {
    pub mnemonic: &'static str,
    /// The 32-bit instruction word that matched.
    pub insn: u32,
    /// Address of the undefined word (`ELR_EL1` on entry).
    pub pc: u64,
    /// Where EL0 continues: the address of the word `+ 4`.
    pub resume: u64,
    /// The `Rt` field: destination of a read, source of a write.
    pub rt: u32,
    /// `true` for a write form, which is dropped.
    pub write: bool,
}

/// One row of the system-register group: `Rt` is the only free field.
struct SysRegRule {
    mask: u32,
    value: u32,
    mnemonic: &'static str,
    write: bool,
}

/// Mask of every row of the system-register group: bits [31:5] fixed, `Rt` free.
const SYSREG_MASK: u32 = 0xffff_ffe0;

/// The three encodings of `sysreg_access`, read form (rows 4) and write form
/// (row 5). `TINDEX_EL0` belongs to an extension the implementation does not
/// provide, `S3_6_C15_C1_5` and `S3_4_C15_C10_6` are not architected by any
/// feature it provides, so all six words are undefined and none is trapped as a
/// system-register access (`exception_class_note`).
const SYSREG_RULES: [SysRegRule; 6] = [
    SysRegRule {
        mask: SYSREG_MASK,
        value: 0xd53b_4060,
        mnemonic: "MRS TINDEX_EL0",
        write: false,
    },
    SysRegRule {
        mask: SYSREG_MASK,
        value: 0xd53e_f1a0,
        mnemonic: "MRS S3_6_C15_C1_5",
        write: false,
    },
    SysRegRule {
        mask: SYSREG_MASK,
        value: 0xd53c_fac0,
        mnemonic: "MRS S3_4_C15_C10_6",
        write: false,
    },
    SysRegRule {
        mask: SYSREG_MASK,
        value: 0xd51b_4060,
        mnemonic: "MSR TINDEX_EL0",
        write: true,
    },
    SysRegRule {
        mask: SYSREG_MASK,
        value: 0xd51e_f1a0,
        mnemonic: "MSR S3_6_C15_C1_5",
        write: true,
    },
    SysRegRule {
        mask: SYSREG_MASK,
        value: 0xd51c_fac0,
        mnemonic: "MSR S3_4_C15_C10_6",
        write: true,
    },
];

/// `Xt = 0b11111`: the read value is discarded rather than written to a
/// register (`emulation_policy`, read).
const XZR: u32 = 31;

/// Number of words the table has consumed since [`reset_consumed`].
static mut CONSUMED: u32 = 0;

/// How many EL0 words have been consumed since the last reset.
#[inline]
pub fn consumed_count() -> u32 {
    unsafe { CONSUMED }
}

/// Forget the count (used by the verification run).
pub fn reset_consumed() {
    unsafe {
        CONSUMED = 0;
    }
}

/// True when the syndrome is exactly the unknown-reason undefined-instruction
/// event the table may consume: `EC == 0`, `IL == 1`, `ISS == 0`.
///
/// `EC` 9 (a trapped pointer-authentication instruction) and `EC` 0x1c (a
/// verification failure) are deliberately excluded, and so is a 32-bit
/// instruction (`IL == 0`), which no encoding in the table can be.
#[inline]
pub fn is_undefined_instruction(esr: u64) -> bool {
    esr::decode_ec(esr) == esr::ExceptionClass::Uncategorized && esr::il(esr) && esr::iss(esr) == 0
}

/// Rows 4 and 5: a listed system-register encoding, read or written.
///
/// The read form writes zero to `Xt` and the write form drops its source
/// register; neither changes anything else, and both resume at the word `+ 4`.
/// A program that writes one of these registers and reads it back therefore
/// cannot observe its own value, which is intended
/// (`emulation_policy.read_back_caveat`).
fn sysreg_apply(word: u32, frame: &mut ArmSavedState64) -> Option<Consumed> {
    let rule = SYSREG_RULES.iter().find(|r| word & r.mask == r.value)?;
    let rt = word & 0x1f;
    if !rule.write && rt != XZR {
        // `Xt` names any one of the 31 writable registers, so the destination
        // is reached through the frame's own index mapping: `0b11101`/`0b11110`
        // are the saved `FP`/`LR` (they are not part of `x[0..29]`), and `31`
        // never reaches this branch because it discards the read. Indexing the
        // `x` array directly would trap for those two fields, which an EL0 word
        // can reach in one instruction.
        frame.write_reg(rt, 0);
    }
    let pc = frame.pc;
    let resume = pc.wrapping_add(esr::INSN_SIZE);
    frame.pc = resume;
    Some(Consumed::SysReg(SysReg {
        mnemonic: rule.mnemonic,
        insn: word,
        pc,
        resume,
        rt,
        write: rule.write,
    }))
}

/// Consume the word at `ELR_EL1` if the dispatch table has a row for it, and
/// move the frame to where execution continues.
///
/// Returns `None` — leaving `frame` untouched — when the syndrome is not an
/// undefined instruction, when the word at `ELR_EL1` cannot be read as a mapped
/// user-executable instruction, when the matched family's feature is implemented,
/// or when no row matches. The caller keeps treating those events as fatal, and
/// nothing is written in that case (`recovery_rule`, `must_not`).
pub fn emulate(frame: &mut ArmSavedState64) -> Option<Consumed> {
    if !is_undefined_instruction(frame.esr) {
        return None;
    }
    // `instruction_word` walks the user page tables, so an `ELR_EL1` that is not
    // a mapped, EL0-executable address yields `None` instead of faulting. It
    // also rejects a `pc` that is not 4-byte aligned (gate condition 5).
    let insn = esr::instruction_word(frame.pc)?;
    let consumed = if let Some(applied) = pauth_lr::apply(insn, frame) {
        Consumed::PauthLr(applied)
    } else if let Some(applied) = cpa::apply(insn, frame) {
        Consumed::Pointer(applied)
    } else {
        sysreg_apply(insn, frame)?
    };
    unsafe {
        CONSUMED += 1;
    }
    Some(consumed)
}
