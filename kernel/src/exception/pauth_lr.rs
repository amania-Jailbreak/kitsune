//! `FEAT_PAuth_LR`: the six link-register authentication forms, and what a core
//! without the feature must do when it meets them.
//!
//! Everything here comes from `specs/arm64_pauth_lr_emulation.jsonl`:
//!
//! * `insn_encoding` — the `mask`/`value` pair of each of the six words. Two of
//!   them fix all 32 bits; the other four hold a scaled `imm16` at bits [20:5],
//!   so their mask leaves exactly that field (and nothing else) free. The
//!   key-select bit is part of the mask of its own encoding class, which is why
//!   the masks are not interchangeable between the two classes.
//! * `undefined_without_feature` — on a core without the feature the word does
//!   not execute: `EC` 0, `IL` 1, `ISS` 0, and `ELR_EL1` points at the
//!   undefined word itself.
//! * `degradation_semantics` — both halves of the mechanism are skipped, so no
//!   signature is created and none is verified. The `PAC*`/`AUT*` forms resume
//!   at the address of the word `+4`; the `RET*` forms continue at the value of
//!   `X30`. `X30`, `SP`, `PSTATE` and every other register keep their values,
//!   because the instruction never ran.
//! * `degradation_preconditions` — the rules apply only to an undefined
//!   instruction taken from a *lower* exception level in AArch64 state, whose
//!   word matches a rule after that rule's own mask, and only while the feature
//!   is absent. They must never be applied to another `EC` (9 and 0x1c are
//!   authentication events, not undefined instructions), never at the current
//!   exception level, and never by rewriting the word in memory.
//!
//! The pairing rule is *not* consulted: a `PAC` form is skipped and its `AUT`
//! partner is skipped too, so the address in `X30` was never signed and needs no
//! immediate to authenticate it against (`not_required`: "no key, no keyed hash
//! and no knowledge of the signing instruction are needed by this rule").
//!
//! Licence: MIT OR Apache-2.0.

use crate::arch::saved_state::ArmSavedState64;
use crate::exception::esr;

/// Where EL0 continues after the word was degraded.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    /// No-op: resume at the word's own address `+4`.
    Skip,
    /// Return: continue at the address held in `X30`.
    ReturnViaX30,
}

/// One degradation rule: a masked word and what to do with it.
#[derive(Clone, Copy)]
pub struct Rule {
    /// Bits of the word that the encoding fixes.
    pub mask: u32,
    /// The values those bits must hold.
    pub value: u32,
    pub mnemonic: &'static str,
    pub action: Action,
}

/// `PACIBSPPC` — `X30` signed with key B, modifier 1 = `SP`, modifier 2 = the
/// address of the instruction. All 32 bits are fixed.
pub const PACIBSPPC: u32 = 0xdac1_a7fe;
/// `PACIASPPC` — as [`PACIBSPPC`] with key A.
pub const PACIASPPC: u32 = 0xdac1_a3fe;
/// `AUTIBSPPC` — the authenticating partner of [`PACIBSPPC`], key B.
pub const AUTIBSPPC: u32 = 0xf3a0_001f;
/// `AUTIASPPC` — the authenticating partner of [`PACIASPPC`], key A.
pub const AUTIASPPC: u32 = 0xf380_001f;
/// `RETABSPPC` — authenticate `X30` with key B, then branch to it.
pub const RETABSPPC: u32 = 0x5520_001f;
/// `RETAASPPC` — authenticate `X30` with key A, then branch to it.
pub const RETAASPPC: u32 = 0x5500_001f;

/// Mask of the two `PAC` forms: the whole word is fixed.
const MASK_ALL: u32 = 0xffff_ffff;
/// Mask of the `AUT`/`RET` forms: opcode, key select and the fixed register
/// fields, with the scaled `imm16` at bits [20:5] left free.
const MASK_IMM16: u32 = 0xffe0_001f;

/// The six rules, in the order the specification lists them.
pub const RULES: [Rule; 6] = [
    Rule {
        mask: MASK_ALL,
        value: PACIBSPPC,
        mnemonic: "PACIBSPPC",
        action: Action::Skip,
    },
    Rule {
        mask: MASK_ALL,
        value: PACIASPPC,
        mnemonic: "PACIASPPC",
        action: Action::Skip,
    },
    Rule {
        mask: MASK_IMM16,
        value: AUTIBSPPC,
        mnemonic: "AUTIBSPPC",
        action: Action::Skip,
    },
    Rule {
        mask: MASK_IMM16,
        value: AUTIASPPC,
        mnemonic: "AUTIASPPC",
        action: Action::Skip,
    },
    Rule {
        mask: MASK_IMM16,
        value: RETABSPPC,
        mnemonic: "RETABSPPC",
        action: Action::ReturnViaX30,
    },
    Rule {
        mask: MASK_IMM16,
        value: RETAASPPC,
        mnemonic: "RETAASPPC",
        action: Action::ReturnViaX30,
    },
];

/// Find the rule a word matches, if any.
///
/// The comparison is `word & rule.mask == rule.value` with the rule's full mask,
/// so a word that differs in any fixed bit — including the key-select bit — does
/// not match.
pub fn decode(word: u32) -> Option<&'static Rule> {
    RULES.iter().find(|r| word & r.mask == r.value)
}

/// A word the kernel degraded, for the trace record.
#[derive(Clone, Copy)]
pub struct Applied {
    pub mnemonic: &'static str,
    pub action: Action,
    /// The 32-bit instruction word that matched.
    pub insn: u32,
    /// Address of the undefined word (`ELR_EL1` on entry).
    pub pc: u64,
    /// Where EL0 continues: `pc + 4`, or the value of `X30`.
    pub resume: u64,
}

/// True when the syndrome is exactly the unknown-reason undefined-instruction
/// event the degradation rules may consume: `EC == 0`, `IL == 1`, `ISS == 0`.
///
/// `EC` 9 (a trapped pointer-authentication instruction) and `EC` 0x1c (a
/// verification failure) are deliberately excluded, and so is a 32-bit
/// instruction (`IL == 0`), which none of the six encodings can be.
#[inline]
pub fn is_undefined_instruction(esr: u64) -> bool {
    esr::decode_ec(esr) == esr::ExceptionClass::Uncategorized && esr::il(esr) && esr::iss(esr) == 0
}

/// Degrade one of the six words if the frame holds one, and move the frame to
/// where the specification says execution continues.
///
/// Returns `None` — leaving `frame` untouched — when the syndrome is not an
/// undefined instruction, when the feature is implemented (nothing to degrade:
/// the core executes the word itself), when the word at `ELR_EL1` cannot be read
/// as a mapped user-executable instruction, or when no rule matches. In those
/// cases the caller keeps treating the exception as a fatal one.
pub fn emulate(frame: &mut ArmSavedState64) -> Option<Applied> {
    if !is_undefined_instruction(frame.esr) {
        return None;
    }
    // The degradation is defined only for a core that lacks the feature.
    if crate::arch::cpu::pauth_lr_implemented() {
        return None;
    }
    // `instruction_word` walks the user page tables, so an `ELR_EL1` that is not
    // a mapped, EL0-executable address yields `None` instead of faulting.
    let insn = esr::instruction_word(frame.pc)?;
    let rule = decode(insn)?;
    let pc = frame.pc;
    let resume = match rule.action {
        Action::Skip => pc.wrapping_add(esr::INSN_SIZE),
        // The address needs no stripping: no signature was ever inserted.
        Action::ReturnViaX30 => frame.lr,
    };
    frame.pc = resume;
    Some(Applied {
        mnemonic: rule.mnemonic,
        action: rule.action,
        insn,
        pc,
        resume,
    })
}
