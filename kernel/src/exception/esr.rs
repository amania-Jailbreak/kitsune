//! ESR_EL1 decoding.
//!
//! From `arm64_mmu_exceptions.jsonl`:
//!   ESR_EL1 fields: ISS[0:25], IL[25:26], EC[26:32]
//!   EC encodings: UNCATEGORIZED 0, WFI_WFE 1, TRAP_SIMD_FP 7,
//!     PTRAUTH_INSTR_TRAP 9, BTI_FAIL 13, ILLEGAL_INSTR_SET 14,
//!     SVC_32 17, HVC_32 18, SVC_64 21, HVC_64 22, MSR_TRAP 24,
//!     PAC_FAIL 28, IABORT_EL1 33, DABORT_EL1 37, SP_ALIGN 38, BRK_AARCH64 60.
//!
//! The record lists the same-EL (EL1) abort variants only. The lower-EL
//! variants of the same architected field are added here because a user fault
//! (`__PAGEZERO`, an unmapped `mmap` hole) arrives as EC 32/36:
//!   * 0b100100 (36) = Data Abort from a lower Exception level
//!   * 0b100000 (32) = Instruction Abort from a lower Exception level
//!
//! Besides the EC decode this module can fetch the instruction word at
//! `ELR_EL1` ([`instruction_word`]), which the EL0 fault trace appends as
//! `insn=0x…` so a data-page fetch and a disallowed instruction are
//! distinguishable from the log alone.

/// Exception class (EC) values relevant to this kernel.
#[repr(u32)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExceptionClass {
    Uncategorized = 0,
    WfiWfe = 1,
    TrapSimdFp = 7,
    PtrauthInstrTrap = 9,
    BtiFail = 13,
    IllegalInstrSet = 14,
    Svc32 = 17,
    Hvc32 = 18,
    Svc64 = 21,
    Hvc64 = 22,
    MsrTrap = 24,
    PacFail = 28,
    IAbortEl0 = 32,
    IAbortEl1 = 33,
    DAbortEl0 = 36,
    DAbortEl1 = 37,
    SpAlign = 38,
    BrkAArch64 = 60,
    /// Any value not in the table above.
    Unknown(u32),
}

impl ExceptionClass {
    /// Decode the EC field of a raw ESR_EL1 value (bits [26:32]).
    #[inline]
    pub fn from_esr(esr: u64) -> Self {
        let ec = ((esr >> 26) & 0x3F) as u32;
        match ec {
            0 => Self::Uncategorized,
            1 => Self::WfiWfe,
            7 => Self::TrapSimdFp,
            9 => Self::PtrauthInstrTrap,
            13 => Self::BtiFail,
            14 => Self::IllegalInstrSet,
            17 => Self::Svc32,
            18 => Self::Hvc32,
            21 => Self::Svc64,
            22 => Self::Hvc64,
            24 => Self::MsrTrap,
            28 => Self::PacFail,
            32 => Self::IAbortEl0,
            33 => Self::IAbortEl1,
            36 => Self::DAbortEl0,
            37 => Self::DAbortEl1,
            38 => Self::SpAlign,
            60 => Self::BrkAArch64,
            other => Self::Unknown(other),
        }
    }

    #[inline]
    pub fn as_u32(self) -> u32 {
        match self {
            Self::Uncategorized => 0,
            Self::WfiWfe => 1,
            Self::TrapSimdFp => 7,
            Self::PtrauthInstrTrap => 9,
            Self::BtiFail => 13,
            Self::IllegalInstrSet => 14,
            Self::Svc32 => 17,
            Self::Hvc32 => 18,
            Self::Svc64 => 21,
            Self::Hvc64 => 22,
            Self::MsrTrap => 24,
            Self::PacFail => 28,
            Self::IAbortEl0 => 32,
            Self::IAbortEl1 => 33,
            Self::DAbortEl0 => 36,
            Self::DAbortEl1 => 37,
            Self::SpAlign => 38,
            Self::BrkAArch64 => 60,
            Self::Unknown(v) => v,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Uncategorized => "UNCATEGORIZED",
            Self::WfiWfe => "WFI/WFE",
            Self::TrapSimdFp => "TRAP_SIMD_FP",
            Self::PtrauthInstrTrap => "PTRAUTH_INSTR_TRAP",
            Self::BtiFail => "BTI_FAIL",
            Self::IllegalInstrSet => "ILLEGAL_INSTR_SET",
            Self::Svc32 => "SVC_32",
            Self::Hvc32 => "HVC_32",
            Self::Svc64 => "SVC_64",
            Self::Hvc64 => "HVC_64",
            Self::MsrTrap => "MSR_TRAP",
            Self::PacFail => "PAC_FAIL",
            Self::IAbortEl0 => "IABORT_EL0",
            Self::IAbortEl1 => "IABORT_EL1",
            Self::DAbortEl0 => "DABORT_EL0",
            Self::DAbortEl1 => "DABORT_EL1",
            Self::SpAlign => "SP_ALIGN",
            Self::BrkAArch64 => "BRK_AARCH64",
            Self::Unknown(_) => "UNKNOWN",
        }
    }
}

/// Decode the exception class from a raw ESR.
#[inline]
pub fn decode_ec(esr: u64) -> ExceptionClass {
    ExceptionClass::from_esr(esr)
}

/// Extract the ISS (instruction-specific syndrome) field.
#[inline]
pub fn iss(esr: u64) -> u32 {
    (esr & 0x01FF_FFFF) as u32
}

/// Extract the IL bit.
#[inline]
pub fn il(esr: u64) -> bool {
    (esr >> 25) & 1 != 0
}

/// Size of one A64 instruction, in bytes.
pub const INSN_SIZE: u64 = 4;

/// Read the 32-bit instruction word that `ELR_EL1` points at, when that address
/// lies in a user page that is mapped *and* executable at EL0.
///
/// The word separates the two shapes an EL0 fault dump otherwise cannot tell
/// apart: a fetch from a data page (`insn=0x00000000`, or garbage that is not a
/// valid encoding) versus a real instruction this kernel refuses to let EL0 run
/// (`insn=0xd53be000` = `MRS x0, CNTVCT_EL0` with `CNTKCTL_EL1.EL0VCTEN` clear,
/// for example).
///
/// `None` means the address is not a mapped, user-executable GPR page — the
/// trace says `insn=n/a` rather than guessing.
///
/// # Safety
/// Never dereferences the address directly. The read goes through the TTBR0
/// walk in `mm::paging::translate`, so an unmapped `pc` returns `None` instead
/// of faulting inside the fault handler.
pub fn instruction_word(pc: u64) -> Option<u32> {
    if pc & (INSN_SIZE - 1) != 0 {
        return None;
    }
    // `user_page_bits` yields `(pa, ap, uxn)` for a valid EL0 leaf descriptor;
    // `uxn == 0` means EL0 may fetch instructions from the page.
    let (_pa, _ap, uxn) = crate::mm::paging::user_page_bits(pc)?;
    if uxn {
        return None;
    }
    let mut bytes = [0u8; INSN_SIZE as usize];
    unsafe { crate::mm::vm::read_user(pc, &mut bytes)? };
    Some(u32::from_le_bytes(bytes))
}
