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

// ---------------------------------------------------------------------------
// The syndrome of an abort: what the fault was, on which address, in which
// direction, and of what width
// ---------------------------------------------------------------------------
//
// `page_zero_and_shared_region.jsonl`, `fault_classification/unmapped_user_access`
// asks for three things of a reported fault:
//
//   * `fault_kind` — a **translation** fault where no valid leaf covers the
//     address, and a **permission** fault where a leaf covers it and refuses the
//     access. The two are told apart by the fault status field (`ISS[5:0]`), not
//     by the exception class;
//   * `fault_address` — the address the program accessed (0 for the page-zero
//     case), read from `FAR_EL1` and from nowhere else;
//   * `program_visible.the_access_is_reported` — the kind of the access, so a
//     read, a write and an instruction fetch are told apart by the reader,
//     "together with the width".
//
// The decode below is the architecture's own (`Arm Architecture Reference Manual
// for A-profile`, `ESR_EL1`: `ISS` of a Data Abort and of an Instruction Abort):
//
// | field | bits | meaning |
// |---|---|---|
// | `ISV` | 24 | 1 when the syndrome (`SAS`, `SSE`, `SRT`, `SF`) is valid |
// | `SAS` | 23:22 | access size of a valid syndrome: 0 byte, 1 halfword, 2 word, 3 doubleword |
// | `SF` | 15 | the register the faulting access named was 64-bit |
// | `WnR` | 6 | 1 write, 0 read (data abort) |
// | `DFSC`/`IFSC` | 5:0 | fault status: `0b0001LL` translation, `0b0011LL` permission |
//
// `SAS` is only meaningful while `ISV` is 1, which the architecture defines for
// the cases it lists and not for every abort. A system that reports a width it
// does not have would be inventing one, so [`AbortSyndrome::width`] is `None`
// whenever the syndrome is not valid and the trace says so.

/// The kind of a stage-1 fault, from the fault status field of `ISS`.
///
/// The level is carried along but is explicitly **not** part of the contract:
/// `fault_kind.level` says "the level reported in the fault status is the level
/// the implementation's walk reaches, and this specification does not fix it. A
/// consumer reads the kind, the fault address and the access, and not the level".
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FaultKind {
    /// `0b0001LL`: no valid descriptor at level `LL` — the address does not
    /// translate.
    Translation { level: u8 },
    /// `0b0011LL`: a valid descriptor refuses this access — the address
    /// translates and the permission bits say no.
    Permission { level: u8 },
    /// Any other fault status of the two low bits (address-size, external,
    /// alignment, …). Carried so a reader can tell it from the two above.
    Other { status: u8 },
}

impl FaultKind {
    /// Decode the fault status field (`ISS[5:0]`).
    #[inline]
    pub fn from_status(status: u8) -> Self {
        match status & 0b11_1100 {
            0b00_0100 => Self::Translation {
                level: status & 0b11,
            },
            0b00_1100 => Self::Permission {
                level: status & 0b11,
            },
            _ => Self::Other { status },
        }
    }

    /// True for a translation fault — the only kind `page_zero_contract`
    /// permits for an address inside the guard.
    #[inline]
    pub fn is_translation(self) -> bool {
        matches!(self, Self::Translation { .. })
    }

    /// True for a permission fault — the kind a mapped page without access
    /// produces, and the one the guard must never produce.
    #[inline]
    pub fn is_permission(self) -> bool {
        matches!(self, Self::Permission { .. })
    }

    /// The name the trace prints.
    pub fn name(self) -> &'static str {
        match self {
            Self::Translation { .. } => "translation",
            Self::Permission { .. } => "permission",
            Self::Other { .. } => "other",
        }
    }
}

/// The direction of the access a fault reports.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Direction {
    /// A data abort with `WnR == 0`.
    Read,
    /// A data abort with `WnR == 1`.
    Write,
    /// An instruction abort.
    Fetch,
    /// A fault whose syndrome says nothing about the access.
    Unknown,
}

impl Direction {
    /// The name the trace prints.
    pub fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Fetch => "fetch",
            Self::Unknown => "unknown",
        }
    }
}

/// The syndrome of one data or instruction abort.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AbortSyndrome {
    /// Translation or permission, from the fault status field.
    pub kind: FaultKind,
    /// Read, write or fetch.
    pub direction: Direction,
    /// The width of the access in bytes, when `ISV` says the syndrome is valid.
    pub width: Option<u8>,
    /// `ISS[15]`: the register the access named was 64-bit wide.
    pub wide_register: bool,
}

impl AbortSyndrome {
    /// Decode an abort, or `None` when the `EC` is not one of the two aborts.
    ///
    /// The four abort classes are decoded, the two lower-EL ones this kernel
    /// reports (`DABORT_EL0`, `IABORT_EL0`) and the two same-EL ones a defect of
    /// the kernel would produce, so that the two are never confused.
    #[inline]
    pub fn from_esr(esr: u64) -> Option<Self> {
        match ExceptionClass::from_esr(esr) {
            ExceptionClass::DAbortEl0 | ExceptionClass::DAbortEl1 => {
                let iss = iss(esr);
                let status = (iss & 0x3f) as u8;
                let write = (iss >> 6) & 1 != 0;
                let valid = (iss >> 24) & 1 != 0;
                let size = ((iss >> 22) & 0b11) as u8;
                Some(Self {
                    kind: FaultKind::from_status(status),
                    direction: if write {
                        Direction::Write
                    } else {
                        Direction::Read
                    },
                    // `SAS` is only defined while `ISV` is 1; the width is then
                    // `2^SAS` bytes and does not depend on `SF`, which states
                    // the width of the register rather than of the access.
                    width: if valid { Some(1u8 << size) } else { None },
                    wide_register: (iss >> 15) & 1 != 0,
                })
            }
            ExceptionClass::IAbortEl0 | ExceptionClass::IAbortEl1 => {
                let status = (iss(esr) & 0x3f) as u8;
                Some(Self {
                    kind: FaultKind::from_status(status),
                    direction: Direction::Fetch,
                    width: None,
                    wide_register: false,
                })
            }
            _ => None,
        }
    }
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
