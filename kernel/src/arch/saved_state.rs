//! `arm_saved_state64` — the register frame captured on exception entry.
//!
//! Layout follows `arm64_mmu_exceptions.jsonl`:
//! ```text
//! offset  size  field
//!   0     232   x[29] (x0..x28)
//! 232       8   fp  (x29)
//! 240       8   lr  (x30)
//! 248       8   sp  (x31)
//! 256       8   pc
//! 264       4   cpsr
//! 268       4   reserved
//! 272       8   far
//! 280       8   esr
//! ------------
//! 288 bytes total (+8 bytes jophash when PAC is enabled => 296)
//! ```

/// Index constants for `x[]`.
pub const X0: usize = 0;
pub const X1: usize = 1;
pub const X2: usize = 2;
pub const X3: usize = 3;
pub const X4: usize = 4;
pub const X5: usize = 5;
pub const X6: usize = 6;
pub const X7: usize = 7;
/// Syscall selector register (x16) per `10_syscall_abi.jsonl`.
pub const X16: usize = 16;

/// Exact register frame for the 64-bit ARM architecture.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ArmSavedState64 {
    /// x0 .. x28
    pub x: [u64; 29],
    /// x29 frame pointer
    pub fp: u64,
    /// x30 link register
    pub lr: u64,
    /// stack pointer (x31)
    pub sp: u64,
    /// program counter at the time of the exception
    pub pc: u64,
    /// saved PSTATE
    pub cpsr: u32,
    /// reserved (natural alignment pad)
    pub reserved: u32,
    /// fault address register
    pub far: u64,
    /// exception syndrome register
    pub esr: u64,
}

// The ABI requires exactly 288 bytes / 8-byte alignment.
const _: () = assert!(core::mem::size_of::<ArmSavedState64>() == 288);
const _: () = assert!(core::mem::align_of::<ArmSavedState64>() == 8);
const _: () = assert!(core::mem::offset_of!(ArmSavedState64, fp) == 232);
const _: () = assert!(core::mem::offset_of!(ArmSavedState64, lr) == 240);
const _: () = assert!(core::mem::offset_of!(ArmSavedState64, sp) == 248);
const _: () = assert!(core::mem::offset_of!(ArmSavedState64, pc) == 256);
const _: () = assert!(core::mem::offset_of!(ArmSavedState64, cpsr) == 264);
const _: () = assert!(core::mem::offset_of!(ArmSavedState64, far) == 272);
const _: () = assert!(core::mem::offset_of!(ArmSavedState64, esr) == 280);

impl ArmSavedState64 {
    /// Build a zeroed frame.
    pub const fn zeroed() -> Self {
        Self {
            x: [0; 29],
            fp: 0,
            lr: 0,
            sp: 0,
            pc: 0,
            cpsr: 0,
            reserved: 0,
            far: 0,
            esr: 0,
        }
    }

    /// The syscall selector register x16 (per `10_syscall_abi.jsonl`).
    #[inline]
    pub fn x16(&self) -> u64 {
        self.x[X16]
    }

    /// The BSD argument register x0..x7.
    #[inline]
    pub fn arg(&self, i: usize) -> u64 {
        self.x[i.min(7)]
    }

    /// Result register x0.
    #[inline]
    pub fn set_x0(&mut self, v: u64) {
        self.x[0] = v;
    }

    #[inline]
    pub fn x0(&self) -> u64 {
        self.x[0]
    }

    /// Read a saved register by its architectural index.
    ///
    /// `29`, `30` and `31` name the saved `FP`, `LR` and `SP` fields; `31` is
    /// the stack pointer here because that is what the undefined-instruction
    /// rules mean by an operand field of `0b11111` in a `REG_SP` position
    /// (`ADDPT x0, sp, x1`). A rule that needs `XZR` in such a position must not
    /// call this for index 31.
    #[inline]
    pub fn read_reg(&self, n: u32) -> u64 {
        match n {
            29 => self.fp,
            30 => self.lr,
            31 => self.sp,
            _ => self.x[(n & 31) as usize],
        }
    }

    /// Write a saved register by its architectural index; `31` writes the
    /// saved stack pointer.
    #[inline]
    pub fn write_reg(&mut self, n: u32, v: u64) {
        match n {
            29 => self.fp = v,
            30 => self.lr = v,
            31 => self.sp = v,
            _ => self.x[(n & 31) as usize] = v,
        }
    }
}

/// Return-from-exception decision: `true` means the handler wanted the CPU to
/// be halted/re-entered rather than resumed.
pub fn is_from_user(spsr: u64) -> bool {
    // SPSR.M[3:0] == 0b0000 selects EL0t (AArch64 user mode).
    (spsr & 0xF) == 0
}

/// PSTATE flag bit indices (as stored in SPSR / CPSR).
pub const PSR_MODE_MASK: u64 = 0xF;
pub const PSR_N: u64 = 1 << 31;
pub const PSR_Z: u64 = 1 << 30;
pub const PSR_C: u64 = 1 << 29;
pub const PSR_V: u64 = 1 << 28;


pub mod simd_spec {
    include!(concat!(env!("OUT_DIR"), "/simd_spec.rs"));
}

/// Private SIMD/FP state accompanying the integer frame.
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct SimdState {
    pub vectors: [[u64; 2]; simd_spec::VECTOR_COUNT],
    pub fpcr: u64,
    pub fpsr: u64,
}

impl SimdState {
    pub const fn zeroed() -> Self {
        Self { vectors: [[0; 2]; simd_spec::VECTOR_COUNT], fpcr: 0, fpsr: 0 }
    }
}

const _: () = assert!(core::mem::size_of::<SimdState>() == simd_spec::STATE_SIZE);
const _: () = assert!(core::mem::align_of::<SimdState>() == 16);
const _: () = assert!(core::mem::offset_of!(SimdState, fpcr) == simd_spec::VECTOR_BYTES);
const _: () = assert!(core::mem::offset_of!(SimdState, fpsr) == simd_spec::VECTOR_BYTES + 8);
