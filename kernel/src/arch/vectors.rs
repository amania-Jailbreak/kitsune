//! EL1 exception vector table.
//!
//! The layout is documented in `arm64_mmu_exceptions.jsonl`:
//! 16 entries, each 128 bytes (0x80), table aligned to 2048 bytes,
//! VBAR_EL1 holds the base address.
//!
//! Entry order (idx -> origin / type):
//!   0..3   Current EL, SP0  : Sync / IRQ / FIQ / SError
//!   4..7   Current EL, SPx  : Sync / IRQ / FIQ / SError
//!   8..11  Lower EL A64     : Sync / IRQ / FIQ / SError
//!  12..15  Lower EL A32     : Sync / IRQ / FIQ / SError
//!
//! Each vector saves the full `ArmSavedState64` (288 bytes) on the stack and
//! calls `crate::exception::rust_exception_handler(frame, kind, origin, simd)`
//! after capturing a separate full-width SIMD/FP state.

use core::arch::global_asm;

global_asm!(include_str!("vectors.S"),
    simd_size = const super::saved_state::simd_spec::STATE_SIZE,
    vector_bytes = const super::saved_state::simd_spec::VECTOR_BYTES,
);

/// Kind of exception (first-level classification).
#[repr(u32)]
#[derive(Clone, Copy, Debug)]
pub enum ExceptionKind {
    Sync = 0,
    Irq = 1,
    Fiq = 2,
    SError = 3,
}

impl ExceptionKind {
    #[inline]
    pub fn from_idx(idx: usize) -> Self {
        match idx & 0x3 {
            0 => Self::Sync,
            1 => Self::Irq,
            2 => Self::Fiq,
            _ => Self::SError,
        }
    }
}

/// Origin of the exception, derived from the vector index group.
#[repr(u32)]
#[derive(Clone, Copy, Debug)]
pub enum ExceptionOrigin {
    /// Current EL with SP_EL0 (vector idx 0..3)
    CurrentElSp0 = 0,
    /// Current EL with SP_ELx (vector idx 4..7)
    CurrentElSpx = 1,
    /// Lower EL, AArch64 (vector idx 8..11)
    LowerElA64 = 2,
    /// Lower EL, AArch32 (vector idx 12..15)
    LowerElA32 = 3,
}

impl ExceptionOrigin {
    /// Decode an origin group passed by the vector trampolines (0..3):
    ///   0 = Current EL SP0, 1 = Current EL SPx, 2 = Lower EL AArch64,
    ///   3 = Lower EL AArch32.
    #[inline]
    pub fn from_idx(idx: usize) -> Self {
        match idx & 0x3 {
            0 => Self::CurrentElSp0,
            1 => Self::CurrentElSpx,
            2 => Self::LowerElA64,
            _ => Self::LowerElA32,
        }
    }
}

// Symbols exported from vectors.S
extern "C" {
    /// Base of the vector table (aligned to 2048).
    pub static __exception_vectors: u8;

    /// Set by handlers to request a user->kernel handoff (exit).
    pub static mut user_exit_requested: u32;
    /// Exit status code recorded for the kernel launcher.
    pub static mut user_exit_code: u32;
    /// Kernel jmp_buf (sp, x19..x28, x29, x30) used by the exit longjmp.
    pub static mut user_jmpbuf: [u64; 13];
}

/// Install the vector table into VBAR_EL1.
///
/// # Safety
/// Must be called with the table resident and before taking exceptions that
/// should be dispatched through it.
pub unsafe fn install() {
    let base = core::ptr::addr_of!(__exception_vectors) as u64;
    crate::arch::cpu::write_vbar_el1(base);
}
