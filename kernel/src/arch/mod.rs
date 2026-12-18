//! Architecture-specific helpers (aarch64).
//!
//! All register names / encodings are taken from the objective specs
//! (`arm64_mmu_exceptions.jsonl`): VBAR_EL1, ESR_EL1, TCR_EL1, MAIR_EL1,
//! TTBR0/1_EL1, the 16-entry exception vector layout and the EC encodings.

pub mod cpu;
pub mod saved_state;
pub mod vectors;

use core::arch::global_asm;
use core::sync::atomic::{AtomicUsize, Ordering};

static USER_ENTRIES: AtomicUsize = AtomicUsize::new(0);

/// Number of EL0 entries attempted through the architecture trampoline.
pub fn user_entries() -> usize {
    USER_ENTRIES.load(Ordering::Relaxed)
}

// Pull in the EL1->EL0 entry trampoline (enter_user).
global_asm!(include_str!("enter_user.S"));

pub use saved_state::ArmSavedState64;

extern "C" {
    /// Drop to EL0 and start the user program. Never returns normally: an
    /// `exit` syscall resumes at `kernel_resume_fn`.
    fn enter_user(entry: u64, user_sp: u64, argc: u64, argv: u64, envp: u64, apple: u64);
}

/// Drop to EL0 and run the user image.
///
/// When the program calls `exit`, the vector code longjmps back into this
/// function, so the call simply **returns** to the launcher at that point.
///
/// # Safety
/// User pages for `entry`/`user_sp` must be mapped EL0-accessible.
pub unsafe fn run_user(
    entry: u64,
    user_sp: u64,
    argc: u64,
    argv: u64,
    envp: u64,
    apple: u64,
) {
    // A newly created thread holds no per-thread value
    // (`mach_traps.jsonl`, `mach_trap_dispatch/platform_entry.per_thread_pointer`
    // `initial` = 0). The storage of that value is `TPIDRRO_EL0`, so the new
    // context starts from 0 and its first read of the register agrees with the
    // platform entry's read operation.
    cpu::write_tpidrro_el0(0);
    USER_ENTRIES.fetch_add(1, Ordering::Relaxed);
    enter_user(entry, user_sp, argc, argv, envp, apple);
}

/// Reset the user-exit request flag (cleared by enter_user too).
pub fn clear_exit_request() {
    unsafe {
        let p = core::ptr::addr_of!(crate::arch::vectors::user_exit_requested) as *mut u32;
        core::ptr::write_volatile(p, 0);
    }
}

/// True while a user->kernel handoff has been requested.
pub fn exit_requested() -> bool {
    unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(crate::arch::vectors::user_exit_requested))
            != 0
    }
}

/// Request a user->kernel handoff (called by the `exit` syscall handler).
///
/// # Safety
/// Must be called from within the SVC exception handler; the vector code will
/// unwind to the saved kernel stack and resume PC.
pub unsafe fn request_user_exit(code: i32) {
    let req = core::ptr::addr_of!(crate::arch::vectors::user_exit_requested) as *mut u32;
    let ced = core::ptr::addr_of!(crate::arch::vectors::user_exit_code) as *mut u32;
    core::ptr::write_volatile(ced, code as u32);
    core::ptr::write_volatile(req, 1);
}
