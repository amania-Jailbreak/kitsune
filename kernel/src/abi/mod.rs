//! ABI types shared by the BSD and Mach sides, laid out to match the arm64
//! (LP64) observed spec exactly.
//!
//! Every struct carries compile-time size/offset assertions in `structs.rs`.
//! Sources:
//!   - abi_structs.jsonl        (stat64, iovec, timespec, timeval, mach_msg_*)
//!   - macho_loader.jsonl       (mach_header_64, load_command, segment_command_64,
//!                               section_64, entry_point_command,
//!                               dylinker_command, linkedit_data_command, ...)
//!   - mach_ipc_vm.jsonl        (descriptors, msgh_bits, kern_return_t, vm_prot_t)
//!   - arm64_mmu_exceptions.jsonl (arm_saved_state64 -> arch/saved_state.rs)
//!
//! Licence: MIT OR Apache-2.0.

pub mod constants;
pub mod contract;
pub mod dispatch;
pub mod errno;
pub mod macho;
pub mod mach_ipc;
pub mod structs;

pub use constants::*;
pub use structs::*;


/// Print a short report of the loaded ABI tables and assert their integrity.
pub fn selftest() {
    println!("> ABI: errno ELAST={} ({} entries)", errno::ELAST, errno::count());
    println!(
        "> ABI: BSD syscall table slots = {}, Mach trap table slots = {}",
        dispatch::BSD_SYSCALL_COUNT,
        dispatch::MACH_TRAP_COUNT
    );
    // Layout sanity is enforced at compile time; here we assert at runtime too
    // so the serial log records it.
    assert!(core::mem::size_of::<Stat64>() == 144);
    assert!(core::mem::size_of::<IoVec>() == 16);
    assert!(core::mem::size_of::<Timespec>() == 16);
    assert!(core::mem::size_of::<Timeval>() == 16);
    assert!(core::mem::size_of::<MachMsgHeader>() == 24);
    assert!(core::mem::size_of::<MachHeader64>() == 32);
    assert!(core::mem::size_of::<SegmentCommand64>() == 72);
    assert!(core::mem::size_of::<Section64>() == 80);
    assert!(core::mem::size_of::<EntryPointCommand>() == 24);
    assert!(core::mem::size_of::<LinkeditDataCommand>() == 16);
    println!("> ABI: layout assertions passed.");
}
