//! Mach VM helpers and the Mach-trap reply foundation.
//!
//! `mach_ipc_vm.jsonl` fixes the *semantics* of the three VM operations:
//!
//!   * `mach_vm_allocate(target_task, inout address, size, flags)` — "ANYWHERE
//!     => kernel picks; FIXED => must be free"
//!   * `mach_vm_deallocate(target_task, address, size)`
//!   * `mach_vm_protect(target_task, address, size, set_maximum,
//!     new_protection)` — "cannot exceed max_prot"
//!
//! and the `kern_return_t` result values. It does **not** define MIG message
//! IDs (they live kernel-side), so the trap layer below uses a kernel-private
//! request/reply framing:
//!
//!   request  : mach_msg_header_t (24 B) | body { count:u32, pad:u32,
//!              address:u64, size:u64, prot:u64, flags:u64 }   (40 B body)
//!   reply    : same header (shrunken msgh_size) | body { kern_return_t:u32,
//!              pad:u32, address:u64 }
//!
//! `msgh_id` selects the routine from a table the kernel installs at boot. This
//! exercises the negative-selector Mach trap path end-to-end (request decode →
//! VM operation → reply encode) without inventing public MIG numbers.
//!
//! Licence: MIT OR Apache-2.0.

use crate::abi::contract::{entries, flags as vmf, protection, status};
use crate::abi::structs::MachMsgHeader;
use crate::mm::vm::{self, kern_return, Cell, Placement, PROT_ALL};
use crate::mm::vma::VmaKind;

/// Which VM operation a private routine id maps to.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum VmRoutine {
    Allocate = 0,
    Deallocate = 1,
    Protect = 2,
}

/// A registered private routine.
#[derive(Clone, Copy)]
pub struct Routine {
    pub id: u32,
    pub name: &'static str,
    pub op: VmRoutine,
}

const MAX_ROUTINES: usize = 8;

struct Table {
    slots: [Option<Routine>; MAX_ROUTINES],
    used: usize,
}

static mut ROUTINES: Table = Table {
    slots: [None; MAX_ROUTINES],
    used: 0,
};

fn table() -> &'static mut Table {
    unsafe { &mut *core::ptr::addr_of_mut!(ROUTINES) }
}

/// Register a private VM routine under `id` (the message's `msgh_id`).
pub fn register_routine(id: u32, name: &'static str, op: VmRoutine) {
    let t = table();
    if t.used >= MAX_ROUTINES {
        return;
    }
    // Replace an existing id, else append.
    for i in 0..t.used {
        if let Some(r) = t.slots[i] {
            if r.id == id {
                t.slots[i] = Some(Routine { id, name, op });
                return;
            }
        }
    }
    t.slots[t.used] = Some(Routine { id, name, op });
    t.used += 1;
}

/// Look up a routine by message id.
pub fn lookup_routine(id: u32) -> Option<Routine> {
    let t = table();
    t.slots[..t.used].iter().flatten().find(|r| r.id == id).copied()
}

// ---------------------------------------------------------------------------
// The four VM operations
// ---------------------------------------------------------------------------
//
// The argument roles are those of `vm_op_arguments/*`: the address cell is a
// hint when the ANYWHERE bit of the flag word is set and the exact base when it
// is clear, and the value in it never decides which of the two the request is
// (`vm_address_selection/allocation_request_kind.decision_surface`).

/// `mach_vm_allocate(target, address*, size, flags)`.
///
/// * `address` – in/out: a hint when the request is anywhere, the exact base
///   when it is fixed. The cell is written on success only.
/// * `flags` – the flag word; bit `VM_FLAGS_ANYWHERE` is the only input of the
///   placement decision.
///
/// The range is created with the protection the entry supplies (read+write),
/// the maximum it supplies (read+write+execute) and copy inheritance, because
/// this operation has no protection argument at all.
pub unsafe fn mach_vm_allocate(cell: &mut Cell, size: u64, flags: u32) -> u32 {
    // A flag bit outside the accepted set of the operation is an invalid
    // argument, and the request has no other effect.
    if !vmf::accepted(vmf::ACCEPTED_ALLOCATE, flags) {
        return status::INVALID_ARGUMENT;
    }
    // `allocation_status.table`: a size of 0 is the ABI-compatibility case — the
    // call succeeds, no range is created and the cell is set to 0. The write of
    // the cell is still step (5) of the request, so a cell that cannot be written
    // answers 10 here as well and the cell keeps its value
    // (`no_residue.address_cell_on_failure`).
    if size == 0 {
        if !cell.store(0) {
            return status::MEMORY_ERROR;
        }
        return status::ALLOCATE_SIZE_ZERO;
    }
    let placement = placement_for(cell.value(), flags);
    match vm::map_region_guarded(
        placement,
        size,
        entries::allocate::PROTECTION,
        0,
        VmaKind::Anon,
        "mach_vm",
        Some(cell),
    ) {
        Ok(base) => {
            // Step (5): the write-back is the last step of a request that
            // otherwise succeeded, so a failure here is a failure of the whole
            // operation and the range is removed before the call returns
            // (`no_residue.requirements[3]`).
            if !cell.store(base) {
                let _ = vm::unmap(base, size);
                return status::MEMORY_ERROR;
            }
            status::SUCCESS
        }
        Err(e) => e.kern_return(),
    }
}

/// `mach_vm_map(target, address*, size, alignment, flags, protection)` — the
/// six-argument entry of trap index 15.
///
/// The alignment is a 64-bit **mask** and the protection is the 32-bit
/// argument after the flag word; the two are told apart by their position and
/// width and never by their value (`vm_op_arguments/mach_vm_map`).
pub unsafe fn mach_vm_map(
    cell: &mut Cell,
    size: u64,
    alignment: u64,
    flags: u32,
    protection: i32,
) -> u32 {
    if !vmf::accepted(vmf::ACCEPTED_MAP, flags) {
        return status::INVALID_ARGUMENT;
    }
    // A map of size 0 is an invalid argument and the operation's own status, so
    // it is decided in step (3): the cell is not written and a read-only cell
    // still answers 4 here rather than 10 (`memory_error_discrimination.probe`,
    // row "readable, no write access / request_otherwise_unacceptable").
    if size == 0 {
        return status::MAP_SIZE_ZERO;
    }
    // Execute implies read on this architecture, and a bit outside the three
    // protection bits is not part of the protection of a new range.
    let prot = protection::normalise(protection);
    let placement = placement_for(cell.value(), flags);
    match vm::map_region_guarded(
        placement,
        size,
        prot,
        alignment,
        VmaKind::Anon,
        "mach_vm_map",
        Some(cell),
    ) {
        Ok(base) => {
            if !cell.store(base) {
                let _ = vm::unmap(base, size);
                return status::MEMORY_ERROR;
            }
            status::SUCCESS
        }
        Err(e) => e.kern_return(),
    }
}

/// The placement a request asks for: the ANYWHERE bit decides, the value of the
/// address cell only fills in the argument the decision selected.
#[inline]
fn placement_for(address_cell: u64, flags: u32) -> Placement {
    if vmf::anywhere(flags) {
        Placement::Anywhere {
            hint: address_cell,
        }
    } else {
        Placement::Fixed {
            base: address_cell,
            replace: flags & vmf::OVERWRITE != 0,
        }
    }
}

/// `mach_vm_deallocate`: unmap `[address, address+size)` and release frames.
pub unsafe fn mach_vm_deallocate(address: u64, size: u64) -> u32 {
    if size == 0 {
        return status::INVALID_ARGUMENT;
    }
    match vm::unmap(address, size) {
        Ok(()) => status::SUCCESS,
        Err(e) => e.kern_return(),
    }
}

/// `mach_vm_protect`: change the protection of an existing mapping.
///
/// `set_maximum` can only lower the recorded maximum, never raise it, matching
/// the spec's "cannot exceed max_prot" rule.
pub unsafe fn mach_vm_protect(
    address: u64,
    size: u64,
    set_maximum: bool,
    new_protection: i32,
) -> u32 {
    if size == 0 || new_protection & !PROT_ALL != 0 {
        return status::INVALID_ARGUMENT;
    }
    // A request that names the reserved window is decided by the window rule and
    // by nothing else: the maximum protection of those pages is pinned to what
    // they are mapped with, so a `set_maximum` request can neither lower nor
    // raise it (`fixed_address_request_rule.covered_requests`, class 2). The
    // decision is taken before the recorded maximum is touched, so a refused
    // request leaves the VMA records as it found them.
    if let crate::mm::commpage::Window::Refused(r) =
        crate::mm::commpage::protection(address, address + size, new_protection)
    {
        return r.kern_return();
    }
    if set_maximum {
        // Tighten max_prot first so the subsequent protect() is checked against
        // the narrowed ceiling (a maximum can only be lowered, never raised).
        crate::mm::vma::narrow_max_prot(address, address + size, new_protection);
    }
    match vm::protect(address, size, new_protection) {
        Ok(()) => status::SUCCESS,
        Err(e) => e.kern_return(),
    }
}

// ---------------------------------------------------------------------------
// Trap reply framing
// ---------------------------------------------------------------------------

/// Size of the private request body: count, pad, address, size, prot, flags.
const REQ_BODY: usize = 40;
/// Size of the private reply body: kern_return_t, pad, address.
const REP_BODY: usize = 16;

/// Handle one `mach_msg` request that targets a private VM routine.
///
/// Returns a `mach_msg_return_t`-style status (0 = success). The reply is
/// written back into the caller's message buffer.
///
/// # Safety
/// `msg` must be a user address holding a message of at least `send_size`
/// bytes; the buffer must be at least `rcv_size` bytes for the reply.
pub unsafe fn handle_mach_msg(msg: u64, send_size: u32, rcv_size: u32) -> u32 {
    // ---- decode the request header ----
    let mut hdr_bytes = [0u8; 24];
    if vm::read_user(msg, &mut hdr_bytes).is_none() {
        return kern_return::INVALID_ARGUMENT;
    }
    let hdr = MachMsgHeader {
        msgh_bits: u32::from_le_bytes([hdr_bytes[0], hdr_bytes[1], hdr_bytes[2], hdr_bytes[3]]),
        msgh_size: u32::from_le_bytes([hdr_bytes[4], hdr_bytes[5], hdr_bytes[6], hdr_bytes[7]]),
        msgh_remote_port: u32::from_le_bytes([
            hdr_bytes[8],
            hdr_bytes[9],
            hdr_bytes[10],
            hdr_bytes[11],
        ]),
        msgh_local_port: u32::from_le_bytes([
            hdr_bytes[12],
            hdr_bytes[13],
            hdr_bytes[14],
            hdr_bytes[15],
        ]),
        msgh_voucher_port: u32::from_le_bytes([
            hdr_bytes[16],
            hdr_bytes[17],
            hdr_bytes[18],
            hdr_bytes[19],
        ]),
        msgh_id: u32::from_le_bytes([hdr_bytes[20], hdr_bytes[21], hdr_bytes[22], hdr_bytes[23]]),
    };

    let need = (24 + REQ_BODY) as u32;
    if send_size < need || hdr.msgh_size < need {
        return kern_return::INVALID_ARGUMENT;
    }

    let routine = match lookup_routine(hdr.msgh_id) {
        Some(r) => r,
        None => return kern_return::FAILURE, // unknown routine id
    };

    // ---- decode the body ----
    let mut body = [0u8; REQ_BODY];
    if vm::read_user(msg + 24, &mut body).is_none() {
        return kern_return::INVALID_ADDRESS;
    }
    let address_in = u64::from_le_bytes([
        body[8], body[9], body[10], body[11], body[12], body[13], body[14], body[15],
    ]);
    let size = u64::from_le_bytes([
        body[16], body[17], body[18], body[19], body[20], body[21], body[22], body[23],
    ]);
    let prot = u64::from_le_bytes([
        body[24], body[25], body[26], body[27], body[28], body[29], body[30], body[31],
    ]) as i32;
    let flags = u64::from_le_bytes([
        body[32], body[33], body[34], body[35], body[36], body[37], body[38], body[39],
    ]);

    // ---- execute ----
    //
    // The placement is decided by the flag word of the request and by nothing
    // else (`allocation_request_kind`); `flags` is the fifth field of the private
    // body and is decoded above.
    // The address cell of this framing is a field of the message, not a user
    // pointer: there is no user permission to read at step (2) or to check at
    // step (5), so the value is carried inline and written directly.
    let mut cell = Cell::inline(address_in);
    let kr = match routine.op {
        VmRoutine::Allocate => mach_vm_allocate(&mut cell, size, flags as u32),
        VmRoutine::Deallocate => mach_vm_deallocate(address_in, size),
        VmRoutine::Protect => mach_vm_protect(address_in, size, false, prot),
    };
    let address_out = cell.value();
    // The reply carries an address only when the call established one. A failure
    // leaves the value the request arrived with out of the reply, because a
    // caller must not be able to read a range the call did not hand out
    // (`vm_failure_contract/no_residue.address_cell_on_failure`).
    let reply_address = if kr == status::SUCCESS { address_out } else { 0 };

    // ---- encode the reply ----
    if rcv_size < (24 + REP_BODY) as u32 {
        return kern_return::INVALID_ARGUMENT;
    }
    let mut reply = [0u8; 24 + REP_BODY];
    // Header: same id, size shrunk to the reply, ports echoed.
    reply[0..4].copy_from_slice(&hdr.msgh_bits.to_le_bytes());
    reply[4..8].copy_from_slice(&((24 + REP_BODY) as u32).to_le_bytes());
    reply[8..12].copy_from_slice(&hdr.msgh_local_port.to_le_bytes());
    reply[12..16].copy_from_slice(&hdr.msgh_remote_port.to_le_bytes());
    reply[16..20].copy_from_slice(&hdr.msgh_voucher_port.to_le_bytes());
    reply[20..24].copy_from_slice(&hdr.msgh_id.to_le_bytes());
    // Body: kern_return_t, pad, resulting address.
    reply[24..28].copy_from_slice(&kr.to_le_bytes());
    reply[28..32].copy_from_slice(&0u32.to_le_bytes());
    reply[32..40].copy_from_slice(&reply_address.to_le_bytes());

    if vm::write_user(msg, &reply).is_none() {
        return kern_return::INVALID_ADDRESS;
    }
    kern_return::SUCCESS
}

/// Install the private VM routines and exercise the three operations plus the
/// request/reply framing at boot.
///
/// # Safety
/// Requires the MMU to be up (it allocates user frames).
pub unsafe fn install_and_selftest() {
    // Kernel-private routine ids (see the module docs): 0 = allocate,
    // 1 = deallocate, 2 = protect.
    register_routine(0, "mach_vm_allocate", VmRoutine::Allocate);
    register_routine(1, "mach_vm_deallocate", VmRoutine::Deallocate);
    register_routine(2, "mach_vm_protect", VmRoutine::Protect);

    crate::println!("---------------------------------------------");
    crate::println!("[mach] mach_vm_* helpers");

    // 1. allocate two pages anywhere
    let mut cell = Cell::inline(0);
    let kr = mach_vm_allocate(&mut cell, 8192, vmf::ANYWHERE);
    let addr = cell.value();
    crate::println!(
        "[mach] mach_vm_allocate(size=8192, anywhere) -> kr={} addr={:#x}",
        kr, addr
    );

    // 2. protect the mapping read-only, then back to read/write
    let kr_ro = mach_vm_protect(addr, 8192, false, vm::PROT_READ);
    let bits_ro = crate::mm::paging::user_page_bits(addr);
    crate::println!(
        "[mach] mach_vm_protect(RO) -> kr={} leaf(ap={}, uxn={})",
        kr_ro,
        bits_ro.map(|b| b.1).unwrap_or(0),
        bits_ro.map(|b| b.2).unwrap_or(true)
    );
    let kr_rw = mach_vm_protect(addr, 8192, false, vm::PROT_READ | vm::PROT_WRITE);
    crate::println!("[mach] mach_vm_protect(RW) -> kr={}", kr_rw);

    // 3. round-trip through the trap framing (request written to the mapping)
    let mut msg = [0u8; 24 + REQ_BODY];
    msg[4..8].copy_from_slice(&((24 + REQ_BODY) as u32).to_le_bytes());
    msg[20..24].copy_from_slice(&0u32.to_le_bytes()); // id 0 => allocate
    msg[24..28].copy_from_slice(&0u32.to_le_bytes()); // descriptor count
    msg[32..40].copy_from_slice(&0u64.to_le_bytes()); // address cell: a hint of 0
    msg[40..48].copy_from_slice(&4096u64.to_le_bytes()); // size
    msg[56..64].copy_from_slice(&(vmf::ANYWHERE as u64).to_le_bytes()); // flags
    let _ = vm::write_user(addr, &msg);
    let rc = handle_mach_msg(addr, msg.len() as u32, msg.len() as u32);
    let mut reply = [0u8; 8];
    let _ = vm::read_user(addr, &mut reply);
    let kr_reply = u32::from_le_bytes([reply[0], reply[1], reply[2], reply[3]]);
    let mut out_addr_bytes = [0u8; 8];
    let _ = vm::read_user(addr + 32, &mut out_addr_bytes);
    let out_addr = u64::from_le_bytes(out_addr_bytes);
    crate::println!(
        "[mach] mach_msg(allocate via trap) -> rc={} kr={} addr={:#x}",
        rc, kr_reply, out_addr
    );

    // 4. release everything we just made
    let kr_free = mach_vm_deallocate(out_addr, 4096);
    let kr_free2 = mach_vm_deallocate(addr, 8192);
    crate::println!(
        "[mach] mach_vm_deallocate -> kr={} / kr={} (frames in use: {}/{})",
        kr_free,
        kr_free2,
        crate::mm::paging::frames_in_use(),
        crate::mm::paging::frames_total()
    );

    // 5. error paths: a second fixed request on the same address must report
    //    NO_SPACE instead of relocating, and deallocating an unmapped range must
    //    report INVALID_ARGUMENT. Everything allocated here is released again.
    let mut first_cell = Cell::inline(0);
    let kr_first = mach_vm_allocate(&mut first_cell, 4096, vmf::ANYWHERE);
    let first = first_cell.value();
    let mut clash_cell = Cell::inline(first);
    let kr_clash = mach_vm_allocate(&mut clash_cell, 4096, vmf::FIXED);
    let kr_bad_dealloc = mach_vm_deallocate(crate::mm::paging::USER_END, 4096);
    let kr_release = mach_vm_deallocate(first, 4096);
    crate::println!(
        "[mach] error paths: allocate(anywhere) kr={} @{:#x}, allocate(fixed, busy) kr={} (NO_SPACE={}), deallocate(unmapped) kr={} (INVALID_ARGUMENT={}), release kr={}",
        kr_first,
        first,
        kr_clash,
        kern_return::NO_SPACE,
        kr_bad_dealloc,
        kern_return::INVALID_ARGUMENT,
        kr_release
    );
}
