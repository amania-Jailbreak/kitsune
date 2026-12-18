//! Self-tests of the placement decision and of the failure contract.
//!
//! Every case drives the *real* entry — the Mach trap handler through the
//! dispatcher, with the arguments in the registers the specification assigns
//! them, and the address cell in user memory — and compares what comes back with
//! a record of `specs/mach_ipc_vm.jsonl`:
//!
//! | case | record |
//! |---|---|
//! | an anywhere request whose hint is occupied succeeds | `vm_address_selection/allocation_request_kind.anywhere.hint_occupied` and the `anywhere / occupied / 0` row of `allocation_status` |
//! | a fixed request reports 3 when the range is taken, 1 outside the space and 3 inside the reserved window | `vm_status_selection/allocation_status.table` |
//! | the alignment argument is a mask and the protection is the sixth argument | `vm_op_arguments/mach_vm_map` |
//! | a failing call leaves no range, no frame and no address in the cell | `vm_failure_contract/no_residue` |
//! | a call whose cell cannot be written removes the range and returns 10 | `no_residue.requirements[3]` |
//! | the flag word decides the kind and a stray bit is refused | `vm_flag_set/vm_flags.rejection` |
//! | every name that denotes the calling task is accepted, and only a name that does not denote it is refused | `vm_target_name_acceptance/task_target_denotation.must_accept`, `may_refuse`, `more_than_one_name` |
//! | the decision on the name consumes no slot, no right and no user reference, and the same name works on the next request | `task_target_denotation.side_effect_free` |
//! | the two conditions behind status 10 are told apart by the permission the caller withheld, never by the number | `vm_failure_inspectability/memory_error_discrimination.probe` |
//! | the write-back failure is checked by two separate observations: the range would be placed, and nothing of it remains | `memory_error_discrimination.inspectability_requirements` |
//! | the target name is decided before the address cell is read | `task_target_denotation.order`, `memory_error_discrimination.distinguishing_method.ordering_requirement` |
//!
//! A case that regresses prints `FAIL` and makes [`selftest`] return `false`, so
//! the boot transcript carries the failure and its last line says so too.
//!
//! Licence: MIT OR Apache-2.0.

use crate::abi::contract::{entries, flags as vmf, probe, protection, status};
use crate::arch::saved_state::ArmSavedState64;
use crate::mm::commpage;
use crate::mm::desc::PAGE_SIZE;
use crate::mm::paging;
use crate::mm::uaccess;
use crate::mm::vm::{self, Placement};
use crate::mm::vma::{self, VmaKind};
use crate::syscall::{dispatch_from_frame, ports, Route};

/// Traps of `mach_traps.jsonl` used here.
const TRAP_ALLOCATE: u32 = 10;
const TRAP_DEALLOCATE: u32 = 12;
const TRAP_PROTECT: u32 = 14;
const TRAP_MAP: u32 = 15;

/// One page, as a `u64`.
const PAGE: u64 = PAGE_SIZE as u64;

/// Print one case and fold it into `ok`.
macro_rules! check {
    ($ok:ident, $name:literal, $pass:expr, $($arg:tt)*) => {{
        let pass = $pass;
        crate::println!(
            "[vm-contract]   {} {}: {}",
            if pass { "ok  " } else { "FAIL" },
            $name,
            format_args!($($arg)*)
        );
        $ok &= pass;
    }};
}

/// Run one Mach trap through the real dispatcher and return `x0`.
fn trap(index: u32, args: [u64; 8]) -> u64 {
    let mut frame = ArmSavedState64::zeroed();
    for (i, a) in args.iter().enumerate() {
        frame.x[i] = *a;
    }
    frame.x[16] = (-(index as i64)) as u64;
    dispatch_from_frame(&mut frame, Route::Mach { index });
    frame.x[0]
}

/// `_kernelrpc_mach_vm_allocate_trap(target, &cell, size, flags)`.
///
/// The target is the name the caller obtained from `task_self_trap`: a request
/// whose target does not denote the calling task is answered `0x10000003` and
/// never reaches the placement code at all
/// (`vm_target_name_acceptance/task_target_denotation`), so every case below
/// passes a real name.
fn allocate(target: u32, cell: u64, size: u64, flags: u32) -> u32 {
    let mut args = [0u64; 8];
    args[entries::allocate::TARGET] = target as u64;
    args[entries::allocate::ADDRESS] = cell;
    args[entries::allocate::SIZE] = size;
    args[entries::allocate::FLAGS] = flags as u64;
    trap(TRAP_ALLOCATE, args) as u32
}

/// `_kernelrpc_mach_vm_map_trap(target, &cell, size, alignment, flags, prot)`.
fn map(target: u32, cell: u64, size: u64, alignment: u64, flags: u32, prot: i32) -> u32 {
    let mut args = [0u64; 8];
    args[entries::map::TARGET] = target as u64;
    args[entries::map::ADDRESS] = cell;
    args[entries::map::SIZE] = size;
    args[entries::map::ALIGNMENT] = alignment;
    args[entries::map::FLAGS] = flags as u64;
    args[entries::map::PROTECTION] = prot as u64;
    trap(TRAP_MAP, args) as u32
}

/// `_kernelrpc_mach_vm_deallocate_trap(target, address, size)`.
fn deallocate(target: u32, address: u64, size: u64) -> u32 {
    let mut args = [0u64; 8];
    args[0] = target as u64;
    args[1] = address;
    args[2] = size;
    trap(TRAP_DEALLOCATE, args) as u32
}

/// `_kernelrpc_mach_vm_protect_trap(target, address, size, set_maximum, prot)`.
fn protect(target: u32, address: u64, size: u64, prot: i32) -> u32 {
    let mut args = [0u64; 8];
    args[0] = target as u64;
    args[1] = address;
    args[2] = size;
    args[3] = 0;
    args[4] = prot as u64;
    trap(TRAP_PROTECT, args) as u32
}

/// A name that this name space holds for the calling task's own port.
///
/// `more_than_one_name.fact`: the name `task_self_trap` hands out is one such
/// name and the name space permits more than one, because every call of the entry
/// installs a name for the task object that already exists. Asking twice is
/// therefore how a caller comes to hold a second name for itself, and the record
/// requires both to be accepted.
///
/// `0` means the name could not be installed — the name space is full.
fn own_task_name() -> u32 {
    ports::self_port(ports::Kind::TaskSelf)
}

/// A user page with `prot`, used as the in/out address cell of a request.
unsafe fn cell_page(prot: i32, tag: &str) -> Option<u64> {
    vm::map_region(
        Placement::Anywhere { hint: 0 },
        PAGE,
        prot,
        0,
        VmaKind::Anon,
        tag,
    )
    .ok()
}

/// Read the `u64` at `addr` through the page tables.
unsafe fn read_u64(addr: u64) -> u64 {
    vm::read_user_u64(addr).unwrap_or(u64::MAX)
}

/// Write the `u64` at `addr` through the page tables.
unsafe fn write_u64(addr: u64, v: u64) {
    let _ = vm::write_user_u64(addr, v);
}

/// Everything a failed request must leave unchanged.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Snapshot {
    frames: usize,
    tables: usize,
    regions: usize,
}

fn snapshot() -> Snapshot {
    Snapshot {
        frames: paging::frames_in_use(),
        tables: paging::tables_in_use(),
        regions: vma::count(),
    }
}

/// The caller's name space, as the observation `side_effect_free` needs.
///
/// Three numbers, all of them the caller's own: how many name slots are free, how
/// many port objects are left, and how many installs have happened. A decision on
/// a name must leave all three where they were
/// (`task_target_denotation.side_effect_free.how_to_observe`), so the second and
/// the fourth of the observations below move by exactly the amount of the *test's
/// own* allocations and by nothing else.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Names {
    free_slots: usize,
    free_objects: u32,
    installs: u32,
}

fn names() -> Names {
    Names {
        free_slots: ports::free_names(),
        free_objects: ports::free_objects(),
        installs: ports::installs(),
    }
}

/// Run every case and print the transcript.
///
/// # Safety
/// Requires the MMU to be up; every mapping it creates is released again and
/// every name it installs is released again.
pub unsafe fn selftest() -> bool {
    println!("---------------------------------------------");
    println!("[vm-contract] placement and failure contract (mach_ipc_vm.jsonl)");
    let mut ok = true;
    let baseline = snapshot();

    // ---- 0. the names this check uses ----
    //
    // `more_than_one_name.fact`: a caller's name space may hold more than one
    // name that denotes its own task, and the name `task_self_trap` hands out is
    // one of them. Two calls of the entry install two names for the one task
    // object that already exists, which is exactly the situation a check of
    // `must_accept` needs and the one a "compare with the remembered value"
    // implementation cannot answer.
    //
    // The programs that ran before this check each ended, so the names their
    // teardown would have released are released here first: this check starts from
    // the name space a task has just after it started, and the names below are the
    // only ones it installs.
    let released_names = ports::release_all();
    let name_a = own_task_name();
    let name_b = own_task_name();
    check!(
        ok,
        "the caller holds two names for its own task",
        name_a != 0 && name_b != 0 && name_a != name_b,
        "{:#010x} and {:#010x} ({} name slot(s) free after {} release(s))",
        name_a,
        name_b,
        ports::free_names(),
        released_names
    );

    let cell = match cell_page(protection::READ | protection::WRITE, "vm-cell") {
        Some(c) => c,
        None => {
            println!("[vm-contract]   FAIL no cell page: the frame pool is empty");
            println!("[vm-contract] placement and failure contract: FAIL");
            return false;
        }
    };
    // A second cell, mapped by this check itself and read-only: the premise of
    // the pair of runs that separates the two conditions behind status 10
    // (`memory_error_discrimination.distinguishing_method.probe`). It is a page of
    // the caller's own, so the check knows which permission it withheld.
    let ro_cell = match cell_page(protection::READ, "vm-ro-cell") {
        Some(c) => c,
        None => {
            println!("[vm-contract]   FAIL no read-only cell page: the frame pool is empty");
            println!("[vm-contract] placement and failure contract: FAIL");
            return false;
        }
    };

    // ---- 1. an anywhere request whose hint is occupied succeeds ----
    write_u64(cell, 0);
    let first = allocate(name_a, cell, 2 * PAGE, vmf::ANYWHERE);
    let base = read_u64(cell);
    check!(
        ok,
        "anywhere, hint 0",
        first == status::SUCCESS && base != 0,
        "status {} -> {:#x}",
        first,
        base
    );

    // The hint now names a range that is in use. The request must still succeed
    // — at a base of the system's choosing — and the hinted range must stay.
    write_u64(cell, base);
    let second = allocate(name_a, cell, PAGE, vmf::ANYWHERE);
    let hint_base = read_u64(cell);
    check!(
        ok,
        "anywhere, occupied hint",
        second == status::SUCCESS && hint_base != base && hint_base != 0,
        "status {} (want {}), hint {:#x} -> {:#x}, hinted range still mapped {}",
        second,
        status::ANYWHERE_HINT_OCCUPIED,
        base,
        hint_base,
        paging::translate(base).is_some()
    );

    // A hint inside the first range but not at its base is occupied as well.
    write_u64(cell, base + PAGE);
    let third = allocate(name_a, cell, PAGE, vmf::ANYWHERE);
    let third_base = read_u64(cell);
    check!(
        ok,
        "anywhere, occupied inner hint",
        third == status::SUCCESS
            && third_base != base
            && third_base != base + PAGE
            && paging::translate(base + PAGE).is_some(),
        "status {} -> {:#x}",
        third,
        third_base
    );

    // ---- 2. the statuses of a fixed request ----
    // (a) a byte of the range is already mapped -> 3, and nothing changes.
    let before = snapshot();
    write_u64(cell, base);
    let busy = allocate(name_a, cell, PAGE, vmf::FIXED);
    let busy_cell = read_u64(cell);
    check!(
        ok,
        "fixed on an occupied range",
        busy == status::NO_SPACE && snapshot() == before && busy_cell == base,
        "status {} (want {}), cell kept {:#x}, frames {} -> {}, regions {} -> {}",
        busy,
        status::NO_SPACE,
        busy_cell,
        before.frames,
        snapshot().frames,
        before.regions,
        snapshot().regions
    );

    // (b) the range leaves the usable address space -> 1, not 3 and not 4.
    write_u64(cell, 0);
    let below = allocate(name_a, cell, PAGE, vmf::FIXED);
    write_u64(cell, paging::USER_END - PAGE);
    let above = allocate(name_a, cell, 2 * PAGE, vmf::FIXED);
    check!(
        ok,
        "fixed outside the space",
        below == status::INVALID_ADDRESS && above == status::INVALID_ADDRESS && snapshot() == before,
        "base 0 -> {} (want {}), end-4K + 8K -> {} (want {}), nothing placed {}",
        below,
        status::INVALID_ADDRESS,
        above,
        status::INVALID_ADDRESS,
        snapshot() == before
    );

    // (c) the reserved window -> 3, and the published pages stay as they are.
    write_u64(cell, commpage::RO_BASE);
    let window = allocate(name_a, cell, PAGE, vmf::FIXED);
    // The window is refused before any mapping work: the status is the one the
    // window rule fixes and the address space is untouched.
    check!(
        ok,
        "fixed inside the reserved window",
        window == status::FIXED_WINDOW
            && snapshot() == before
            && commpage::names_window(commpage::RO_BASE, commpage::RO_BASE + PAGE),
        "status {} (want {}), address space untouched {}",
        window,
        status::FIXED_WINDOW,
        snapshot() == before
    );

    // ---- 3. the alignment is a mask and the protection is the sixth argument ----
    //
    // `0x3fff` is a legal alignment mask and `1` is a legal protection. Read the
    // other way round, the protection would be `0x3fff` — a bit outside the
    // protection of a new range — and the request would be a read-write-execute
    // mapping; the check below requires both the stronger alignment and the
    // read-only leaf the sixth argument asks for.
    write_u64(cell, 0);
    let aligned = map(name_a, cell, PAGE, 0x3fff, vmf::ANYWHERE, protection::READ);
    let aligned_base = read_u64(cell);
    let leaf = paging::user_page_bits(aligned_base);
    check!(
        ok,
        "map: alignment mask vs protection",
        aligned == status::SUCCESS
            && aligned_base != 0
            && aligned_base & 0x3fff == 0
            && leaf.map(|l| l.1 == 3 && l.2).unwrap_or(false),
        "status {}, base {:#x} (16 KiB aligned {}), leaf ap={} uxn={} (read-only, never rwx)",
        aligned,
        aligned_base,
        aligned_base & 0x3fff == 0,
        leaf.map(|l| l.1).unwrap_or(0),
        leaf.map(|l| l.2).unwrap_or(true)
    );

    // Execute without read is satisfied with read added; nothing else of the
    // protection word becomes a bit of the new range.
    write_u64(cell, 0);
    let exec_only = map(name_a, cell, PAGE, 0, vmf::ANYWHERE, protection::EXECUTE);
    let exec_base = read_u64(cell);
    let exec_leaf = paging::user_page_bits(exec_base);
    check!(
        ok,
        "map: execute implies read",
        exec_only == status::SUCCESS && exec_leaf.map(|l| l.1 == 3 && !l.2).unwrap_or(false),
        "status {}, leaf ap={} uxn={} (readable and executable)",
        exec_only,
        exec_leaf.map(|l| l.1).unwrap_or(0),
        exec_leaf.map(|l| l.2).unwrap_or(true)
    );

    // ---- 4. size 0 differs between the two entries ----
    write_u64(cell, base);
    let map_zero = map(name_a, cell, 0, 0, vmf::ANYWHERE, protection::READ);
    let cell_after_map_zero = read_u64(cell);
    write_u64(cell, base);
    let alloc_zero = allocate(name_a, cell, 0, vmf::ANYWHERE);
    let cell_after_alloc_zero = read_u64(cell);
    check!(
        ok,
        "size 0 on both entries",
        map_zero == status::MAP_SIZE_ZERO
            && cell_after_map_zero == base
            && alloc_zero == status::ALLOCATE_SIZE_ZERO
            && cell_after_alloc_zero == 0,
        "map -> {} (want {}), cell kept {:#x}; allocate -> {} (want {}), cell {:#x}",
        map_zero,
        status::MAP_SIZE_ZERO,
        cell_after_map_zero,
        alloc_zero,
        status::ALLOCATE_SIZE_ZERO,
        cell_after_alloc_zero
    );

    // ---- 5. a flag bit outside the accepted set ----
    let before = snapshot();
    write_u64(cell, 0);
    let bad_alloc = allocate(name_a, cell, PAGE, 0x40);
    let bad_map = map(name_a, cell, PAGE, 0, 0x40, protection::READ);
    check!(
        ok,
        "flag bit outside the accepted set",
        bad_alloc == status::INVALID_ARGUMENT
            && bad_map == status::INVALID_ARGUMENT
            && snapshot() == before
            && read_u64(cell) == 0,
        "allocate {} and map {} (want {}), nothing placed {}",
        bad_alloc,
        bad_map,
        status::INVALID_ARGUMENT,
        snapshot() == before
    );

    // ---- 6. the target name: a decision on what the name denotes ----
    //
    // `vm_target_name_acceptance/task_target_denotation`:
    //
    //  * `must_accept` — every name that denotes the calling task, including one
    //    the caller did not receive from `task_self_trap`;
    //  * `may_refuse` — only a name that does not denote the calling task, and the
    //    answer is the invalid-destination value of the message layer;
    //  * `side_effect_free` — the decision consumes no slot, spends no right and
    //    spends no user reference, so the same name works on the next request.
    //
    // (a) both names for the calling task are accepted and reach the same outcome.
    write_u64(cell, 0);
    let by_first = allocate(name_a, cell, PAGE, vmf::ANYWHERE);
    let first_base = read_u64(cell);
    write_u64(cell, 0);
    let by_second = allocate(name_b, cell, PAGE, vmf::ANYWHERE);
    let second_base = read_u64(cell);
    check!(
        ok,
        "every name that denotes the calling task is accepted",
        by_first == status::SUCCESS
            && by_second == status::SUCCESS
            && first_base != 0
            && second_base != 0
            && paging::translate(first_base).is_some()
            && paging::translate(second_base).is_some(),
        "name {:#010x} -> status {} at {:#x}; name {:#010x} -> status {} at {:#x}",
        name_a,
        by_first,
        first_base,
        name_b,
        by_second,
        second_base
    );

    // The same two names decide the other three entries of the family.
    let prot_by_second = protect(name_b, second_base, PAGE, protection::READ);
    let dealloc_by_second = deallocate(name_b, second_base, PAGE);
    check!(
        ok,
        "the other entries accept the second name as well",
        prot_by_second == status::SUCCESS
            && dealloc_by_second == status::SUCCESS
            && paging::translate(second_base).is_none(),
        "protect -> {}, deallocate -> {} at {:#x} (now unmapped {})",
        prot_by_second,
        dealloc_by_second,
        second_base,
        paging::translate(second_base).is_none()
    );

    // (b) the four kinds of name the record says may be refused. A refused
    // request reads nothing else of the request and spends nothing.
    let reply_name = ports::reply_port(); // a right that is not a task's
    let released_name = own_task_name(); // a name of the caller's own ...
    let _released = ports::deallocate(released_name); // ... whose port is now gone
    let names_before_refusals = names();
    let before_refusals = snapshot();
    let sentinel = 0x1122_3344_5566_7788u64;
    write_u64(cell, sentinel);
    let unknown = allocate(0x00ff_ffff, cell, PAGE, vmf::ANYWHERE);
    let null_name = allocate(0, cell, PAGE, vmf::ANYWHERE);
    let other_kind = allocate(reply_name, cell, PAGE, vmf::ANYWHERE);
    let gone = allocate(released_name, cell, PAGE, vmf::ANYWHERE);
    check!(
        ok,
        "only a name that does not denote the calling task is refused",
        unknown == status::INVALID_DESTINATION
            && null_name == status::INVALID_DESTINATION
            && other_kind == status::INVALID_DESTINATION
            && gone == status::INVALID_DESTINATION
            && read_u64(cell) == sentinel
            && snapshot() == before_refusals,
        "no such name {:#x}, all-zero {:#x}, reply-port right {:#010x} {:#x}, released name {:#010x} {:#x} (want {:#x}); cell kept {:#x} {}, nothing placed {}",
        unknown,
        null_name,
        reply_name,
        other_kind,
        released_name,
        gone,
        status::INVALID_DESTINATION,
        read_u64(cell),
        read_u64(cell) == sentinel,
        snapshot() == before_refusals
    );

    // (c) `side_effect_free`: the four refusals moved nothing, and the caller's
    // next allocation returns the value it would have returned without them.
    // One allocation is made here on purpose, so the observation also shows that
    // one allocation moves exactly one slot and one install and nothing else.
    let next_name = own_task_name();
    let names_after = names();
    check!(
        ok,
        "a decision on a name consumes no slot and spends no right",
        names_after.installs == names_before_refusals.installs + 1
            && names_after.free_slots + 1 == names_before_refusals.free_slots
            && names_after.free_objects == names_before_refusals.free_objects
            && next_name != 0,
        "before the refusals {} slot(s) / {} object(s) / {} install(s), after them and one allocation {} / {} / {} (only that allocation moved), next name {:#010x}",
        names_before_refusals.free_slots,
        names_before_refusals.free_objects,
        names_before_refusals.installs,
        names_after.free_slots,
        names_after.free_objects,
        names_after.installs,
        next_name
    );

    // (d) a refused request followed by an accepted one with the caller's own
    // name: the second behaves as the first would have.
    write_u64(cell, 0);
    let recovery = allocate(name_a, cell, PAGE, vmf::ANYWHERE);
    let recovery_base = read_u64(cell);
    check!(
        ok,
        "the caller's own name works right after a refusal",
        recovery == status::SUCCESS
            && recovery_base != 0
            && paging::translate(recovery_base).is_some(),
        "status {} at {:#x}, mapped {}",
        recovery,
        recovery_base,
        paging::translate(recovery_base).is_some()
    );
    let _ = deallocate(name_a, recovery_base, PAGE);
    let _ = deallocate(name_a, first_base, PAGE);

    // A name that reaches *another* task is the one case this kernel cannot
    // produce: it runs one task, so no name in this name space denotes a
    // different one. Spelled out rather than left silent.
    println!(
        "[vm-contract]   n/a  a name that reaches another task: cannot occur. This kernel has one task, so no name in the caller's name space denotes a different one; `not_conforming_any_name` has no instance here and the refusal of a name of another kind above is what the record's `refused_names` covers in this kernel"
    );

    // ---- 7. the two conditions behind status 10, told apart ----
    //
    // `vm_failure_inspectability/memory_error_discrimination`. The value 10 is the
    // same for both conditions by design, so the check must not rest on the
    // number: it rests on the permission the caller withheld and on the two
    // separate observations below.
    //
    // (a) the premise. The read-only cell is mapped by this check, is readable, and
    // is not writable — read out of the leaf descriptor, so a page that is simply
    // absent (which is what the earlier version of this case used, and why the
    // read failed before anything could be observed) cannot pass for it.
    let ro_access = uaccess::page_access(ro_cell);
    let ro_readable = uaccess::load_u64(ro_cell).is_some();
    let ro_unwritable = uaccess::store_u64(ro_cell, 0xdead_0000).is_none();
    check!(
        ok,
        "premise: the read-only cell is mapped, readable and not writable",
        ro_access == Some(uaccess::Access::Read) && ro_readable && ro_unwritable,
        "leaf access {:?}, a read of the cell succeeded {}, a write of the cell was refused {}",
        ro_access,
        ro_readable,
        ro_unwritable
    );

    // A base of this check's own, taken from an anywhere request and given back,
    // so that the fixed requests below are free to place there.
    write_u64(cell, 0);
    let scratch = allocate(name_a, cell, PAGE, vmf::ANYWHERE);
    let free_base = read_u64(cell);
    let _ = deallocate(name_a, free_base, PAGE);
    check!(
        ok,
        "a free base for the fixed runs",
        scratch == status::SUCCESS
            && free_base != 0
            && paging::translate(free_base).is_none()
            && vma::find(free_base).is_none(),
        "taken at {:#x} and released: translated {}, recorded {}",
        free_base,
        paging::translate(free_base).is_some(),
        vma::find(free_base).is_some()
    );

    // (b) observation 1 — `the_range_would_be_placed`: the same request with a
    // writable cell succeeds and reports the base in the cell. It is what makes
    // the failing run below a statement about the cell and not about the request.
    write_u64(cell, free_base);
    let twin = allocate(name_a, cell, PAGE, vmf::FIXED);
    let twin_base = read_u64(cell);
    let twin_mapped = paging::translate(free_base).is_some();
    check!(
        ok,
        "the writable twin places the range",
        twin == status::SUCCESS && twin_base == free_base && twin_mapped,
        "status {} (want {}), cell {:#x} (want {:#x}), translated {}",
        twin,
        status::SUCCESS,
        twin_base,
        free_base,
        twin_mapped
    );
    let _ = deallocate(name_a, free_base, PAGE);

    // (c) observation 2 — `nothing_remains`: the same request with a cell that can
    // be read and cannot be written. The range is placed and removed again, the
    // cell keeps the value it held, and a second request for the same base and
    // size succeeds — which it could not if the range had stayed.
    let before_fail = snapshot();
    write_u64(ro_cell, free_base);
    let unwritable = allocate(name_a, ro_cell, PAGE, vmf::FIXED);
    let after_fail = snapshot();
    let range_gone = paging::translate(free_base).is_none() && vma::find(free_base).is_none();
    let ro_kept = vm::read_user_u64(ro_cell) == Some(free_base);
    write_u64(cell, free_base);
    let again = allocate(name_a, cell, PAGE, vmf::FIXED);
    let again_base = read_u64(cell);
    check!(
        ok,
        "the write-back failure removes the range and leaves the cell",
        unwritable == probe::READ_ONLY_ACCEPTABLE
            && range_gone
            && ro_kept
            && after_fail == before_fail
            && again == status::SUCCESS
            && again_base == free_base,
        "status {} (want {}), range gone {}, cell kept {}, frames {} -> {} and regions {} -> {}, the same request then answers {} at {:#x}",
        unwritable,
        probe::READ_ONLY_ACCEPTABLE,
        range_gone,
        ro_kept,
        before_fail.frames,
        after_fail.frames,
        before_fail.regions,
        after_fail.regions,
        again,
        again_base
    );
    let _ = deallocate(name_a, free_base, PAGE);

    // (d) the pair of runs that tells the two conditions apart
    // (`distinguishing_method.probe`): the same request twice, once with arguments
    // the operation accepts and once with one it must reject on its own, against a
    // cell the caller unmapped and against one it kept and made read-only.
    //
    // | cell | acceptable | unacceptable |
    // |---|---|---|
    // | no read access | 10 | 10 | the cell decided both rows first
    // | read-only | 10 | the operation's own status | the request was judged first
    let before_probe = snapshot();
    let unmapped_cell = 0xdead_0000u64;
    let unreadable_ok = allocate(name_a, unmapped_cell, PAGE, vmf::ANYWHERE);
    let unreadable_bad = allocate(name_a, unmapped_cell, PAGE, 0x40);
    check!(
        ok,
        "unreadable cell: both requests answer 10",
        unreadable_ok == probe::UNREADABLE_ACCEPTABLE
            && unreadable_bad == probe::UNREADABLE_UNACCEPTABLE
            && unreadable_bad == unreadable_ok
            && snapshot() == before_probe,
        "acceptable -> {}, unacceptable flag bit -> {} (want {} and {}), nothing placed {}",
        unreadable_ok,
        unreadable_bad,
        probe::UNREADABLE_ACCEPTABLE,
        probe::UNREADABLE_UNACCEPTABLE,
        snapshot() == before_probe
    );

    write_u64(ro_cell, free_base);
    let ro_acceptable = allocate(name_a, ro_cell, PAGE, vmf::ANYWHERE);
    let ro_kept_after = vm::read_user_u64(ro_cell) == Some(free_base);
    let ro_unacceptable = allocate(name_a, ro_cell, PAGE, 0x40);
    let ro_kept_again = vm::read_user_u64(ro_cell) == Some(free_base);
    let map_ro_zero = map(name_a, ro_cell, 0, 0, vmf::ANYWHERE, protection::READ);
    let map_ro_acceptable = map(name_a, ro_cell, PAGE, 0, vmf::ANYWHERE, protection::READ);
    check!(
        ok,
        "read-only cell: 10 for the acceptable request, the operation's own status for the other",
        ro_acceptable == probe::READ_ONLY_ACCEPTABLE
            && ro_unacceptable == probe::READ_ONLY_UNACCEPTABLE
            && ro_kept_after
            && ro_kept_again
            && map_ro_zero == status::MAP_SIZE_ZERO
            && map_ro_acceptable == probe::READ_ONLY_ACCEPTABLE
            && snapshot() == before_probe,
        "allocate -> {} (want {}) and {} (want {}); map size 0 -> {} (want {}) and map -> {} (want {}); cell kept {} / {}; nothing placed {}",
        ro_acceptable,
        probe::READ_ONLY_ACCEPTABLE,
        ro_unacceptable,
        probe::READ_ONLY_UNACCEPTABLE,
        map_ro_zero,
        status::MAP_SIZE_ZERO,
        map_ro_acceptable,
        probe::READ_ONLY_ACCEPTABLE,
        ro_kept_after,
        ro_kept_again,
        snapshot() == before_probe
    );

    // ---- 8. no residue when the space has no room ----
    //
    // A range the size of the whole usable window cannot fit: the anywhere
    // request reports 3, places nothing and leaves the cell at 0.
    let before_room = snapshot();
    write_u64(cell, 0);
    let huge = allocate(name_a, cell, paging::USER_END - paging::USER_BASE, vmf::ANYWHERE);
    check!(
        ok,
        "anywhere with no room",
        huge == status::NO_SPACE && snapshot() == before_room && read_u64(cell) == 0,
        "status {} (want {}), cell {:#x}, frames {} -> {}, regions {} -> {}",
        huge,
        status::NO_SPACE,
        read_u64(cell),
        before_room.frames,
        snapshot().frames,
        before_room.regions,
        snapshot().regions
    );

    // (b) a shortage of frames is not a shortage of address space: fill the pool
    // from the request before asking for more than is left, and require 6.
    let spare = paging::frames_total() - paging::frames_in_use();
    write_u64(cell, 0);
    let shortage = allocate(name_a, cell, ((spare + 8) as u64) * PAGE, vmf::ANYWHERE);
    check!(
        ok,
        "shortage of frames",
        shortage == status::RESOURCE_SHORTAGE && read_u64(cell) == 0,
        "request for {} page(s) with {} free -> {} (want {})",
        spare + 8,
        spare,
        shortage,
        status::RESOURCE_SHORTAGE
    );

    // ---- 9. the overwrite attribute replaces an earlier mapping ----
    write_u64(cell, base);
    let replaced = allocate(name_a, cell, PAGE, vmf::FIXED | vmf::OVERWRITE);
    let replaced_base = read_u64(cell);
    check!(
        ok,
        "fixed + overwrite replaces the range",
        replaced == status::SUCCESS && replaced_base == base,
        "status {} -> {:#x} (want {:#x})",
        replaced,
        replaced_base,
        base
    );

    // A request that fails over the same range leaves the mapping in place: the
    // flag word carries a bit the operation does not accept, so the request is
    // refused before anything is removed.
    let before_bad = snapshot();
    write_u64(cell, base);
    let refused = allocate(name_a, cell, PAGE, vmf::FIXED | vmf::OVERWRITE | 0x40);
    check!(
        ok,
        "a refused overwrite leaves the earlier mapping",
        refused == status::INVALID_ARGUMENT
            && read_u64(cell) == base
            && paging::translate(base).is_some()
            && vma::find(base).is_some()
            && snapshot() == before_bad,
        "status {} (want {}), range still mapped {}",
        refused,
        status::INVALID_ARGUMENT,
        paging::translate(base).is_some()
    );

    // A request that would replace a mapping and whose cell it cannot write back:
    // the write-back is decided before the replacement, because the frames of the
    // replaced pages are released and cannot be restored
    // (`no_residue.requirements[2]`, `nothing_remains` last clause). The caller
    // therefore keeps the mapping it had.
    let before_guard = snapshot();
    write_u64(ro_cell, base);
    let replaced_ro = allocate(name_a, ro_cell, PAGE, vmf::FIXED | vmf::OVERWRITE);
    let kept = match vma::find(base) {
        Some(v) => paging::translate(base).is_some() && v.prot == (protection::READ | protection::WRITE),
        None => false,
    };
    check!(
        ok,
        "an unwritable cell does not lose the mapping a replacement covers",
        replaced_ro == probe::READ_ONLY_ACCEPTABLE && kept && snapshot() == before_guard,
        "status {} (want {}), the earlier mapping still mapped with its protection {}, frames and regions unchanged {}",
        replaced_ro,
        probe::READ_ONLY_ACCEPTABLE,
        kept,
        snapshot() == before_guard
    );

    // ---- clean up and check that nothing was left behind ----
    let _ = deallocate(name_a, base, 3 * PAGE);
    let _ = deallocate(name_a, hint_base, PAGE);
    let _ = deallocate(name_a, third_base, PAGE);
    let _ = deallocate(name_a, aligned_base, PAGE);
    let _ = deallocate(name_a, exec_base, PAGE);
    let _ = vm::unmap(cell, PAGE);
    let _ = vm::unmap(ro_cell, PAGE);
    // The names this check installed are released again, one of them through the
    // entry that reports success only while the name is still there.
    let released_next = ports::deallocate(next_name).is_some();
    let released_reply = ports::deallocate(reply_name).is_some();
    let released_a = ports::deallocate(name_a).is_some();
    let released_b = ports::deallocate(name_b).is_some();
    // Page tables outlive a single unmap by design (the loader releases a whole
    // address space at once), so the empty ones are pruned before the count is
    // compared.
    paging::prune_tables(paging::ttbr0_root_pa());
    let leaked = snapshot();
    check!(
        ok,
        "every case released what it placed",
        leaked.frames == baseline.frames
            && leaked.regions == baseline.regions
            && leaked.tables <= baseline.tables,
        "frames {}, regions {}, tables {} (baseline {} / {} / {})",
        leaked.frames,
        leaked.regions,
        leaked.tables,
        baseline.frames,
        baseline.regions,
        baseline.tables
    );
    check!(
        ok,
        "every name the check installed was released",
        released_next && released_reply && released_a && released_b,
        "allocated name {}, reply port {}, name {:#010x}, name {:#010x}",
        released_next,
        released_reply,
        name_a,
        name_b
    );

    println!(
        "[vm-contract] placement and failure contract: {}",
        if ok { "PASS" } else { "FAIL" }
    );
    ok
}
