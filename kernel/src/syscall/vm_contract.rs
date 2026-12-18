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
//! | **each of the four boundaries of the order** is decided by two runs of the same request that differ in one argument or in one permission, and the pair that separates the two conditions behind status 10 is one of them | `memory_error_discrimination.order_observability.boundaries`, `distinguishing_method.probe` |
//! | **every premise of those runs** is established by a query of the caller's address space or by the page the specification publishes, and a premise that does not hold is a `FAIL` that names it and stops the case | `memory_error_discrimination.premise_independence` |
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

/// Print a premise and fold it into `ok`, and return whether it held.
///
/// `vm_failure_inspectability/memory_error_discrimination.premise_independence`:
/// "a premise that does not hold says nothing about the behaviour under test, so the
/// check reports the premise and not the operation. It is reported as FAIL and never
/// as a pass, a skip, or an inconclusive result that a summary counts as green", and
/// "a check must not go on to use a premise it could not confirm". The caller
/// therefore branches on the value this returns.
macro_rules! premise {
    ($ok:ident, $name:literal, $pass:expr, $($arg:tt)*) => {{
        let pass = $pass;
        crate::println!(
            "[vm-contract]   {} premise: {}: {}",
            if pass { "ok  " } else { "FAIL" },
            $name,
            format_args!($($arg)*)
        );
        if !pass {
            crate::println!(
                "[vm-contract]   FAIL premise: {} did not hold: the case that needs it is reported as FAIL and not carried out",
                $name
            );
        }
        $ok &= pass;
        pass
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

/// True when a placement that was removed again gave the space back.
///
/// Page tables outlive a single unmap by design (the loader releases a whole address
/// space at once, and the teardown prunes the empty ones), so a case that places a
/// range and removes it again compares the frames and the recorded regions and lets
/// the table count stay where it is. A case that places nothing at all compares the
/// whole snapshot, tables included.
fn restored(before: Snapshot, after: Snapshot) -> bool {
    after.frames == before.frames && after.regions == before.regions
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
    // The two published pages are part of the address space this kernel sets up
    // (`mm::commpage`), and the second one is the read-only cell this check uses
    // because it needs no set-up step of its own
    // (`memory_error_discrimination.premise_independence.independent_observations[3]`).
    // A block that ran before this one may have released the address space, so the
    // pages are installed here if the space does not hold them — *before* the
    // baseline, so the frames and regions the commpage takes are part of it. The
    // premise of section 7 then says whether they are really there; this call is not
    // the evidence.
    if paging::translate(commpage::RO_BASE).is_none() {
        let _ = commpage::install();
    }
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

    // ---- 7. the order of the five steps: one boundary per pair of runs ----
    //
    // `vm_failure_inspectability/memory_error_discrimination` fixes the steps of a
    // request of this family — (1) the target name is decided, (2) the address cell is
    // read, (3) the rest of the request is judged, (4) the range is placed, (5) the
    // address cell is written — and then requires that the order be *observed* and not
    // assumed (`order_observability.requirement`: "each step … must be observable on
    // its own, and an implementation that performs two of the steps in the opposite
    // order must produce, for at least one request, an answer that a check reports as
    // FAIL … no check of this record may rest on the stated order alone").
    //
    // Each boundary is decided by two runs of the same request that differ in **one
    // argument or one permission** (`one_boundary_per_pair`), so a line that turns red
    // names the step it failed and not the operation as a whole:
    //
    // | boundary | the one thing the two runs differ in | conforming | an implementation of the swapped order |
    // |---|---|---|---|
    // | (1) < (2) | the cell: unreadable vs writable | `0x10000003` for both | `10` for the refused name with the unreadable cell |
    // | (2) < (3) | the flag word: acceptable vs one stray bit | `10` and `10` | the operation's own status for the unacceptable request |
    // | (3) < (4) | the base: free vs already mapped | the operation's own status in both runs, and the queries report the state the caller had | a range placed, or the earlier mapping replaced |
    // | (4) < (5) | the cell: writable vs read-only, and then a request that cannot be placed | `0` with the base in the cell; `10` with nothing left; the cell unchanged | a base in the cell, or a changed cell |
    //
    // `observation_channel` forbids reading the order from a trace the system writes
    // about itself, so every observation below is either the answer of a request the
    // caller sent or a query of the caller's own address space.
    //
    // `premise_independence` applies to every premise these runs need: "a premise … is
    // established by an observation and not by the answer of the call whose behaviour
    // the check judges". Each premise below is confirmed by a query of the address
    // space (`paging::translate`, `vma::find`, the protection of the leaf) or by the
    // page the specification publishes and that needs no set-up of its own
    // (`premise_second_fixed_page`). A premise that does not hold prints `FAIL` with
    // its own name, and the case that needs it is **not carried out**: a broken premise
    // must never turn into an access to a page the check only believed mapped, because
    // that would end the run in a fault instead of a verdict.

    // ---- 7.1 the premises ----
    //
    // (a) a cell the caller made unreadable by removing the mapping of the page that
    // holds it. The page comes from this check's own allocation and is given back, so
    // the premise is the *query* that the page no longer translates — not the answer of
    // the call that removed it.
    let gone_cell = match cell_page(protection::READ | protection::WRITE, "vm-gone-cell") {
        Some(c) => c,
        None => {
            println!("[vm-contract]   FAIL no third cell page: the frame pool is empty");
            println!("[vm-contract] placement and failure contract: FAIL");
            return false;
        }
    };
    let _ = vm::unmap(gone_cell, PAGE);
    let gone_in_window = gone_cell >= paging::USER_BASE
        && gone_cell < paging::USER_END
        && !commpage::names_window(gone_cell, gone_cell + PAGE);
    let gone_ok = premise!(
        ok,
        "the cell of the unreadable run does not translate",
        gone_in_window
            && paging::translate(gone_cell).is_none()
            && vma::find(gone_cell).is_none()
            && uaccess::page_access(gone_cell).is_none(),
        "{:#x} lies inside the user window {} and has no leaf descriptor {} and no region record {} (a query of the address space, not the answer of the call that removed it)",
        gone_cell,
        gone_in_window,
        paging::translate(gone_cell).is_none(),
        vma::find(gone_cell).is_none()
    );

    // (b) the read-only cell this check maps itself.
    let ro_access = uaccess::page_access(ro_cell);
    let ro_readable = uaccess::load_u64(ro_cell).is_some();
    let ro_unwritable = uaccess::store_u64(ro_cell, 0xdead_0000).is_none();
    let ro_ok = premise!(
        ok,
        "the read-only cell is mapped, readable and not writable",
        ro_access == Some(uaccess::Access::Read) && ro_readable && ro_unwritable,
        "leaf access {:?}, a read of the cell succeeded {}, a write of the cell was refused {}",
        ro_access,
        ro_readable,
        ro_unwritable
    );

    // (c) the published second fixed page. `independent_observations[3]`: "This
    // premise needs no set-up step of its own and is the only one a check may rely on
    // without a query of the address space". It is the second read-only cell of the
    // (2) < (3) pair, so that boundary does not rest on a cell this check made.
    let published_access = uaccess::page_access(commpage::RO_BASE);
    let published_readable = uaccess::load_u64(commpage::RO_BASE).is_some();
    let published_unwritable = uaccess::store_u64(commpage::RO_BASE, 0).is_none();
    let published_ok = premise!(
        ok,
        "the published second fixed page is present, readable and not writable",
        published_access == Some(uaccess::Access::Read)
            && published_readable
            && published_unwritable,
        "{:#x}: leaf access {:?}, a read succeeded {}, a write was refused {}",
        commpage::RO_BASE,
        published_access,
        published_readable,
        published_unwritable
    );

    // (d) a base of this check's own, taken from an anywhere request and given back,
    // so the fixed requests of the pairs may place there.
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
    let free_ok = premise!(
        ok,
        "the fixed base of the pair is free before the request is sent",
        paging::translate(free_base).is_none() && vma::find(free_base).is_none(),
        "{:#x} does not translate {} and has no region record {}",
        free_base,
        paging::translate(free_base).is_none(),
        vma::find(free_base).is_none()
    );

    // (e) the occupied base of the pair: the first anywhere allocation of this check,
    // which a query reports as the caller's own read+write mapping.
    let occupied_ok = premise!(
        ok,
        "the occupied fixed base is mapped by the caller",
        paging::translate(base).is_some()
            && vma::find(base)
                .map(|v| v.prot == (protection::READ | protection::WRITE))
                .unwrap_or(false),
        "{:#x} translates {} and is recorded with protection {:?}",
        base,
        paging::translate(base).is_some(),
        vma::find(base).map(|v| v.prot)
    );

    // ---- 7.2 boundary (1) < (2): the name is decided before the cell is read ----
    //
    // The stimulus is one request whose target name must be refused
    // (`vm_target_name_acceptance/task_target_denotation.refused_names`) and whose
    // address cell the caller has made unreadable. The cell is unreadable in *both*
    // orders, so the pair differs in one permission and the two answers differ only in
    // which of the two steps ran first: `0x10000003` if the name was judged first, and
    // `10` if the cell was read first. The second answer "is reported as an order
    // violation of this record and not as a memory error of the request".
    let sentinel = 0x1122_3344_5566_7788u64;
    let before_boundary_one = snapshot();
    if gone_ok {
        // run A: the refused name with the cell the caller made unreadable.
        let unreadable_row = allocate(0x00ff_ffff, gone_cell, PAGE, vmf::ANYWHERE);
        // run B: the same name with a writable cell — one permission more, and the
        // answer must be the same one.
        write_u64(cell, sentinel);
        let readable_row = allocate(0x00ff_ffff, cell, PAGE, vmf::ANYWHERE);
        let cell_kept = read_u64(cell) == sentinel;
        // A second refused name of the record (the all-zero one) with the unreadable
        // cell: the same step, judged on the name's meaning and not on its value.
        let zero_row = allocate(0, gone_cell, PAGE, vmf::ANYWHERE);
        check!(
            ok,
            "the order (1) < (2): a name that must be refused is judged before the cell is read",
            unreadable_row == status::INVALID_DESTINATION
                && readable_row == status::INVALID_DESTINATION
                && zero_row == status::INVALID_DESTINATION
                && cell_kept
                && snapshot() == before_boundary_one,
            "refused name + unreadable cell -> {:#x} (want {:#x}; a system that read the cell first answers {}), the same name + writable cell -> {:#x}, the all-zero name + unreadable cell -> {:#x}, the cell kept {:#x} {}, nothing placed {}",
            unreadable_row,
            status::INVALID_DESTINATION,
            probe::UNREADABLE_ACCEPTABLE,
            readable_row,
            zero_row,
            read_u64(cell),
            cell_kept,
            snapshot() == before_boundary_one
        );
    } else {
        println!(
            "[vm-contract]   FAIL the order (1) < (2): a name that must be refused is judged before the cell is read: not carried out, the premise 'the cell of the unreadable run does not translate' above did not hold"
        );
        ok = false;
    }

    // ---- 7.3 boundary (2) < (3): the cell is read before the request is judged ----
    //
    // One cell the caller unmapped, sent once with a request the operation accepts and
    // once with one it must reject on its own: the two answers must be equal, whatever
    // the request holds. The second half of the pair is the same stimulus on a cell
    // that is readable and not writable, where the two answers must *differ* — that is
    // the row of the record's probe table whose two cells are the two conditions behind
    // status 10.
    let before_probe = snapshot();
    let (unreadable_ok, unreadable_bad) = if gone_ok {
        (
            allocate(name_a, gone_cell, PAGE, vmf::ANYWHERE),
            allocate(name_a, gone_cell, PAGE, 0x40),
        )
    } else {
        (0xffff_ffff, 0xffff_ffff)
    };
    if gone_ok {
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
        check!(
            ok,
            "the order (2) < (3): the cell decides before the rest of the request is judged",
            unreadable_ok == probe::UNREADABLE_ACCEPTABLE
                && unreadable_bad == unreadable_ok
                && snapshot() == before_probe,
            "the acceptable request and the one with a stray flag bit answer {} and {} (want two equal answers of {}; a system that judged the request first answers {} for the second)",
            unreadable_ok,
            unreadable_bad,
            probe::UNREADABLE_ACCEPTABLE,
            status::INVALID_ARGUMENT
        );
    } else {
        println!(
            "[vm-contract]   FAIL the order (2) < (3): the cell decides before the rest of the request is judged: not carried out, the premise 'the cell of the unreadable run does not translate' above did not hold"
        );
        ok = false;
    }

    // The same boundary on the cell that needs no set-up at all: the published second
    // fixed page. It is readable, and nothing may write it, so the acceptable request
    // answers the memory error and the unacceptable one answers its own status.
    if published_ok {
        let published_acceptable = allocate(name_a, commpage::RO_BASE, PAGE, vmf::ANYWHERE);
        let published_unacceptable = allocate(name_a, commpage::RO_BASE, PAGE, 0x40);
        let published_map_zero = map(name_a, commpage::RO_BASE, 0, 0, vmf::ANYWHERE, protection::READ);
        check!(
            ok,
            "the order (2) < (3), on the cell the specification publishes",
            published_acceptable == probe::READ_ONLY_ACCEPTABLE
                && published_unacceptable == probe::READ_ONLY_UNACCEPTABLE
                && published_map_zero == status::MAP_SIZE_ZERO
                && restored(before_probe, snapshot()),
            "allocate -> {} (want {}) and {} (want {}), map of size 0 -> {} (want {}), nothing placed {}",
            published_acceptable,
            probe::READ_ONLY_ACCEPTABLE,
            published_unacceptable,
            probe::READ_ONLY_UNACCEPTABLE,
            published_map_zero,
            status::MAP_SIZE_ZERO,
            restored(before_probe, snapshot())
        );
    }

    // The read-only cell this check mapped: the same pair, and the cell must keep its
    // value in both rows, because the write-back never happens for a request that was
    // judged unacceptable and never succeeds for one that was not.
    let (ro_acceptable, ro_unacceptable, ro_kept_after, ro_kept_again, map_ro_zero, map_ro_acceptable) =
        if ro_ok {
            write_u64(ro_cell, free_base);
            let acceptable = allocate(name_a, ro_cell, PAGE, vmf::ANYWHERE);
            let kept_after = vm::read_user_u64(ro_cell) == Some(free_base);
            let unacceptable = allocate(name_a, ro_cell, PAGE, 0x40);
            let kept_again = vm::read_user_u64(ro_cell) == Some(free_base);
            let map_zero = map(name_a, ro_cell, 0, 0, vmf::ANYWHERE, protection::READ);
            let map_acceptable = map(name_a, ro_cell, PAGE, 0, vmf::ANYWHERE, protection::READ);
            (acceptable, unacceptable, kept_after, kept_again, map_zero, map_acceptable)
        } else {
            (0xffff_ffff, 0xffff_ffff, false, false, 0xffff_ffff, 0xffff_ffff)
        };
    if ro_ok {
        check!(
            ok,
            "read-only cell: 10 for the acceptable request, the operation's own status for the other",
            ro_acceptable == probe::READ_ONLY_ACCEPTABLE
                && ro_unacceptable == probe::READ_ONLY_UNACCEPTABLE
                && ro_kept_after
                && ro_kept_again
                && map_ro_zero == status::MAP_SIZE_ZERO
                && map_ro_acceptable == probe::READ_ONLY_ACCEPTABLE
                && restored(before_probe, snapshot()),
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
            restored(before_probe, snapshot())
        );
    } else {
        println!(
            "[vm-contract]   FAIL read-only cell: 10 for the acceptable request, the operation's own status for the other: not carried out, the premise 'the read-only cell is mapped, readable and not writable' above did not hold"
        );
        ok = false;
    }

    // ---- 7.4 boundary (3) < (4): a judged request places nothing ----
    //
    // One request the operation must reject on its own — a flag bit outside the
    // accepted set, and the map entry's size of 0 — sent at a fixed base the caller has
    // left free and at a base it has already mapped. Nothing may be placed and nothing
    // may be replaced, whatever the status was: the verdict of this boundary is the two
    // queries, not the two answers.
    let before_boundary_three = snapshot();
    if free_ok && occupied_ok {
        write_u64(cell, free_base);
        let at_free = allocate(name_a, cell, PAGE, vmf::FIXED | 0x40);
        let free_after = paging::translate(free_base).is_none() && vma::find(free_base).is_none();
        write_u64(cell, base);
        let at_occupied = allocate(name_a, cell, PAGE, vmf::FIXED | 0x40);
        let occupied_after = paging::translate(base).is_some()
            && vma::find(base)
                .map(|v| v.prot == (protection::READ | protection::WRITE))
                .unwrap_or(false);
        write_u64(cell, free_base);
        let map_zero_free = map(name_a, cell, 0, 0, vmf::FIXED, protection::READ);
        let free_still = paging::translate(free_base).is_none();
        write_u64(cell, base);
        let map_zero_occupied = map(name_a, cell, 0, 0, vmf::FIXED, protection::READ);
        let occupied_still = paging::translate(base).is_some()
            && vma::find(base)
                .map(|v| v.prot == (protection::READ | protection::WRITE))
                .unwrap_or(false);
        check!(
            ok,
            "the order (3) < (4): a request that is judged unacceptable places nothing",
            at_free == status::INVALID_ARGUMENT
                && at_occupied == status::INVALID_ARGUMENT
                && map_zero_free == status::MAP_SIZE_ZERO
                && map_zero_occupied == status::MAP_SIZE_ZERO
                && free_after
                && occupied_after
                && free_still
                && occupied_still
                && snapshot() == before_boundary_three,
            "the stray flag bit answers {} at the free base and {} at the occupied one (want {}); the map of size 0 answers {} and {} (want {}); the query reports the free base still free {} and the earlier mapping unchanged {}; nothing placed {}",
            at_free,
            at_occupied,
            status::INVALID_ARGUMENT,
            map_zero_free,
            map_zero_occupied,
            status::MAP_SIZE_ZERO,
            free_after,
            occupied_after,
            snapshot() == before_boundary_three
        );
    } else {
        println!(
            "[vm-contract]   FAIL the order (3) < (4): a request that is judged unacceptable places nothing: not carried out, the premise 'the fixed base of the pair is free before the request is sent' or 'the occupied fixed base is mapped by the caller' above did not hold"
        );
        ok = false;
    }

    // ---- 7.5 boundary (4) < (5): the cell is written only after the range exists ----
    //
    // Two directions are observed, because a check cannot exhaust the address space
    // (`boundaries[3].limit`): "the successful run (status 0 with the base in the cell)
    // and the read-only-cell run (10 with nothing left behind)". The third run below is
    // the failing direction that is available: an acceptable request whose range cannot
    // be placed, with a cell that holds a value of the caller's own. A system that wrote
    // the cell before placing — or that wrote a zero there — changes that value.
    //
    // (a) the writable twin: the same fixed request that fails below succeeds here, and
    // the cell holds the base. It is what makes the failing run a statement about the
    // cell and not about the request.
    let (twin, twin_base, twin_mapped) = if free_ok {
        write_u64(cell, free_base);
        let t = allocate(name_a, cell, PAGE, vmf::FIXED);
        let b = read_u64(cell);
        let m = paging::translate(free_base).is_some();
        check!(
            ok,
            "the writable twin places the range",
            t == status::SUCCESS && b == free_base && m,
            "status {} (want {}), cell {:#x} (want {:#x}), translated {}",
            t,
            status::SUCCESS,
            b,
            free_base,
            m
        );
        let _ = deallocate(name_a, free_base, PAGE);
        (t, b, m)
    } else {
        println!(
            "[vm-contract]   FAIL the writable twin places the range: not carried out, the premise 'the fixed base of the pair is free before the request is sent' above did not hold"
        );
        ok = false;
        (0xffff_ffffu32, 0u64, false)
    };

    // (b) the same request with a cell that can be read and cannot be written: the range
    // is placed and removed again, the cell keeps the value it held, and a second
    // request for the same base and size succeeds — which it could not if the range had
    // stayed.
    let before_fail = snapshot();
    let (unwritable, range_gone, ro_kept) = if ro_ok && free_ok {
        write_u64(ro_cell, free_base);
        let answer = allocate(name_a, ro_cell, PAGE, vmf::FIXED);
        let after = snapshot();
        let gone = paging::translate(free_base).is_none() && vma::find(free_base).is_none();
        let kept = vm::read_user_u64(ro_cell) == Some(free_base);
        write_u64(cell, free_base);
        let again = allocate(name_a, cell, PAGE, vmf::FIXED);
        let again_base = read_u64(cell);
        check!(
            ok,
            "the write-back failure removes the range and leaves the cell",
            answer == probe::READ_ONLY_ACCEPTABLE
                && gone
                && kept
                && restored(before_fail, after)
                && again == status::SUCCESS
                && again_base == free_base,
            "status {} (want {}), range gone {}, cell kept {}, frames {} -> {} and regions {} -> {}, the same request then answers {} at {:#x}",
            answer,
            probe::READ_ONLY_ACCEPTABLE,
            gone,
            kept,
            before_fail.frames,
            after.frames,
            before_fail.regions,
            after.regions,
            again,
            again_base
        );
        let _ = deallocate(name_a, free_base, PAGE);
        (answer, gone, kept)
    } else {
        println!(
            "[vm-contract]   FAIL the write-back failure removes the range and leaves the cell: not carried out, a premise above (the read-only cell or the free base) did not hold"
        );
        ok = false;
        (0xffff_ffffu32, false, false)
    };

    // (c) an acceptable request whose range cannot be placed, with a cell that holds a
    // value of the caller's own: the status the family answers for a range that cannot
    // be placed, and the cell still holding that value.
    let hint_sentinel = paging::USER_END - PAGE;
    write_u64(cell, hint_sentinel);
    let unplaceable = allocate(name_a, cell, paging::USER_END - paging::USER_BASE, vmf::ANYWHERE);
    let cell_after_unplaceable = read_u64(cell);
    check!(
        ok,
        "the order (4) < (5): the cell is written only after the range exists",
        twin == status::SUCCESS
            && twin_base == free_base
            && twin_mapped
            && unwritable == probe::READ_ONLY_ACCEPTABLE
            && range_gone
            && ro_kept
            && unplaceable == status::NO_SPACE
            && cell_after_unplaceable == hint_sentinel,
        "the successful run answered {} with the base in the cell ({:#x}) and the range translated {}; the read-only run answered {} with nothing left behind ({}); the request that cannot be placed answered {} and the cell still holds {:#x} (want {:#x} — a system that stored the base before placing, or a zero, changes it)",
        twin,
        twin_base,
        twin_mapped,
        unwritable,
        range_gone,
        unplaceable,
        cell_after_unplaceable,
        hint_sentinel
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
