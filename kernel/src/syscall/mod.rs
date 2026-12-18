//! Syscall and Mach-trap dispatcher.
//!
//! The route is decided by the trap number carried in **x16**, never by the
//! `svc` immediate (`mach_traps.jsonl`,
//! `mach_trap_dispatch/svc_number_routing` and
//! `mach_trap_dispatch/svc_dispatch_order`). The low 32 bits of `x16` are read
//! as a signed 32-bit integer and the five ordered rules are applied top to
//! bottom:
//!
//!   1. `0x80000000` (32-bit pattern) — platform syscall entry: a per-thread
//!      control call whose operation code is in `x3`, served and returned to
//!      `svc + 4` ([`platform`]).
//!   2. `-3` — `x0` = absolute time; the trap table is not consulted.
//!   3. `-4` — `x0` = continuous time; the trap table is not consulted.
//!   4. any other negative value — Mach trap, `index = -trap_number`, dispatched
//!      through the 128-entry table.
//!   5. zero or positive — BSD syscall path. The number is the low 16 bits of
//!      `x16` when the whole 64-bit `x16` is non-zero, otherwise the low 16 bits
//!      of `x0`; the argument base register is `x0` in the first case and `x1`
//!      in the second.
//!
//! Mach return convention (`mach_trap_return/trap_return_convention`): the trap
//! value goes to `x0` unchanged and the condition flags keep the value they had
//! — the BSD carry-flag error path does not exist on this route. An index that
//! is above the table or whose slot is unpopulated raises `EXC_SYSCALL` with the
//! index as the exception code and does **not** return a value in `x0`
//! (`svc_dispatch_order.boundary_cases`).
//!
//! The two index sets (`arm64_trap_descriptor`'s `populated_indices` and
//! `unpopulated_indices`) are generated into [`spec`] by `build.rs`, so the
//! classification below is the specification's and not a second list. A trap the
//! kernel has no handler for is treated as an unpopulated slot: the caller gets
//! the `EXC_SYSCALL` path, never a silent `ENOSYS`.
//!
//! Licence: MIT OR Apache-2.0.

use crate::abi::dispatch::{self, BSD_SYSCALLS, MACH_TRAPS};
use crate::abi::errno;
use crate::arch::saved_state::{self, ArmSavedState64};

pub mod bsd;
pub(crate) mod credentials;
pub(crate) mod child;
mod task_self;
pub mod clock;
pub(crate) mod limits;
pub(crate) mod login;
pub mod dyld_init;
pub mod m1;
pub mod mach;
pub mod platform;
pub mod mach_vm;
pub mod ports;
pub mod proc;
pub(crate) mod signals;
pub mod report_contract;
mod tty;
pub mod trace;
mod rusage;
pub(crate) mod itimer;
pub mod vm_contract;

/// The trap table's index sets and routing vectors, generated from
/// `specs/mach_traps.jsonl` by `build.rs`.
pub mod spec {
    include!(concat!(env!("OUT_DIR"), "/mach_trap_spec.rs"));
}

/// Outcome of one syscall: either a value (carry clear) or an errno (carry set).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SyscallResult {
    pub value: u64,
    /// true => carry set, `value` is the errno code
    pub error: bool,
}

impl SyscallResult {
    #[inline]
    pub const fn ok(v: u64) -> Self {
        Self { value: v, error: false }
    }
    #[inline]
    pub const fn err(e: i32) -> Self {
        Self {
            value: e as u64,
            error: true,
        }
    }
}

/// BSD syscall handler signature: arguments x0..x7 (x[0..8]).
pub type BsdHandler = fn(args: &[u64; 8]) -> SyscallResult;

/// Mach trap handler signature: arguments x0..x7.
pub type MachHandler = fn(args: &[u64; 8]) -> u64;

/// One call number and the one handler bound to it.
///
/// A table of these is how a module claims its calls: [`install_table`] binds
/// every row once and nothing replaces a row afterwards. The `const fn`s above
/// are how a module states — and the compiler refuses — the two mistakes this
/// table exists to prevent: the same call number twice in one module, and the
/// same call number in two modules.
#[derive(Clone, Copy)]
pub struct Binding {
    /// The call number, `x16` (or `x0` when `x16` is zero) of the call.
    pub number: u32,
    /// The one implementation of that number.
    pub handler: BsdHandler,
}

/// The number of rows of `table` that carry `number`.
///
/// A call is bound once when this is 1 and not bound at all when it is 0; any
/// other value is two implementations of one number, and the last one would
/// silently answer the call.
pub const fn bound_count(table: &[Binding], number: u32) -> usize {
    let mut i = 0;
    let mut found = 0;
    while i < table.len() {
        if table[i].number == number {
            found += 1;
        }
        i += 1;
    }
    found
}

/// The number of pairs of rows of one table that share a call number.
pub const fn repetitions(table: &[Binding]) -> usize {
    let mut i = 0;
    let mut found = 0;
    while i < table.len() {
        let mut j = i + 1;
        while j < table.len() {
            if table[i].number == table[j].number {
                found += 1;
            }
            j += 1;
        }
        i += 1;
    }
    found
}

/// The number of call numbers that both tables bind.
pub const fn overlaps(a: &[Binding], b: &[Binding]) -> usize {
    let mut i = 0;
    let mut found = 0;
    while i < a.len() {
        if bound_count(b, a[i].number) != 0 {
            found += 1;
        }
        i += 1;
    }
    found
}

/// Bind every row of `table` once.
pub fn install_table(table: &[Binding]) {
    for row in table {
        register_bsd(row.number, row.handler);
    }
}

/// Maximum number of slots in the handler registry.
const HANDLER_SLOTS: usize = 1024;

/// A sparse handler registry: index -> optional fn pointer. Sparse storage
/// keeps the static footprint small. This is the *skeleton*: nothing is
/// registered by default, so every syscall returns ENOSYS unless a module
/// registers a hook during boot.
struct Registry {
    bsd: [Option<BsdHandler>; HANDLER_SLOTS],
    mach: [Option<MachHandler>; HANDLER_SLOTS],
}

impl Registry {
    const fn new() -> Self {
        Self {
            bsd: [None; HANDLER_SLOTS],
            mach: [None; HANDLER_SLOTS],
        }
    }
}

// The registry lives in .bss (mutable statics are fine in a single-core
// bootstrap kernel; the dispatcher runs with interrupts masked).
static mut REGISTRY: Registry = Registry::new();

/// Register a BSD syscall handler (number < HANDLER_SLOTS).
///
/// This writes one slot, so a second call for the same number replaces the
/// first. Modules bind through a [`Binding`] table and [`install_table`]
/// instead, because a replacement has no diagnostic and is how one number came
/// to have an implementation that could not answer the calls the earlier one
/// did. [`has_bsd`] lets a layer that runs late ask before it writes.
pub fn register_bsd(number: u32, h: BsdHandler) {
    unsafe {
        let reg = &mut *core::ptr::addr_of_mut!(REGISTRY);
        if (number as usize) < HANDLER_SLOTS {
            reg.bsd[number as usize] = Some(h);
        }
    }
}

/// Register a Mach trap handler (index < HANDLER_SLOTS).
pub fn register_mach(index: u32, h: MachHandler) {
    unsafe {
        let reg = &mut *core::ptr::addr_of_mut!(REGISTRY);
        if (index as usize) < HANDLER_SLOTS {
            reg.mach[index as usize] = Some(h);
        }
    }
}

fn lookup_bsd(number: u32) -> Option<BsdHandler> {
    unsafe {
        let reg = &*core::ptr::addr_of!(REGISTRY);
        reg.bsd.get(number as usize).copied().flatten()
    }
}

fn lookup_mach(index: u32) -> Option<MachHandler> {
    unsafe {
        let reg = &*core::ptr::addr_of!(REGISTRY);
        reg.mach.get(index as usize).copied().flatten()
    }
}

/// Which table the trap number in `x16` selected.
///
/// `mach_traps.jsonl` (`mach_trap_dispatch/svc_dispatch_order`) fixes the order;
/// the variants here mirror its five `ordered_rules`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// Rule 1: platform syscall entry (`0x80000000` in the low 32 bits); the
    /// operation code is in `x3`.
    PlatformEntry,
    /// Rule 2: `x0` = absolute time; the table is not consulted.
    AbsoluteTime,
    /// Rule 3: `x0` = continuous time; the table is not consulted.
    ContinuousTime,
    /// Rule 4: Mach trap; `index` may still be unusable — see [`slot_class`].
    Mach { index: u32 },
    /// Rule 5: BSD syscall. `arg_base` is the frame index of the first
    /// argument (1 when the number came from `x0`, 0 otherwise).
    Bsd { number: u32, arg_base: usize },
}

/// Where one Mach trap index sits in the 128-entry table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    /// `index > INDEX_MAX`: outside the table entirely.
    OutOfRange,
    /// Inside the table, but the specification lists the slot as unpopulated.
    Unpopulated,
    /// Inside the table and listed in `populated_indices`.
    Populated,
}

/// Classify a Mach trap index against the two index sets of
/// `mach_trap_descriptor/trap_table_entry_semantics`.
pub fn slot_class(index: u32) -> Slot {
    if index > spec::INDEX_MAX {
        return Slot::OutOfRange;
    }
    if spec::POPULATED_INDICES.contains(&index) {
        Slot::Populated
    } else {
        Slot::Unpopulated
    }
}

/// `svc_dispatch_order.ordered_rules`, evaluated top to bottom on the low 32
/// bits of `x16`.
///
/// `x0` is only consulted for rule 5, where a whole 64-bit `x16` of zero moves
/// the syscall number into `x0` and the argument base to `x1`.
pub fn route(x16: u64, x0: u64) -> Route {
    let trap = x16 as u32 as i32;
    if trap == spec::PLATFORM_MARKER {
        // Rule 1: the low 32 bits, read as a signed 32-bit integer, are
        // `0x80000000` (`platform_entry.selector.entry_marker`). The value is
        // negative, so the generic negative rule would otherwise read it as
        // index 2147483648; the marker is therefore tested first, and only the
        // 32-bit truncation is compared, never the whole 64-bit register.
        return Route::PlatformEntry;
    }
    match trap {
        -3 => Route::AbsoluteTime,
        -4 => Route::ContinuousTime,
        n if n < 0 => Route::Mach {
            index: (-(n as i64)) as u32,
        },
        _ => {
            if x16 == 0 {
                Route::Bsd {
                    number: (x0 & 0xffff) as u32,
                    arg_base: 1,
                }
            } else {
                Route::Bsd {
                    number: (x16 & 0xffff) as u32,
                    arg_base: 0,
                }
            }
        }
    }
}

/// The path one `x16` takes, in the vocabulary of
/// `svc_dispatch_order.test_vectors` — i.e. with an unusable index already
/// turned into the `EXC_SYSCALL` outcome.
pub fn outcome(x16: u64, x0: u64) -> spec::RouteOutcome {
    match route(x16, x0) {
        Route::PlatformEntry => spec::RouteOutcome::Platform,
        Route::AbsoluteTime => spec::RouteOutcome::AbsoluteTime,
        Route::ContinuousTime => spec::RouteOutcome::ContinuousTime,
        Route::Mach { index } => match slot_class(index) {
            Slot::Populated => spec::RouteOutcome::Mach(index),
            Slot::Unpopulated | Slot::OutOfRange => spec::RouteOutcome::ExcSyscall(index),
        },
        Route::Bsd { number, arg_base } => {
            if arg_base == 1 {
                spec::RouteOutcome::BsdFromX0
            } else {
                spec::RouteOutcome::BsdFromX16(number)
            }
        }
    }
}

/// True when a handler is registered for the BSD number.
pub fn has_bsd(number: u32) -> bool {
    lookup_bsd(number).is_some()
}

/// True when a handler is registered for the Mach trap index.
pub fn has_mach(index: u32) -> bool {
    lookup_mach(index).is_some()
}

/// Dispatch one call selected by [`route`] and write the result back into
/// `frame`.
///
/// Arguments are the frame's `x0..x7` (shifted by one on the BSD path when the
/// number came from `x0`); the BSD result goes to `x0` with carry set on error
/// (`10_syscall_abi.jsonl`, `11_errno_convention.jsonl`), a Mach trap leaves
/// carry alone and writes only `x0`.
pub fn dispatch_from_frame(frame: &mut ArmSavedState64, route: Route) {
    let elr = frame.pc;
    // A call that blocks parks the calling thread through this pointer, so the
    // frame of the running context has to be reachable while the call runs
    // (`40_threads_and_scheduling.jsonl/scheduling_contract/switch_points_and_order`).
    unsafe { crate::thread::set_dispatch_frame(frame as *mut ArmSavedState64) };

    match route {
        Route::Bsd { number, arg_base } => {
            let mut args = [0u64; 8];
            for (i, slot) in args.iter_mut().enumerate() {
                *slot = frame.x[(arg_base + i).min(28)];
            }
            let allowed = child::running_pid().is_none() || child::allows_bsd(number);
            let handled = allowed && has_bsd(number);
            let mut res = if allowed { dispatch_bsd(number, &args) } else { SyscallResult::err(errno::ENOSYS) };
            if number == 42 && !res.error {
                frame.x[1] = res.value >> 32;
                res.value &= u64::from(u32::MAX);
            }
            if !child::deferred_wait() {
                trace::record_bsd(number, &args, elr, res.value, res.error, handled);
                apply_result(frame, res);
            }
        }
        Route::Mach { index } => {
            let args: [u64; 8] = [
                frame.x[0],
                frame.x[1],
                frame.x[2],
                frame.x[3],
                frame.x[4],
                frame.x[5],
                frame.x[6],
                frame.x[7],
            ];
            if let Some(pid) = child::running_pid().filter(|_| index == 28) {
                let value = task_self::trap(pid);
                trace::record_mach(index, &args, elr, value, true);
                frame.set_x0(value);
            } else if child::running_pid().is_some() && !matches!(index, 89 | 90) {
                let denied = u64::from(crate::ipc::KERN_FAILURE);
                trace::record_mach(index, &args, elr, denied, false);
                frame.set_x0(denied);
            } else { match slot_class(index) {
                Slot::Populated => match dispatch_mach(index, &args) {
                    Some(value) => {
                        trace::record_mach(index, &args, elr, value, true);
                        // `trap_return_convention`: the value goes to x0 and
                        // nothing else - in particular no condition flag.
                        frame.set_x0(value);
                    }
                    None => raise_exc_syscall(
                        frame,
                        index,
                        "populated slot that this kernel does not implement",
                    ),
                },
                Slot::Unpopulated => raise_exc_syscall(
                    frame,
                    index,
                    "slot listed in the specification's unpopulated_indices",
                ),
                Slot::OutOfRange => raise_exc_syscall(
                    frame,
                    index,
                    "index above the 128-entry table (trap_number < -127)",
                ),
            } }
        }
        Route::AbsoluteTime | Route::ContinuousTime => {
            // The kernel has no boot-time offset yet, so both report the
            // counter; `_COMM_PAGE_TIMEBASE_OFFSET` is published as 0 for the
            // same reason.
            frame.set_x0(crate::arch::cpu::cntpct_el0());
        }
        Route::PlatformEntry => {
            // Rule 1 of `svc_dispatch_order`, detailed by
            // `mach_trap_dispatch/platform_entry`: the call reads or installs
            // the calling thread's own pointer, returns to `svc + 4`, and never
            // raises, signals or ends the context - not even for an operation
            // code it does not implement.
            let applied = platform::serve(frame);
            trace::record_platform(elr, &applied);
        }
    }
    unsafe { crate::thread::set_dispatch_frame(core::ptr::null_mut()) };
    // A bounded payload trace ends the user context once a ceiling is crossed:
    // the vector code unwinds to the launcher instead of eret'ing back.
    if let Some(status) = trace::take_stop_reason() {
        unsafe { crate::arch::request_user_exit(status) }
    }
    // NOTE: for AArch64 SVC, ELR_EL1 already holds the address of the
    // instruction *after* the SVC, so we must NOT advance pc here.
}

/// When set, an `EXC_SYSCALL` reached by a synthetic probe is reported in one
/// line instead of a full dump.
///
/// The probe of [`immediate_invariance_selftest`] expects the event, so the dump
/// would read like a fault in the transcript and would also count one.
static mut SILENT_EXC: bool = false;

#[inline]
fn silent_exc() -> bool {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(SILENT_EXC)) }
}

#[inline]
fn set_silent_exc(on: bool) {
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(SILENT_EXC), on) }
}

/// `EXC_SYSCALL` for a trap number whose index is unusable
/// (`svc_dispatch_order.boundary_cases`).
///
/// The rule has three parts: no value is produced in `x0`, a Mach exception of
/// type `EXC_SYSCALL` is raised with the index as its code, and the thread does
/// not resume after the `svc`. This kernel has no Mach exception port and no
/// delivery mechanism, so the event is reported here and handed to the existing
/// fatal EL0 path: the part of the rule that stays observable is that the
/// context does not continue.
fn raise_exc_syscall(frame: &mut ArmSavedState64, index: u32, why: &str) {
    if silent_exc() {
        // A probe of the invariance check: the event is the expected one, so it
        // is reported once and no fault is counted.
        println!(
            "[svc] EXC_SYSCALL: index {} (exception code {}) - expected by the immediate probe",
            index, index
        );
        unsafe { crate::arch::request_user_exit(crate::exception::USER_FAULT_STATUS) }
        return;
    }
    crate::println!(
        "[svc] EXC_SYSCALL: index {} (exception code {}) - {}",
        index,
        index,
        why
    );
    crate::println!(
        "[svc]   x0 is not written and EL0 does not resume at {:#x}; Mach exception delivery is not implemented, so the event takes the fatal EL0 path",
        frame.pc
    );
    trace::user_fault(frame, "EXC_SYSCALL");
    unsafe { crate::arch::request_user_exit(crate::exception::USER_FAULT_STATUS) }
}

fn apply_result(frame: &mut ArmSavedState64, res: SyscallResult) {
    frame.set_x0(res.value);
    // Encode carry in the saved CPSR: success => C=0, error => C=1.
    if res.error {
        frame.cpsr |= saved_state::PSR_C as u32;
    } else {
        frame.cpsr &= !(saved_state::PSR_C as u32);
    }
}

/// Dispatch a BSD syscall by number.
pub fn dispatch_bsd(number: u32, args: &[u64; 8]) -> SyscallResult {
    if let Some(h) = lookup_bsd(number) {
        return h(args);
    }
    // No handler registered: numbers that the spec defines but this kernel does
    // not implement, and numbers it does not define at all, both answer ENOSYS.
    let _ = dispatch::bsd_lookup(number);
    SyscallResult::err(errno::ENOSYS)
}

/// Dispatch a Mach trap by index (`-trap_number`).
///
/// `None` means this kernel has no handler for the slot. The caller does not
/// turn that into a status value: `svc_dispatch_order.boundary_cases` requires
/// the `EXC_SYSCALL` path instead, so no value is produced in `x0`.
pub fn dispatch_mach(index: u32, args: &[u64; 8]) -> Option<u64> {
    if index > spec::INDEX_MAX {
        return None;
    }
    lookup_mach(index).map(|h| h(args))
}

/// Drive the BSD virtual-memory handlers (`mmap` #197, `mprotect` #74,
/// `munmap` #73) through the real dispatcher with synthetic frames.
///
/// This runs after the MMU is up: it maps two pages, changes their protection,
/// releases them, and checks that a second `munmap` of the same range reports
/// EINVAL with the carry flag set.
pub fn vm_dispatch_selftest() {
    println!("---------------------------------------------");
    println!("[syscall] BSD virtual-memory handlers (#197/#74/#73)");

    // mmap(addr=0, len=8192, PROT_READ|PROT_WRITE, MAP_ANON|MAP_PRIVATE)
    let mut mmap_frame = ArmSavedState64::zeroed();
    mmap_frame.x[16] = 197;
    mmap_frame.x[0] = 0;
    mmap_frame.x[1] = 8192;
    mmap_frame.x[2] = 3; // PROT_READ | PROT_WRITE
    mmap_frame.x[3] = 0x1002; // MAP_ANON | MAP_PRIVATE
    mmap_frame.x[4] = u64::MAX; // fd = -1
    mmap_frame.x[5] = 0;
    dispatch_from_frame(&mut mmap_frame, Route::Bsd { number: 197, arg_base: 0 });
    let base = mmap_frame.x[0];
    let mapped_ok = (mmap_frame.cpsr & (saved_state::PSR_C as u32)) == 0 && base != 0;
    println!("[syscall] -> x0={:#x} carry={}", base, !mapped_ok);

    // mprotect(base, 8192, PROT_READ)
    let mut prot_frame = ArmSavedState64::zeroed();
    prot_frame.x[16] = 74;
    prot_frame.x[0] = base;
    prot_frame.x[1] = 8192;
    prot_frame.x[2] = 1; // PROT_READ
    dispatch_from_frame(&mut prot_frame, Route::Bsd { number: 74, arg_base: 0 });
    let prot_ok = (prot_frame.cpsr & (saved_state::PSR_C as u32)) == 0;
    println!("[syscall] -> x0={} carry={}", prot_frame.x[0], !prot_ok);

    // munmap(base, 8192) must release both frames
    let before = crate::mm::paging::frames_in_use();
    let mut munmap_frame = ArmSavedState64::zeroed();
    munmap_frame.x[16] = 73;
    munmap_frame.x[0] = base;
    munmap_frame.x[1] = 8192;
    dispatch_from_frame(&mut munmap_frame, Route::Bsd { number: 73, arg_base: 0 });
    let after = crate::mm::paging::frames_in_use();
    let unmap_ok = (munmap_frame.cpsr & (saved_state::PSR_C as u32)) == 0 && after + 2 == before;
    println!(
        "[syscall] -> x0={} frames {} -> {} carry={}",
        munmap_frame.x[0],
        before,
        after,
        !unmap_ok
    );

    // munmap of the same range again: nothing left to unmap => EINVAL + carry
    let mut again_frame = ArmSavedState64::zeroed();
    again_frame.x[16] = 73;
    again_frame.x[0] = base;
    again_frame.x[1] = 8192;
    dispatch_from_frame(&mut again_frame, Route::Bsd { number: 73, arg_base: 0 });
    let err_ok = (again_frame.cpsr & (saved_state::PSR_C as u32)) != 0
        && again_frame.x[0] as i32 == errno::EINVAL;
    println!(
        "[syscall] double munmap -> x0={} (EINVAL={}) carry={}",
        again_frame.x[0],
        errno::EINVAL,
        err_ok
    );
    println!(
        "[syscall] VM handler self-test: {}",
        if mapped_ok && prot_ok && unmap_ok && err_ok {
            "PASS"
        } else {
            "FAIL"
        }
    );
}

/// Print a status summary of the dispatch tables.
pub fn selftest() {
    println!(
        "> syscall: BSD table {} entries (max #{})",
        BSD_SYSCALLS.len(),
        dispatch::BSD_SYSCALL_MAX
    );
    println!(
        "> syscall: Mach trap table {} entries",
        MACH_TRAPS.len()
    );
    // Resolve a couple of well-known entries to prove the table is populated.
    if let Some(e) = dispatch::bsd_lookup(4) {
        println!("> syscall: BSD #{} = {} (nargs={})", e.number, e.name, e.nargs);
    }
    if let Some(e) = dispatch::bsd_lookup(338) {
        println!("> syscall: BSD #{} = {} (nargs={})", e.number, e.name, e.nargs);
    }
    for t in MACH_TRAPS.iter().take(2) {
        println!("> syscall: Mach trap -{} = {} (nargs={})", t.index, t.name, t.nargs);
    }
}

/// Drive the dispatcher with a synthetic frame to prove both the BSD
/// (x16 >= 0) and Mach-trap (x16 < 0) paths without needing a user task.
pub fn dispatch_selftest() {

    // --- BSD path: x16 = 20 (getpid) ---
    let mut bsd_frame = ArmSavedState64::zeroed();
    bsd_frame.x[16] = 20; // getpid
    bsd_frame.pc = 0x1_0000_0000;
    dispatch_from_frame(&mut bsd_frame, Route::Bsd { number: 20, arg_base: 0 });
    println!(
        "> syscall: synthetic BSD getpid -> x0={} carry={}",
        bsd_frame.x[0],
        (bsd_frame.cpsr & (saved_state::PSR_C as u32)) != 0
    );

    // --- BSD path failure: x16 = 999 (unimplemented) ---
    let mut err_frame = ArmSavedState64::zeroed();
    err_frame.x[16] = 999;
    dispatch_from_frame(&mut err_frame, Route::Bsd { number: 999, arg_base: 0 });
    println!(
        "> syscall: synthetic BSD #999 -> x0={} (ENOSYS={}) carry={}",
        err_frame.x[0],
        errno::ENOSYS,
        (err_frame.cpsr & (saved_state::PSR_C as u32)) != 0
    );

    // --- BSD failure: write() with an out-of-window user pointer -> EFAULT ---
    let mut efault_frame = ArmSavedState64::zeroed();
    efault_frame.x[16] = 4; // write
    efault_frame.x[0] = 1; // fd = stdout
    efault_frame.x[1] = 0xdead_0000; // not a user-mapped address
    efault_frame.x[2] = 8; // nbyte
    dispatch_from_frame(&mut efault_frame, Route::Bsd { number: 4, arg_base: 0 });
    println!(
        "> syscall: synthetic write(bad ptr) -> x0={} (EFAULT={}) carry={}",
        efault_frame.x[0],
        errno::EFAULT,
        (efault_frame.cpsr & saved_state::PSR_C as u32) != 0
    );

    // --- Mach path: x16 = -28 (task_self_trap) ---
    let mut mach_frame = ArmSavedState64::zeroed();
    mach_frame.x[16] = (-28i64) as u64;
    dispatch_from_frame(&mut mach_frame, Route::Mach { index: 28 });
    println!(
        "> syscall: synthetic Mach task_self_trap -> x0={:#x}",
        mach_frame.x[0]
    );
}

/// The one entry the vector code takes for an `svc` executed by EL0.
///
/// `svc_immediate` is the immediate field of the executed word, taken from
/// `ESR_EL1[15:0]`. It is a parameter only so that a check can drive this entry
/// with the same `x16` and different immediates; no rule, boundary case or table
/// entry reads it
/// (`mach_trap_dispatch/svc_dispatch_order.immediate_invariance`).
pub fn dispatch_svc(frame: &mut ArmSavedState64, svc_immediate: u16) {
    // The immediate is not an operand of the call: AArch64 `svc` records it in
    // the syndrome and carries everything the entry needs in the registers.
    let _ = svc_immediate;
    let route = route(frame.x16(), frame.x0());
    dispatch_from_frame(frame, route);
}

/// Everything one call may reveal about the path it took: the route (with the
/// index or the syscall number it computed), the value written into `x0`, and
/// whether the context resumes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CallObservation {
    path: spec::RouteOutcome,
    x0: u64,
    resumed: bool,
}

/// Run one call through [`dispatch_svc`] with a synthetic frame and record what
/// it produced.
fn observe_call(x16: u64, x0: u64, immediate: u16) -> CallObservation {
    let path = outcome(x16, x0);
    let mut frame = ArmSavedState64::zeroed();
    frame.x[16] = x16;
    frame.x[0] = x0;
    frame.pc = 0x1_0000_0000;
    crate::arch::clear_exit_request();
    set_silent_exc(true);
    dispatch_svc(&mut frame, immediate);
    set_silent_exc(false);
    let resumed = !crate::arch::exit_requested();
    crate::arch::clear_exit_request();
    CallObservation {
        path,
        x0: frame.x[0],
        resumed,
    }
}

/// `svc_dispatch_order.immediate_invariance`: the same `x16` under the several
/// `svc` immediates of `vector_pairs` must take the same path, compute the same
/// index or number, write the same value into `x0` and end the same way.
///
/// The pairs are generated from the record, so a rewritten sentence cannot change
/// what is compared, and every observation is compared through the entry the
/// vector code itself uses ([`dispatch_svc`]) rather than through the router
/// alone: a path that read the immediate would show up here even though it does
/// not show up in [`routing_selftest`].
///
/// The `EXC_SYSCALL` report of the third pair is expected and is printed by
/// [`raise_exc_syscall`]; the observations compared below are the ones the record
/// lists.
///
/// Returns `true` when every immediate of every pair produced one observation.
pub fn immediate_invariance_selftest() -> bool {
    println!("---------------------------------------------");
    println!(
        "[syscall] svc immediate invariance: {} pair(s) of x16 from immediate_invariance",
        spec::IMMEDIATE_VECTORS.len()
    );
    println!(
        "[syscall]   the two EXC_SYSCALL reports below are the second and third probe of a pair, not a fault"
    );
    let mut ok = true;
    for (i, vector) in spec::IMMEDIATE_VECTORS.iter().enumerate() {
        let mut reference: Option<CallObservation> = None;
        let mut pair_ok = true;
        for &immediate in vector.immediates {
            let got = observe_call(vector.x16, 0x1234, immediate);
            match reference {
                None => {
                    reference = Some(got);
                    // The path must be the one the record's `path` field names.
                    if got.path != vector.want {
                        pair_ok = false;
                        println!(
                            "[syscall]   FAIL pair {} x16={:#018x} immediate {:#06x}: path {:?}, the record says {:?}",
                            i + 1,
                            vector.x16,
                            immediate,
                            got.path,
                            vector.want
                        );
                    }
                }
                Some(want) => {
                    if got != want {
                        pair_ok = false;
                        println!(
                            "[syscall]   FAIL pair {} immediate {:#06x}: {:?} != {:?} (the immediate changed the call)",
                            i + 1,
                            immediate,
                            got,
                            want
                        );
                    }
                }
            }
            println!(
                "[syscall]   {} pair {} x16={:#018x} immediate {:#06x} -> {:?}, x0={:#x}, resumes={}",
                if pair_ok { "ok  " } else { "FAIL" },
                i + 1,
                vector.x16,
                immediate,
                got.path,
                got.x0,
                got.resumed
            );
        }
        ok &= pair_ok;
    }
    println!(
        "[syscall] svc immediate invariance: {}",
        if ok { "PASS" } else { "FAIL" }
    );
    ok
}

/// Check the router against `svc_dispatch_order.test_vectors` and the slot
/// classification against the table's two index sets.
///
/// Every vector the record lists is evaluated with [`outcome`], so the decision
/// order (platform entry first, then the two pre-table numbers, then the
/// negative rule, then BSD), the 32-bit truncation and the zero boundary are all
/// compared with the specification rather than with a second table written next
/// to the implementation. The vector list itself is generated from
/// `specs/mach_traps.jsonl` by `build.rs`.
///
/// Returns `true` when every vector and every invariant held.
pub fn routing_selftest() -> bool {
    println!("---------------------------------------------");
    println!(
        "[syscall] svc routing: x16 decides the path ({} vector(s) from svc_dispatch_order)",
        spec::TEST_VECTORS.len()
    );
    let mut ok = true;
    for v in spec::TEST_VECTORS.iter() {
        // `x0` is irrelevant to every vector except the one that moves the
        // syscall number there; a non-zero value proves the router reads it
        // only on that path.
        let got = outcome(v.x16, 0x1234);
        let pass = got == v.want;
        println!(
            "[syscall]   {} x16={:#018x} -> {:?} (want {:?})",
            if pass { "ok  " } else { "FAIL" },
            v.x16,
            got,
            v.want
        );
        ok &= pass;
    }

    // The two index sets must cover 0..=INDEX_MAX exactly once, and no index
    // may be reachable as a Mach trap without being in the populated set.
    let mut seen = [0u8; spec::SLOT_COUNT as usize];
    let mut coverage = true;
    for i in spec::POPULATED_INDICES
        .iter()
        .chain(spec::UNPOPULATED_INDICES.iter())
    {
        if *i >= spec::SLOT_COUNT {
            coverage = false;
        } else {
            seen[*i as usize] += 1;
        }
    }
    coverage &= seen.iter().all(|&n| n == 1) && slot_class(0) == Slot::Unpopulated;
    println!(
        "[syscall]   {} index sets: {} populated + {} unpopulated partition 0..={}",
        if coverage { "ok  " } else { "FAIL" },
        spec::POPULATED_INDICES.len(),
        spec::UNPOPULATED_INDICES.len(),
        spec::INDEX_MAX
    );
    ok &= coverage;

    // Every handler this kernel registered must sit in a populated slot: a
    // handler behind an unpopulated index could never be reached.
    let mut registered = 0usize;
    let mut all_populated = true;
    for index in 0..=spec::INDEX_MAX {
        if lookup_mach(index).is_some() {
            registered += 1;
            if slot_class(index) != Slot::Populated {
                all_populated = false;
                println!(
                    "[syscall]   FAIL handler registered for index {} outside populated_indices",
                    index
                );
            }
        }
    }
    println!(
        "[syscall]   {} {} Mach handler(s) registered, all in populated_indices: {}",
        if all_populated { "ok  " } else { "FAIL" },
        registered,
        all_populated
    );
    ok &= all_populated;
    ok &= has_mach(26) && has_mach(28);

    // The svc immediate takes no part in any of the rules above: the same `x16`
    // under a different immediate must produce the same observation
    // (`immediate_invariance`).
    ok &= immediate_invariance_selftest();

    // Rule 1 has a detail record of its own: the entry the marker selects, its
    // operation codes, its per-thread value and its return. It is evaluated
    // against that record's own `test_vectors`
    // (`mach_trap_dispatch/platform_entry`).
    ok &= platform::selftest();

    println!(
        "[syscall] svc routing: {}",
        if ok { "PASS" } else { "FAIL" }
    );
    ok
}

pub(crate) fn task_self_selftest() { task_self::selftest(); }
