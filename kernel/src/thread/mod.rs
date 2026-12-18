//! Threads, the switch and the task: the execution spine of milestone M1.
//!
//! Everything here comes from `specs/40_threads_and_scheduling.jsonl`; the
//! companion records (`41_exception_delivery.jsonl` and
//! `42_port_messaging.jsonl`) state the two kinds of condition a thread can wait
//! for and are used by the modules that raise them ([`crate::ipc`]).
//!
//! # The model
//!
//! `thread_model/task_and_threads` splits the state of a task into what the task
//! owns (one address space, one IPC name space, the open descriptors, the task
//! port, the task-scope exception port) and what each thread owns privately:
//!
//! | private to a thread | where it lives here |
//! |---|---|
//! | the register file, 288 bytes (`arm64_mmu_exceptions.jsonl/struct arm_saved_state64`) | [`Thread::frame`] |
//! | the stack pointer | `frame.sp` (a field of that frame, so the two are never apart) |
//! | the per-thread value (`per_thread_value/tpidrro_el0`) | [`Thread::value`], written into `TPIDRRO_EL0` on the switch |
//! | the thread port and its 64-bit identifier | [`Thread::port`] and [`Thread::id`] |
//! | the thread-scope exception port | [`Thread::exc`] |
//! | the blocking condition | [`Thread::wait`] |
//! | the ending status, once ended | [`Thread::ended`] |
//!
//! # Where a switch happens
//!
//! `scheduling_contract/switch_points_and_order` gives a closed list of switch
//! points: a blocking send, a blocking receive, the wait for an exception reply,
//! the end of the calling thread and the end of the task. The list is the whole
//! of it, so this kernel never switches anywhere else — in particular not on the
//! return of a call that did not block, not after a successful send, and not at a
//! timer tick (`tick.m1`: there is no periodic interrupt here).
//!
//! The mechanism is the one the architecture forces. An exception taken from EL0
//! leaves the interrupted context in the frame the vector code builds on the
//! kernel stack, and `eret` returns to whatever that frame holds. A switch is
//! therefore: store the outgoing thread's frame and per-thread value with that
//! thread, then load the incoming thread's frame **into the same slot** and write
//! its per-thread value into `TPIDRRO_EL0` before the `eret`. Nothing about the
//! incoming thread is recomputed (`thread_state/saved_set.restore_rule`: the
//! restored registers are the values the frame holds).
//!
//! A call that blocks is **restarted** rather than continued: the saved frame's
//! `pc` is moved back onto the `svc` word, so the thread re-executes the call it
//! blocked in when it runs again. The call then finds the condition it waited for
//! and returns the status that names why it ran again — which is exactly what
//! `thread_state/blocking.wake_cause_is_observable` requires (the reason a thread
//! stopped waiting is the status of the call). A timeout needs no timer for the
//! same reason: the deadline is a value of the counter, and a call that runs again
//! after it compares the counter with it.
//!
//! # Selection
//!
//! `selection.order`: among the runnable threads the one that became runnable
//! first runs first, and a thread made runnable by a wake is placed **behind** the
//! threads that were already runnable. [`Thread::seq`] is that order — a counter
//! stamped when a thread becomes runnable. The rule is only ever evaluated among
//! the runnable threads of the task, because M1 has one task.
//!
//! # Backward compatibility
//!
//! The machinery is **off** until a task is registered ([`begin_task`]): a kernel
//! that has run no M1 vector keeps the single-context behaviour of the earlier
//! milestones — no thread is created, no frame is saved and no call blocks.
//! [`active`] is the one place that decides it.
//!
//! Licence: MIT OR Apache-2.0.

use crate::arch::cpu;
use crate::arch::saved_state::{ArmSavedState64, SimdState};

/// The largest number of threads this kernel runs at the same time.
///
/// `thread_model/task_and_threads.thread_count.maximum` marks the numeric limit
/// as `unobserved` and requires the failure to be reported through
/// `thread_create`'s own status (`EAGAIN`), never as a silent success.
pub const MAX_THREADS: usize = 8;

/// "No thread" for [`Task::current`].
const NO_THREAD: usize = usize::MAX;

/// The states of `thread_state/thread_states.states`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    /// Can run and waits to be selected.
    Runnable,
    /// Owns the processor.
    Running,
    /// Waits for a condition; does not run until it holds.
    Blocked,
    /// Stopped for the last time and reports an ending status.
    Ended,
}

impl State {
    pub fn name(self) -> &'static str {
        match self {
            State::Runnable => "runnable",
            State::Running => "running",
            State::Blocked => "blocked",
            State::Ended => "ended",
        }
    }
}

/// The condition a blocked thread waits for (`thread_state/blocking`).
///
/// The set is the closure of the conditions the calls of the three M1 records can
/// wait on, and nothing else: the space of a full queue, a message on a queue, and
/// the answer of an exception handler.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Wait {
    /// Not waiting.
    None,
    /// An absolute Mach-clock deadline, with no associated port.
    Timer,
    /// A send that found a full queue waits for space on that port object.
    SendSpace(u16),
    /// A receive that found an empty queue waits for a message on that port
    /// object.
    Receive(u16),
    /// The faulting thread waits for the answer of the handler it was delivered
    /// to; the object is the reply right of that delivery.
    ExceptionReply(u16),
}

impl Wait {
    pub fn name(self) -> &'static str {
        match self {
            Wait::None => "-",
            Wait::Timer => "an absolute timer deadline",
            Wait::SendSpace(_) => "space on a full queue",
            Wait::Receive(_) => "a message on an empty queue",
            Wait::ExceptionReply(_) => "the answer of an exception handler",
        }
    }

    /// The port object the wait names, if any.
    pub fn object(self) -> Option<u16> {
        match self {
            Wait::None | Wait::Timer => None,
            Wait::SendSpace(o) | Wait::Receive(o) | Wait::ExceptionReply(o) => Some(o),
        }
    }
}

/// The scopes of `exception_port_contract/registration.precedence`, in the order
/// they are tried. The default is the first scope consulted, which is where the
/// triage of a fresh fault starts.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Scope {
    /// The thread's own registration: the first scope consulted.
    #[default]
    Thread,
    /// The task's registration: consulted when the thread scope did not take
    /// the fault.
    Task,
    /// Past the end of the list: `termination_rule/unhandled_fault`.
    None,
}

/// What the fault path knows about the fault a thread is currently waiting out.
///
/// The three values a handler reads (`fault_kind_map/abort_to_exception`), plus
/// the scope that was used, so that a refused answer can move to the next scope
/// with the same record (`delivery_semantics/reply_and_resume`).
#[derive(Clone, Copy, Default)]
pub struct Fault {
    /// `code[0]`: 1 for the invalid-address kind, 2 for the protection kind.
    pub kind: u8,
    /// `code[1]`: the address the faulting access named (`FAR_EL1`).
    pub address: u64,
    /// `code[2]`: the instruction word at the saved program counter.
    pub insn: u32,
    /// The scope the last delivery used.
    pub scope: Scope,
    /// The reply object of the live delivery, or [`NO_OBJECT`] when none is
    /// outstanding.
    pub reply: u16,
}

/// "No object" for [`Fault::reply`].
pub const NO_OBJECT: u16 = u16::MAX;

impl Fault {
    const EMPTY: Self = Self {
        kind: 0,
        address: 0,
        insn: 0,
        scope: Scope::Thread,
        reply: NO_OBJECT,
    };
}

impl Scope {
    pub fn name(self) -> &'static str {
        match self {
            Scope::Thread => "thread",
            Scope::Task => "task",
            Scope::None => "none",
        }
    }

    /// The scope that follows this one in the list.
    pub fn next(self) -> Scope {
        match self {
            Scope::Thread => Scope::Task,
            Scope::Task | Scope::None => Scope::None,
        }
    }
}

/// One thread.
#[derive(Clone, Copy)]
pub struct Thread {
    /// The identifier of call 372: non-zero, distinct among live threads and
    /// unchanged for the life of the thread.
    pub id: u64,
    pub state: State,
    /// The saved set: the whole 288-byte frame (`thread_state/saved_set.fields`).
    pub frame: ArmSavedState64,
    /// Full-width vector, control and status registers saved alongside the frame.
    pub simd: SimdState,
    /// The per-thread value, mirrored out of `TPIDRRO_EL0` while another thread
    /// runs.
    pub value: u64,
    /// The order stamp of `selection.order`.
    pub seq: u64,
    pub wait: Wait,
    /// The absolute deadline of the wait in counter ticks, when the call named a
    /// timeout (`scheduling_contract/tick.timeouts`).
    pub deadline: Option<u64>,
    /// The fault the thread is waiting out, when it is waiting for a reply.
    pub fault: Fault,
    /// The index of this thread's port object in [`crate::ipc`]'s table.
    pub port: u16,
    /// The exit code of the ending status, once the thread ended through
    /// `thread_terminate` (0 in M1).
    pub ended: u32,
    /// The thread-scope exception registration of each type
    /// (`exception_port_contract/registration.scopes[0]`): the port object, or
    /// `u16::MAX` when the type is not registered.
    pub exc: [u16; 32],
    /// The types the thread scope holds, as a bitmask of the registration mask.
    pub exc_mask: u32,
}

impl Thread {
    const EMPTY: Self = Self {
        id: 0,
        state: State::Runnable,
        frame: ArmSavedState64::zeroed(),
        simd: SimdState::zeroed(),
        value: 0,
        seq: 0,
        wait: Wait::None,
        deadline: None,
        fault: Fault::EMPTY,
        port: NO_OBJECT,
        ended: 0,
        exc: [NO_OBJECT; 32],
        exc_mask: 0,
    };
}

/// The task: what its threads share and the scheduler's own state.
struct Task {
    /// `false` until an M1 vector or the create call registers the task.
    active: bool,
    threads: [Option<Thread>; MAX_THREADS],
    current: usize,
    /// The order stamp of the next thread that becomes runnable.
    seq: u64,
    /// The identifier the next thread receives.
    next_id: u64,
    /// The status word the task ended with, once it ended.
    status: u32,
    /// The frame the dispatcher is working on, so that a call that blocks can
    /// write it. Set by [`crate::syscall::dispatch_from_frame`].
    dispatch_frame: *mut ArmSavedState64,
    /// The address and the kind of the last fault of the task, recorded by the fault
    /// path before the fault is delivered (`FAR_EL1` and the class of the abort).
    ///
    /// It outlives the thread that faulted, which is what makes it usable as a
    /// premise after a task ended on its fault: a check that a fault was delivered
    /// must be able to confirm that the fault happened at the address the test
    /// arranged, and not at some other address that happened to fault first
    /// (`43_m1_acceptance.jsonl/verification/how_a_premise_failure_is_reported`).
    fault: Option<(u64, u8, u16)>,
    /// How many faults the fault path classified in this task.
    faults: u32,
    /// Counters for the transcript.
    switches: u32,
    created: u32,
    ended: u32,
    timeout_wakes: u32,
    quiescent: u32,
}

static mut TASK: Task = Task {
    active: false,
    threads: [None; MAX_THREADS],
    current: NO_THREAD,
    seq: 0,
    next_id: 0,
    status: 0,
    dispatch_frame: core::ptr::null_mut(),
    fault: None,
    faults: 0,
    switches: 0,
    created: 0,
    ended: 0,
    timeout_wakes: 0,
    quiescent: 0,
};

fn task() -> &'static mut Task {
    unsafe { &mut *core::ptr::addr_of_mut!(TASK) }
}

/// True while a task is registered, i.e. while the M1 machinery is in charge.
///
/// The one gate that keeps the earlier milestones' behaviour: with no task
/// registered nothing is switched, nothing blocks and every call takes the path
/// it took before this module existed.
pub fn active() -> bool {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(TASK.active)) }
}

/// The thread that owns the processor, if the task is registered.
pub fn current() -> Option<&'static mut Thread> {
    let t = task();
    if !t.active || t.current == NO_THREAD {
        return None;
    }
    t.threads[t.current].as_mut()
}

/// The index of the running thread.
pub fn current_index() -> usize {
    let t = task();
    if !t.active {
        NO_THREAD
    } else {
        t.current
    }
}

const UNREGISTERED_THREAD_ID: u64 = 0x4b49_5453_0001;

/// The identifier of call 372 for the calling thread.
///
/// Non-zero, distinct among live threads and unchanged for the life of the
/// thread (`thread_model/task_and_threads.identity`). With no task registered the
/// value is the constant the earlier milestones reported, so a program that
/// calls 372 outside an M1 run sees the value it always saw.
pub fn self_id() -> u64 {
    match current() {
        Some(t) => t.id,
        None => UNREGISTERED_THREAD_ID,
    }
}

/// The frame the dispatcher is working on.
///
/// # Safety
/// Only valid while a call is being dispatched: the pointer is the caller's
/// exception frame on the kernel stack.
pub unsafe fn dispatch_frame() -> *mut ArmSavedState64 {
    task().dispatch_frame
}

/// Record the frame a call is being dispatched with.
///
/// # Safety
/// `frame` must outlive the dispatch of the call.
pub unsafe fn set_dispatch_frame(frame: *mut ArmSavedState64) {
    let t = task();
    t.dispatch_frame = frame;
}

/// Register the task and the calling context as its first thread.
///
/// `thread_model/task_and_threads.thread_count.at_exec`: a task starts with
/// exactly one thread, the one that begins at the entry point of the image. This
/// kernel's entry point is the EL0 context a harness drops into, so the thread is
/// recorded here with an empty frame; the frame of that thread is written the
/// first time it takes an exception, which is the first point at which a frame
/// exists at all.
///
/// Returns the index of the new thread.
pub fn begin_task() -> usize {
    register_task(1, 0)
}

/// Register the already executing first thread without changing its observed
/// identity or its installed per-thread value. Only call for a live EL0 caller
/// that has not yet entered the scheduler.
pub fn begin_calling_task() -> usize {
    debug_assert!(!active());
    register_task(UNREGISTERED_THREAD_ID, crate::syscall::platform::value())
}

fn register_task(first_id: u64, first_value: u64) -> usize {
    let t = task();
    for slot in t.threads.iter_mut() {
        *slot = None;
    }
    t.active = true;
    t.seq = 1;
    t.next_id = 2;
    t.status = 0;
    t.created = 0;
    t.ended = 0;
    t.switches = 0;
    t.timeout_wakes = 0;
    t.quiescent = 0;
    t.fault = None;
    t.faults = 0;
    t.dispatch_frame = core::ptr::null_mut();
    clear_skip_send();
    crate::ipc::task_start();
    let port = crate::ipc::new_thread_port(0);
    t.threads[0] = Some(Thread {
        id: first_id,
        state: State::Running,
        value: first_value,
        seq: 0,
        port,
        ..Thread::EMPTY
    });
    t.current = 0;
    crate::syscall::platform::set_value(first_value);
    0
}

/// Forget the task: every thread, every wait and every deadline.
///
/// Called by a harness after the EL0 context it started has returned, so that the
/// groups that follow it see the single-context behaviour they were written
/// against.
pub fn end_task() {
    let t = task();
    t.active = false;
    for slot in t.threads.iter_mut() {
        *slot = None;
    }
    t.current = NO_THREAD;
    t.fault = None;
    t.dispatch_frame = core::ptr::null_mut();
    clear_skip_send();
    crate::ipc::task_end();
    crate::syscall::platform::set_value(0);
}

/// The status word of the task, once it ended.
pub fn task_status() -> u32 {
    task().status
}

/// Record the address, the kind and the port of the thread of a fault, before the
/// fault is delivered.
///
/// The record belongs to the task and not to the thread, so it survives the end of
/// the faulting thread and the end of the task itself. It is the observation a
/// vector needs to confirm that the fault it is about happened at the address it
/// arranged and in the thread it created
/// (`43_m1_acceptance.jsonl/test_vector/exception_delivered_and_retried`, premise
/// "the address does not translate"; `41_exception_delivery.jsonl/exception_message/
/// raise_message.identity_at_receipt`, the identity of descriptor[0]).
pub fn note_fault(address: u64, kind: u8, port: u16) {
    let t = task();
    t.fault = Some((address, kind, port));
    t.faults = t.faults.saturating_add(1);
}

/// The address, the kind and the port of the faulting thread of the last fault of
/// the task, if any.
pub fn last_fault() -> Option<(u64, u8, u16)> {
    task().fault
}

/// How many faults the fault path classified in this task.
pub fn faults() -> u32 {
    task().faults
}

/// How many threads exist (live or ended) in the task.
pub fn thread_count() -> usize {
    task().threads.iter().flatten().count()
}

/// How many threads are live (not ended).
pub fn live_count() -> usize {
    task()
        .threads
        .iter()
        .flatten()
        .filter(|t| t.state != State::Ended)
        .count()
}

/// The thread with identifier `id`.
pub fn by_id(id: u64) -> Option<&'static mut Thread> {
    task()
        .threads
        .iter_mut()
        .flatten()
        .find(|t| t.id == id && t.state != State::Ended)
}

/// The thread whose port is the object `obj`.
pub fn by_port(obj: u16) -> Option<&'static mut Thread> {
    task()
        .threads
        .iter_mut()
        .flatten()
        .find(|t| t.port == obj && t.state != State::Ended)
}

/// The thread at `index`.
pub fn at(index: usize) -> Option<&'static mut Thread> {
    let t = task();
    if index >= MAX_THREADS {
        return None;
    }
    t.threads[index].as_mut()
}

/// The index of the thread whose port is `obj`.
pub fn index_of_port(obj: u16) -> Option<usize> {
    let t = task();
    t.threads
        .iter()
        .position(|s| matches!(s, Some(th) if th.port == obj && th.state != State::Ended))
}

/// Statistics for the transcript.
#[derive(Clone, Copy, Default)]
pub struct Counters {
    pub switches: u32,
    pub created: u32,
    pub ended: u32,
    pub timeout_wakes: u32,
    pub quiescent: u32,
    pub threads: u32,
}

pub fn counters() -> Counters {
    let t = task();
    Counters {
        switches: t.switches,
        created: t.created,
        ended: t.ended,
        timeout_wakes: t.timeout_wakes,
        quiescent: t.quiescent,
        threads: t.threads.iter().flatten().count() as u32,
    }
}

/// Stamp a thread as the last one that became runnable.
fn stamp(t: &mut Task) -> u64 {
    let s = t.seq;
    t.seq = t.seq.wrapping_add(1);
    s
}

/// Make one thread runnable and put it behind the threads that already are
/// (`selection.order`).
pub fn make_runnable(index: usize) -> bool {
    let t = task();
    if index >= MAX_THREADS {
        return false;
    }
    let seq = stamp(t);
    match t.threads[index].as_mut() {
        Some(th) if th.state == State::Blocked || th.state == State::Runnable => {
            th.state = State::Runnable;
            th.seq = seq;
            th.wait = Wait::None;
            true
        }
        _ => false,
    }
}

/// Make every thread blocked on `obj` with `want` runnable.
///
/// Returns how many were woken. One message wakes every thread waiting for one
/// (`concurrency_contract/two_threads_one_port` lets only one of them receive it;
/// the others find the queue empty again and wait once more), which keeps the
/// "exactly one receiver" guarantee while never losing a wake.
pub fn wake_waiting(obj: u16, want: fn(Wait) -> bool) -> usize {
    let mut woken = 0usize;
    for i in 0..MAX_THREADS {
        let hit = match task().threads[i] {
            Some(th) => th.state == State::Blocked && th.wait.object() == Some(obj) && want(th.wait),
            None => false,
        };
        if hit && make_runnable(i) {
            woken += 1;
        }
    }
    woken
}

/// True for a receive wait.
pub fn is_receive(w: Wait) -> bool {
    matches!(w, Wait::Receive(_))
}

/// True for a send wait.
pub fn is_send_space(w: Wait) -> bool {
    matches!(w, Wait::SendSpace(_))
}

/// True for an exception-reply wait.
pub fn is_exception_reply(w: Wait) -> bool {
    matches!(w, Wait::ExceptionReply(_))
}

/// The counter value of a wait that starts now and may last `ms` milliseconds.
///
/// `scheduling_contract/tick.timeouts`: a timeout must not expire before the value
/// the caller passed has elapsed from the moment the call started to wait, so the
/// deadline is computed once — at the first attempt of the call — and kept across
/// a restart ([`Thread::deadline`]).
pub fn deadline_in(ms: u64) -> u64 {
    cpu::cntpct_el0().wrapping_add(ms.saturating_mul(cpu::ticks_per_ms()))
}

/// Now, in counter ticks.
pub fn now() -> u64 {
    cpu::cntpct_el0()
}

/// Create a thread (`syscall_contract/thread_create`).
///
/// The new thread sees the task and not the creator
/// (`thread_create.inheritance`): the address space, the name space, the
/// descriptors and the task-scope exception port are the task's, so nothing of
/// them is copied; the register file, the per-thread value, the thread port, the
/// identifier, the thread-scope exception port, the blocking state and the stack
/// are new.
///
/// Returns the index of the new thread, or `None` when no thread can be made
/// (the caller answers `EAGAIN`).
pub fn create(func: u64, arg: u64, stack: u64, port: u16) -> Option<usize> {
    let t = task();
    let slot = t.threads.iter().position(|s| s.is_none())?;
    let mut frame = ArmSavedState64::zeroed();
    // `thread_create.inheritance.independent[0]`: x0 = func_arg, x1..x30 = 0,
    // sp = the stack of argument 2, pc = func, and the condition flags clear.
    frame.x[0] = arg;
    frame.sp = stack;
    frame.pc = func;
    // PSTATE: EL0t with the condition flags clear. The interrupt mask is what
    // this kernel uses for an EL0 context, which is "not masked".
    frame.cpsr = 0;
    let seq = stamp(t);
    let id = t.next_id;
    t.next_id = t.next_id.wrapping_add(1);
    if t.next_id == UNREGISTERED_THREAD_ID {
        t.next_id += 1;
    }
    if t.next_id == 0 {
        t.next_id = 2;
    }
    t.threads[slot] = Some(Thread {
        id,
        state: State::Runnable,
        frame,
        value: 0,
        seq,
        wait: Wait::None,
        deadline: None,
        fault: Fault::EMPTY,
        port,
        ..Thread::EMPTY
    });
    t.created += 1;
    Some(slot)
}

/// The current thread blocks (`thread_state/transitions.running -> blocked`).
///
/// `restart_at_svc` moves the saved program counter back onto the `svc` word of
/// the call that blocks, so the call is executed again from its start when the
/// thread runs — the argument of module's documentation. The fault path passes
/// `false`, because a faulting thread must re-execute **the instruction that
/// faulted**, which the frame already holds.
///
/// # Safety
/// `frame` must be the exception frame of the running EL0 context.
pub unsafe fn block(frame: &mut ArmSavedState64, wait: Wait, deadline: Option<u64>, restart_at_svc: bool) {
    if restart_at_svc {
        // ELR_EL1 holds the address after the `svc`, so the call restarts at the
        // word before it.
        frame.pc = frame.pc.wrapping_sub(4);
    }
    let cur = match current() {
        Some(c) => c,
        None => return,
    };
    cur.state = State::Blocked;
    cur.wait = wait;
    cur.deadline = deadline;
    cur.frame = *frame;
    cur.value = crate::syscall::platform::value();
}

/// Clear the wait of the running thread: the call that blocked completed.
pub fn unblock_current() {
    if let Some(cur) = current() {
        cur.wait = Wait::None;
        cur.deadline = None;
    }
}

/// The deadline of the call the running thread restarted, if it named one.
///
/// A call that reinters itself after a switch reads this so that the time spent
/// between the first attempt and the restart counts against the timeout.
pub fn pending_deadline() -> Option<u64> {
    current().and_then(|c| c.deadline)
}

/// Mark the calling thread ended (`syscall_contract/thread_terminate`).
///
/// `thread_terminate.behaviour.ends_the_caller`: the call does not return, so no
/// value, no carry flag and no error is produced; the ending status is recorded
/// and the switch happens on the way out of the exception. When the ending thread
/// is the last thread of the task, the task ends with an ordinary end whose exit
/// code is 0 (`thread_state/ended.two_endings[0]`, M1 fixes 0).
pub fn terminate_caller() {
    let t = task();
    let status = match current() {
        Some(cur) => {
            cur.state = State::Ended;
            cur.wait = Wait::None;
            cur.deadline = None;
            cur.ended = 0;
            cur.ended
        }
        None => return,
    };
    t.ended += 1;
    // "the last thread to end ends the task" (`thread_state/ended`).
    if live_count() == 0 {
        end_task_with(exit_word(status));
    }
}

/// The end of the task on the fault path: every thread ends and the status word
/// carries the signal of the fault kind (`termination_rule/unhandled_fault`).
pub fn end_task_with(word: u32) {
    let t = task();
    t.status = word;
    for slot in t.threads.iter_mut() {
        if let Some(th) = slot {
            if th.state != State::Ended {
                th.state = State::Ended;
                th.wait = Wait::None;
                th.deadline = None;
                t.ended += 1;
            }
        }
    }
    // `termination_rule.what_happens.no_continuation`: no instruction of the task
    // runs and no call returns to any of its threads.
    unsafe { crate::arch::request_user_exit(word as i32) }
}

/// The status word of an ordinary end with `code` in the exit-code field
/// (`30_report_and_exit.jsonl/exit_status_encoding/wait_status_word`): the low
/// seven bits are 0, which is what tells an ordinary end from a signalled one.
pub fn exit_word(code: u32) -> u32 {
    (code & 0xff) << 8
}

/// The status word of a fault: the signal number in the low seven bits and an
/// empty exit-code field (`termination_rule.status_word`).
pub fn fault_word(signal: u32) -> u32 {
    signal & 0x7f
}

/// Write the whole of `src` into the frame the vector code will restore.
///
/// The switch is a replacement of the frame, never an edit of a few fields: a
/// frame that kept one register of the outgoing thread would be exactly the defect
/// `thread_state/saved_set.must_not` names.
pub fn load_frame(dst: &mut ArmSavedState64, src: &ArmSavedState64) {
    *dst = *src;
}

/// Pick the next thread and put it in the frame.
///
/// Returns `false` when the task itself has to end (no live thread is left) or
/// has no runnable thread at all and the caller must park; the two cases are
/// handled inside, so the answer is only ever `true` with the frame loaded.
///
/// # Safety
/// `frame` must be the exception frame the vector code is about to restore.
unsafe fn switch(frame: &mut ArmSavedState64, simd: &mut SimdState) -> bool {
    let cur_index = current_index();
    loop {
        // Enqueue every due timeout in deadline order; equal deadlines keep
        // the stable slot order. A restarted call computes its own result.
        let at = now();
        loop {
            let expired = task().threads.iter().enumerate().filter_map(|(slot, thread)| {
                let th = thread.as_ref()?;
                let deadline = th.deadline?;
                (th.state == State::Blocked && deadline <= at).then_some((deadline, slot))
            }).min();
            let Some((_, slot)) = expired else { break; };
            if make_runnable(slot) {
                task().timeout_wakes += 1;
            } else {
                break;
            }
        }

        // The runnable thread that became runnable first.
        let mut best: Option<(usize, u64)> = None;
        for (i, slot) in task().threads.iter().enumerate() {
            if let Some(th) = slot {
                if th.state == State::Runnable {
                    best = match best {
                        None => Some((i, th.seq)),
                        Some((_, s)) if th.seq < s => Some((i, th.seq)),
                        other => other,
                    };
                }
            }
        }
        if let Some((next, _)) = best {
            let t = task();
            t.current = next;
            if next != cur_index {
                t.switches += 1;
            }
            let (f, next_simd, value) = {
                let th = t.threads[next].as_mut().unwrap();
                th.state = State::Running;
                (th.frame, th.simd, th.value)
            };
            load_frame(frame, &f);
            *simd = next_simd;
            // `per_thread_value.switch_rule`: the incoming thread's value is in the
            // register **before** the incoming thread executes an instruction.
            crate::syscall::platform::set_value(value);
            return true;
        }

        // Nothing is runnable. A thread that ended is not a wait.
        if live_count() == 0 {
            let word = exit_word(0);
            end_task_with(word);
            return false;
        }

        // Idle until the earliest expiry on the verified board. Preserve the
        // existing bounded-IPC clock on older profiles without this driver.
        let mut earliest: Option<u64> = None;
        for slot in task().threads.iter().flatten() {
            if slot.state == State::Blocked {
                if let Some(d) = slot.deadline {
                    earliest = match earliest {
                        None => Some(d),
                        Some(e) if d < e => Some(d),
                        other => other,
                    };
                }
            }
        }
        if let Some(d) = earliest {
            if !crate::drivers::virt_irq::wait_until(d) {
                while now() < d {
                    core::hint::spin_loop();
                }
            }
            continue;
        }

        // Every live thread waits for a condition that no thread of the task can
        // produce, and no call named a timeout: the wait has no bound
        // (`delivery_semantics/waiting.no_timeout`, `thread_state/blocking`). The
        // thread itself stays blocked — that is the record's answer — but the
        // *run* ends here: the harness is handed back the context with
        // [`QUIESCENT_WORD`] and reports the state it found, because a processor
        // parked in this loop can report nothing at all. A check that cannot get a
        // verdict is a FAIL that names its premise and never a stopped machine
        // (`43_m1_acceptance.jsonl/reading_rule`: a broken premise "is never
        // arranged so that a broken premise ends in a hang, a fault or a reset
        // instead of a verdict").
        task().quiescent += 1;
        crate::println!(
            "[m1] task quiescent: every live thread is blocked on a condition no thread of the task can produce and no call named a timeout"
        );
        crate::println!(
            "[m1]   thread_state/blocking: a blocked thread does not run again until its condition holds; the wait has no bound, so the task makes no progress"
        );
        crate::println!(
            "[m1]   the run ends here with {:#x} and the harness reports what it found; the status word of the task is not this value",
            QUIESCENT_WORD
        );
        crate::drivers::uart::flush();
        crate::arch::request_user_exit(QUIESCENT_WORD as i32);
        return false;
    }
}

/// The word the run ends with when no live thread of the task can run any more
/// (`switch`).
///
/// It is **not** a status word of the task — the task did not end — and it is
/// chosen so that it cannot be mistaken for any of them: its low seven bits are
/// neither 0 (the ordinary end) nor 11 (SIGSEGV) nor 10 (SIGBUS), and the harness
/// reads the quiescent counter ([`counters`]) rather than this value.
pub const QUIESCENT_WORD: u32 = 0x0000_7fff;

/// Take the exception frame on its way back to EL0.
///
/// Saves the outgoing thread (frame, per-thread value) and, when that thread is
/// blocked or ended, loads the next one into the same frame. A thread that is
/// still running keeps the processor: `scheduling_contract.preemption.m1_requirement`.
///
/// # Safety
/// Called from the exception handler with the frame the vector code restores.
pub unsafe fn on_exception_return(frame: &mut ArmSavedState64, simd: &mut SimdState) {
    if !active() {
        return;
    }
    let state = match current() {
        Some(cur) => {
            // A blocked thread's frame was written when it blocked, by
            // [`block`] (a call that restarts) or by the fault path, and it holds
            // the registers as the thread left them. Saving it again here would
            // overwrite the argument registers with the value the call's dispatch
            // just computed - the restarted call would then run with a destroyed
            // `x0` - so a blocked thread's frame is left exactly as it was saved.
            if cur.state != State::Blocked {
                cur.frame = *frame;
            }
            cur.simd = *simd;
            cur.value = crate::syscall::platform::value();
            cur.state
        }
        None => return,
    };
    match state {
        State::Running => {}
        State::Runnable => {
            // A thread that owns the processor is not on the runnable list, so a
            // runnable state here can only mean the state was rewritten by a wake
            // that named this very thread. It keeps the processor: the closed list
            // of switch points does not include "it became runnable again".
            if let Some(cur) = current() {
                cur.state = State::Running;
            }
        }
        State::Blocked | State::Ended => {
            switch(frame, simd);
        }
    }
}

/// True when at least one thread waits on `obj` with a condition `want` accepts.
pub fn any_waiting(obj: u16, want: fn(Wait) -> bool) -> bool {
    task().threads.iter().flatten().any(|t| {
        t.state == State::Blocked && t.wait.object() == Some(obj) && want(t.wait)
    })
}

/// The `skip_send` flag of a combined call that already sent and then blocked in
/// its receive.
///
/// `42_port_messaging.jsonl/message_transfer/combined_call.send_success` makes the
/// restarted call continue with the receive; the flag is that statement, and it is
/// taken (and cleared) once per restart.
static mut SKIP_SEND: bool = false;

/// Take the flag: `true` when this attempt of a combined call must not send again.
pub fn take_skip_send() -> bool {
    unsafe {
        let v = core::ptr::read_volatile(core::ptr::addr_of!(SKIP_SEND));
        if v {
            core::ptr::write_volatile(core::ptr::addr_of_mut!(SKIP_SEND), false);
        }
        v
    }
}

/// Record that the send of a combined call already happened.
pub fn set_skip_send() {
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(SKIP_SEND), true) }
}

/// Clear the flag (task start and task end).
pub fn clear_skip_send() {
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(SKIP_SEND), false) }
}

/// Describe the task in one line (transcript helper).
pub fn describe() {
    let t = task();
    if !t.active {
        crate::println!("> task: no thread state (the M1 machinery is off)");
        return;
    }
    crate::println!(
        "> task: {} thread(s), running {}, {} switch(es), {} created, {} ended, {} timeout wake(s)",
        t.threads.iter().flatten().count(),
        t.current,
        t.switches,
        t.created,
        t.ended,
        t.timeout_wakes
    );
    for (i, slot) in t.threads.iter().enumerate() {
        if let Some(th) = slot {
            crate::println!(
                "> task:   t{}: id {:#x}, {}, {}{}, per-thread value {:#x}, port object {}",
                i,
                th.id,
                th.state.name(),
                th.wait.name(),
                if th.wait == Wait::None { "" } else { " " },
                th.value,
                th.port
            );
        }
    }
}
