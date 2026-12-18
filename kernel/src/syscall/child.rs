//! Cooperative Darwin-shaped child lifecycle for the first system supervisor.
//! Inputs: specs/56, 57 and 58. Licence: MIT OR Apache-2.0.
//!
//! The pending image owns an independent TTBR0 root. A blocking wait swaps the
//! full saved CPU state at the ordinary EL0 exception-return boundary. There
//! is no second kernel continuation, no preemption and no shared userspace
//! memory. Completion restores the original saved trap and completes its wait.

use crate::abi::{contract::status_word, errno};
use crate::arch::{self, cpu, saved_state::SimdState, ArmSavedState64};
use crate::exec::{process_image, space};
use crate::mm::{uaccess::{self, Access}, vm};

use super::{apply_result, proc, SyscallResult};
use super::rusage::{self, Usage};

const MAX_VECTOR: usize = crate::exec::stack::MAX_VEC;
const ARG_BYTES: usize = crate::exec::stack::EXEC_ARG_BYTES;

#[derive(Clone, Copy)]
struct Context {
    frame: ArmSavedState64,
    simd: SimdState,
    read_only_tls: u64,
    writable_tls: u64,
}

#[derive(Clone, Copy)]
struct Wait {
    selector: i32,
    status: u64,
    rusage: u64,
}
impl Wait {
    fn matches(self, pid: i32) -> bool { self.selector == -1 || self.selector == pid }
}

#[derive(Clone, Copy)]
enum Phase {
    Empty,
    Runnable(Context),
    Sleeping(Context, u64),
    Pipe(Context, PipeIo),
    Waiting(Context, Wait),
    Running,
    Exited(u32),
}

#[derive(Clone, Copy)]
struct Job { pid: i32, parent_pid: i32, phase: Phase, usage: Usage, reaped: Usage, pgid: i32, execed: bool }
const EMPTY: Job = Job { pid: 0, parent_pid: 0, phase: Phase::Empty, usage: Usage::ZERO, reaped: Usage::ZERO, pgid: 0, execed: false };
pub(super) const CHILDREN: usize = space::LAST_CHILD - space::FIRST_CHILD + 1;
fn slot(index: usize) -> usize { index + space::FIRST_CHILD }

#[derive(Clone, Copy)]
enum Continuation {
    Wait(Wait),
    Signal,
    Clock(u64),
    Pipe(PipeIo),
}

#[derive(Clone, Copy)]
struct PipeIo { pipe: crate::vfs::ParkedPipe, fd: i32, addr: u64, len: u64 }

impl PipeIo {
    fn ready(self) -> bool { self.pipe.ready(self.len) }

    fn finish(self) -> SyscallResult {
        if self.pipe.writing() {
            crate::vfs::ops::write_file(self.fd, self.addr, self.len)
        } else {
            crate::vfs::ops::read_file(self.fd, self.addr, self.len)
        }
    }
}

#[derive(Clone, Copy)]
struct Parent {
    context: Context,
    continuation: Continuation,
}

#[derive(Clone, Copy)]
enum Request {
    Parent(Continuation),
    ChildSleep(u64),
    ChildPipe(PipeIo),
    ChildWait(Wait),
}

#[derive(Clone, Copy)]
struct Owner { pid: i32, ordinary: bool }

enum Meter {
    Off,
    User { at: usize, start: u64 },
    Kernel { at: usize, since: Option<u64> },
}

struct State {
    owner: Option<Owner>,
    jobs: [Job; CHILDREN],
    active: Option<usize>,
    parent: Option<Parent>,
    next_pid: i32,
    cursor: usize,
    request: Option<Request>,
    fork_return: Option<(usize, i32)>,
    exec_return: Option<ArmSavedState64>,
    end: Option<u32>,
    meter: Meter,
    collected: Usage,
}

static mut STATE: State = State {
    owner: None,
    jobs: [EMPTY; CHILDREN],
    active: None,
    parent: None,
    next_pid: 2,
    cursor: 0,
    request: None,
    fork_return: None,
    exec_return: None,
    end: None,
    meter: Meter::Off,
    collected: Usage::ZERO,
};

// Single boot CPU. IRQs can acknowledge the timer while we sleep but cannot
// call this module or mutate these fields.
fn state() -> &'static mut State {
    unsafe { &mut *core::ptr::addr_of_mut!(STATE) }
}

pub(super) fn deferred_wait() -> bool {
    matches!(state().request, Some(Request::Parent(Continuation::Wait(_) | Continuation::Pipe(_) | Continuation::Signal) | Request::ChildPipe(_) | Request::ChildWait(_)))
}
pub(super) fn park_for_signal() -> bool {
    let st = state();
    if st.active.is_some() || st.owner.is_none()
        || !st.jobs.iter().any(|j| matches!(j.phase, Phase::Runnable(_) | Phase::Sleeping(_, _) | Phase::Pipe(_, _) | Phase::Waiting(_, _)))
    { return false; }
    st.request = Some(Request::Parent(Continuation::Signal));
    true
}

pub(crate) fn supervising() -> bool { state().owner.is_some() }

/// Only the root ordinary process can wait directly on the one physical
/// timer without starving another schedulable guest context.
pub(crate) fn timed_poll_owner() -> bool {
    if space::current()!=0 || !super::signals::active() {return false}
    let st=state();
    st.active.is_none() && st.parent.is_none() && st.request.is_none()
        && st.owner.is_none_or(|o|o.ordinary)
        && st.jobs.iter().all(|j|matches!(j.phase,Phase::Empty|Phase::Exited(_)))
}

pub(crate) fn timed_poll_interrupted() -> bool {
    super::itimer::poll() || super::signals::suspend_ready()
}


pub(crate) fn ordinary_profile() -> bool {
    crate::exec::payload::ORDINARY_SUPERVISOR && state().owner.is_some_and(|owner| owner.ordinary)
}

pub(crate) fn child_capacity() -> usize {
    let last = if ordinary_profile() { space::LAST_CHILD } else { space::BASE_LAST_CHILD };
    last - space::FIRST_CHILD + 1
}

pub(super) fn owner_pid() -> Option<i32> { state().owner.map(|o| o.pid) }

pub(super) fn has_child(pid: i32) -> bool {
    let caller = proc::current_pid();
    pid > 0 && state().owner.is_some()
        && state().jobs.iter().any(|j| j.pid == pid && j.parent_pid == caller
                                 && !matches!(j.phase, Phase::Empty))
}

/// The loader owns this lifetime, and calls it only in root slot zero.
pub(crate) unsafe fn begin_session(pid: i32, ordinary: bool) {
    assert!(!supervising() && space::current() == 0 && pid > 0);
    let st = state();
    st.owner = Some(Owner { pid, ordinary });
    st.next_pid = pid.checked_add(1).expect("supervisor PID exhausted");
}

pub(super) fn running_pid() -> Option<i32> {
    let st = state();
    st.active.map(|at| st.jobs[at].pid)
}
pub(super) fn running_parent_pid() -> Option<i32> {
    let st = state();
    st.active.map(|at| st.jobs[at].parent_pid)
}

fn publish_exit(at: usize, status: u32) {
    let (parent, orphan_zombie) = {
        let st = state();
        let root = st.owner.expect("published child without supervisor").pid;
        let child = st.jobs[at];
        st.jobs[at].phase = Phase::Exited(status);
        // This bounded ordinary supervisor adopts orphans within its session.
        let mut orphan_zombie = false;
        for job in &mut st.jobs {
            if job.parent_pid == child.pid && !matches!(job.phase, Phase::Empty) {
                job.parent_pid = root;
                orphan_zombie |= matches!(job.phase, Phase::Exited(_));
            }
        }
        (st.jobs.iter().position(|j| j.pid == child.parent_pid && live_job(j)),
         orphan_zombie)
    };
    super::signals::child_exited(parent);
    if orphan_zombie && parent.is_some() { super::signals::child_exited(None); }
}

pub(super) fn ordinary_signal_slot() -> Option<usize> {
    let st = state();
    if st.owner.is_some_and(|o| o.ordinary) { st.active } else { None }
}

fn live_job(j: &Job) -> bool { !matches!(j.phase, Phase::Empty | Phase::Exited(_)) }

pub(super) const PROCESS_SNAPSHOT_BYTES: usize = (CHILDREN + 1) * 16;

/// Snapshot one ordinary supervisor domain, including exited but unreaped
/// children. Do not fabricate the synthetic parent identity as a process row.
pub(super) fn process_snapshot(out: &mut [u8; PROCESS_SNAPSHOT_BYTES]) -> Option<usize> {
    let st = state();
    let owner = st.owner.filter(|o| o.ordinary)?;
    let mut used = 0;
    let mut row = |pid: i32, ppid: i32, pgid: i32, status: u32| {
        out[used..used+4].copy_from_slice(&pid.to_le_bytes());
        out[used+4..used+8].copy_from_slice(&ppid.to_le_bytes());
        out[used+8..used+12].copy_from_slice(&pgid.to_le_bytes());
        out[used+12..used+16].copy_from_slice(&status.to_le_bytes());
        used += 16;
    };
    row(owner.pid, proc::ORDINARY_PARENT_PID, owner.pid, if st.parent.is_some() { 2 } else { 1 });
    for job in &st.jobs {
        let code = match job.phase {
            Phase::Empty => continue,
            Phase::Runnable(_) | Phase::Running => 1,
            Phase::Sleeping(_, _) | Phase::Pipe(_, _) | Phase::Waiting(_, _) => 2,
            Phase::Exited(_) => 3,
        };
        row(job.pid, job.parent_pid, job.pgid, code);
    }
    Some(used)
}

/// Positive-PID signals inside the caller's ordinary supervision domain.
pub(super) fn kill_ordinary_peer(pid: i32, signal: i32) -> SyscallResult {
    if !(0..=31).contains(&signal) { return SyscallResult::err(errno::EINVAL); }
    let caller = proc::current_pid();
    if pid == caller { return super::signals::raise(pid, signal); }
    let st = state();
    if st.owner.is_some_and(|o| o.pid == pid) {
        return if signal == 0 && super::credentials::may_signal(0) {
            SyscallResult::ok(0)
        } else { SyscallResult::err(errno::EPERM) };
    }
    let caller_parent = proc::parent_pid();
    let Some(at) = st.jobs.iter().position(|j| j.pid == pid && !matches!(j.phase,Phase::Empty)
        && (j.parent_pid == caller || j.parent_pid == caller_parent)) else {
        return SyscallResult::err(errno::ESRCH);
    };
    if !super::credentials::may_signal(slot(at)) { return SyscallResult::err(errno::EPERM); }
    if signal == 0 || matches!(state().jobs[at].phase, Phase::Exited(_)) {
        return SyscallResult::ok(0);
    }
    if !matches!(signal, 9 | 15) { return SyscallResult::err(errno::ENOTSUP); }
    let (ready, default) = if signal == 9 { (true, true) }
        else { super::signals::signal_ordinary_peer(at, signal as u32) };
    if !ready { return SyscallResult::ok(0); } // accepted pending or ignored
    if default {
        unsafe { assert!(space::retire_child(slot(at)), "signalled ordinary peer lost its root") };
        publish_exit(at, status_word::signalled(signal));
    } else {
        let phase = state().jobs[at].phase;
        state().jobs[at].phase = match phase {
            Phase::Sleeping(mut ctx, _) => {
                ctx.frame.set_x0(14); // KERN_ABORTED
                Phase::Runnable(ctx)
            }
            Phase::Pipe(mut ctx, _) | Phase::Waiting(mut ctx, _) => {
                let result = SyscallResult::err(errno::EINTR);
                log_wait(&ctx.frame, result);
                apply_result(&mut ctx.frame, result);
                Phase::Runnable(ctx)
            }
            _ => phase,
        };
    }
    SyscallResult::ok(0)
}

pub(super) fn ordinary_group() -> Option<i32> {
    let st = state();
    let owner = st.owner.filter(|o| o.ordinary)?;
    Some(st.active.map_or(owner.pid, |i| st.jobs[i].pgid))
}
pub(super) fn ordinary_session() -> Option<i32> {
    state().owner.filter(|o| o.ordinary).map(|o| o.pid)
}
pub(super) fn ordinary_group_exists(group: i32) -> bool {
    let st = state();
    st.owner.is_some_and(|o| o.ordinary && (o.pid == group
        || st.jobs.iter().any(|j| live_job(j) && j.pgid == group)))
}

/// Input from the controlling serial device, not a user-supplied PID.
pub(super) fn interrupt_foreground(sid: i32, group: i32) -> bool {
    if ordinary_session() != Some(sid) { return false; }
    let caller = state().active;
    let mut interrupt_read = false;
    if sid == group {
        if caller.is_none() { interrupt_read = super::signals::terminal_interrupt(); }
        else { super::signals::terminal_interrupt_owner(); }
    }
    for at in 0..CHILDREN {
        let j = state().jobs[at];
        if j.pgid != group || !live_job(&j) { continue; }
        let (ready, terminates) = super::signals::terminal_interrupt_child(at);
        if caller == Some(at) {
            interrupt_read = ready;
        } else if terminates {
            unsafe { assert!(space::retire_child(slot(at)), "foreground child address space lost"); }
            publish_exit(at, status_word::signalled(2));
        }
    }
    interrupt_read
}

pub(super) fn set_ordinary_group(pid: i32, group: i32) -> Result<(), i32> {
    let st = state();
    let root = st.owner.filter(|o| o.ordinary).ok_or(errno::ENOTSUP)?.pid;
    let current = st.active.map_or(root, |i| st.jobs[i].pid);
    let pid = if pid == 0 { current } else { pid };
    if group < 0 { return Err(errno::EINVAL); }
    if pid == root { return Err(if current == root { errno::EPERM } else { errno::ESRCH }); }
    let at = st.jobs.iter().position(|j| j.pid == pid && live_job(j)
                                     && (pid == current || j.parent_pid == current))
        .ok_or(errno::ESRCH)?;
    if current != pid && st.jobs[at].execed { return Err(errno::EACCES); }
    let group = if group == 0 { pid } else { group };
    if group != root && group != pid
        && !st.jobs.iter().any(|j| live_job(j) && j.pgid == group)
    { return Err(errno::EPERM); }
    st.jobs[at].pgid = group;
    Ok(())
}

/// The ordinary supervisor may send unmaskable SIGKILL to its own group
/// members. Signal zero checks live membership without mutating it.
pub(super) fn kill_ordinary_group(selector: i32, signal: i32) -> SyscallResult {
    let Some(caller_group) = ordinary_group() else { return SyscallResult::err(errno::ENOTSUP); };
    if !(0..=31).contains(&signal) { return SyscallResult::err(errno::EINVAL); }
    if selector == -1 { return SyscallResult::err(errno::ENOTSUP); }
    let Some(group) = (if selector == 0 { Some(caller_group) } else { selector.checked_neg() }) else {
        return SyscallResult::err(errno::ESRCH);
    };
    let st = state();
    let root = st.owner.unwrap().pid;
    let members: [bool; CHILDREN] = core::array::from_fn(|at| {
        let j = &st.jobs[at];
        live_job(j) && j.pgid == group
    });
    if group != root && !members.iter().any(|&hit| hit) { return SyscallResult::err(errno::ESRCH); }
    let hits: [bool; CHILDREN] = core::array::from_fn(|at| {
        members[at] && super::credentials::may_signal(slot(at))
    });
    let hit_owner = group == root && super::credentials::may_signal(0);
    if !hit_owner && !hits.iter().any(|&hit| hit) { return SyscallResult::err(errno::EPERM); }
    if signal == 0 { return SyscallResult::ok(0); }
    if st.active.is_some() || signal != 9 { return SyscallResult::err(errno::ENOTSUP); }
    for (at, hit) in hits.into_iter().enumerate() {
        if !hit { continue; }
        unsafe { assert!(space::retire_child(slot(at)), "group signalled child root lost"); }
        publish_exit(at, status_word::signalled(signal));
    }
    if hit_owner { return super::signals::raise(root, signal); }
    SyscallResult::ok(0)
}
pub(crate) fn has_running_child() -> bool { running_pid().is_some() }

pub(super) fn collected_usage() -> Option<Usage> {
    let st = state();
    if st.owner.is_none() || crate::thread::active() { return None; }
    Some(st.active.map_or(st.collected, |at| st.jobs[at].reaped))
}

/// Read the selected child's CPU totals with elapsed syscall time included.
pub(super) fn running_usage() -> Option<Usage> {
    let st = state();
    let at = st.active?;
    let mut usage = st.jobs[at].usage;
    if let Meter::Kernel { at: tracked, since: Some(start) } = st.meter {
        debug_assert_eq!(at, tracked);
        usage.system = usage.system.saturating_add(cpu::cntpct_el0().saturating_sub(start));
    }
    Some(usage)
}

/// Stopwatch boundaries of the selected child, always called IRQ-masked on
/// lower-EL exceptions. Scheduler work and parked waits are outside both spans.
pub(crate) fn usage_enter_kernel() {
    let st = state();
    let Meter::User { at, start } = st.meter else { return; };
    let now = cpu::cntpct_el0();
    debug_assert_eq!(st.active, Some(at));
    st.jobs[at].usage.user = st.jobs[at].usage.user.saturating_add(now.saturating_sub(start));
    st.meter = Meter::Kernel { at, since: Some(now) };
}

pub(crate) fn usage_leave_kernel() {
    usage_pause_kernel();
    state().meter = Meter::Off;
}

pub(crate) fn usage_resume_user() {
    let st = state();
    st.meter = match st.active {
        Some(at) => Meter::User { at, start: cpu::cntpct_el0() },
        None => Meter::Off,
    };
}

pub(super) fn usage_pause_kernel() {
    let st = state();
    let Meter::Kernel { at, since: Some(start) } = st.meter else { return; };
    let now = cpu::cntpct_el0();
    st.jobs[at].usage.system = st.jobs[at].usage.system.saturating_add(now.saturating_sub(start));
    st.meter = Meter::Kernel { at, since: None };
}

pub(super) fn usage_unpause_kernel() {
    let st = state();
    if let Meter::Kernel { at, since: None } = st.meter {
        st.meter = Meter::Kernel { at, since: Some(cpu::cntpct_el0()) };
    }
}

pub(super) fn record_child_end(word: u32) -> bool {
    if state().active.is_none() { return false; }
    state().end = Some(word);
    true
}

/// Only future timer waits reach the cooperative scheduler. With no live child,
/// preserve the original kernel hardware wait without creating a parent frame.
pub(super) fn park_for_deadline(deadline: u64) -> bool {
    let st = state();
    if st.active.is_some() {
        st.request = Some(Request::ChildSleep(deadline));
        return true;
    }
    if st.jobs.iter().any(|j| matches!(j.phase, Phase::Runnable(_) | Phase::Sleeping(_, _) | Phase::Pipe(_, _) | Phase::Waiting(_, _))) {
        st.request = Some(Request::Parent(Continuation::Clock(deadline)));
        return true;
    }
    false
}

fn has_pipe_peer(pipe: crate::vfs::ParkedPipe, caller: Option<usize>) -> bool {
    (caller.is_some() && pipe.has_peer_in(0))
        || state().jobs.iter().enumerate().any(|(at, job)| {
            Some(at) != caller
                && matches!(job.phase, Phase::Runnable(_) | Phase::Sleeping(_, _) | Phase::Pipe(_, _) | Phase::Waiting(_, _) | Phase::Running)
                && pipe.has_peer_in(slot(at))
        })
}

pub(super) fn park_pipe(pipe: crate::vfs::ParkedPipe, fd: i32, addr: u64, len: u64) -> bool {
    let caller = state().active;
    if !supervising() || crate::thread::active() || !has_pipe_peer(pipe, caller) {
        return false;
    }
    let io = PipeIo { pipe, fd, addr, len };
    state().request = Some(if caller.is_some() { Request::ChildPipe(io) }
        else { Request::Parent(Continuation::Pipe(io)) });
    true
}

fn vacant() -> Result<(usize, i32), i32> {
    let limit = child_capacity();
    let st = state();
    let owner = st.owner.ok_or(errno::ENOTSUP)?;
    // Preserve the owner kind for domains that carry ordinary signal state.
    debug_assert_eq!(owner.ordinary, owner.pid == proc::SELF_PID);
    if st.next_pid == i32::MAX {
        return Err(errno::EAGAIN);
    }
    st.jobs[..limit].iter().position(|j| matches!(j.phase, Phase::Empty))
        .map(|at| (at, st.next_pid)).ok_or(errno::EAGAIN)
}

/// Discard still-owned children before their root owner is torn down.
pub(crate) unsafe fn clear_session() {
    assert!(supervising() && space::current() == 0 && state().active.is_none());
    for at in 0..CHILDREN {
        if matches!(state().jobs[at].phase, Phase::Runnable(_) | Phase::Sleeping(_, _) | Phase::Pipe(_, _) | Phase::Waiting(_, _) | Phase::Running) {
            assert!(space::retire_child(slot(at)), "owned child address space lost");
        }
    }
    let st = state();
    st.owner = None;
    st.jobs = [EMPTY; CHILDREN];
    st.active = None;
    st.parent = None;
    st.next_pid = 2;
    st.cursor = 0;
    st.request = None;
    st.fork_return = None;
    st.exec_return = None;
    st.end = None;
    st.meter = Meter::Off;
    st.collected = Usage::ZERO;
}

fn c_string(addr: u64, out: &mut [u8], too_long: i32) -> Result<usize, i32> {
    for (i, byte) in out.iter_mut().enumerate() {
        let va = addr.checked_add(i as u64).ok_or(errno::EFAULT)?;
        if !uaccess::range_has(va, 1, Access::Read)
            || unsafe { vm::read_user(va, core::slice::from_mut(byte)) } != Some(1)
        {
            return Err(errno::EFAULT);
        }
        if *byte == 0 {
            return Ok(i);
        }
    }
    Err(too_long)
}

struct Vector {
    data: [u8; ARG_BYTES],
    ranges: [(u16, u16); MAX_VECTOR],
    used: usize,
    count: usize,
}

impl Vector {
    fn read(addr: u64, budget: usize) -> Result<Self, i32> {
        debug_assert!(budget <= ARG_BYTES);
        let mut result = Self { data: [0; ARG_BYTES], ranges: [(0, 0); MAX_VECTOR], used: 0, count: 0 };
        if addr == 0 {
            return Err(errno::EFAULT);
        }
        for i in 0..=MAX_VECTOR {
            let index = addr.checked_add(i as u64 * 8).ok_or(errno::EFAULT)?;
            let mut bytes = [0; 8];
            if !uaccess::range_has(index, 8, Access::Read)
                || unsafe { vm::read_user(index, &mut bytes) } != Some(8)
            {
                return Err(errno::EFAULT);
            }
            let text = u64::from_le_bytes(bytes);
            if text == 0 {
                return Ok(result);
            }
            if i == MAX_VECTOR {
                return Err(errno::E2BIG);
            }
            let start = result.used;
            let length = c_string(text, &mut result.data[start..budget], errno::E2BIG)?;
            let end = start + length;
            core::str::from_utf8(&result.data[start..end]).map_err(|_| errno::EINVAL)?;
            result.ranges[i] = (start as u16, end as u16);
            result.used = end + 1;
            result.count += 1;
        }
        unreachable!()
    }

    fn strings(&self) -> [&str; MAX_VECTOR] {
        core::array::from_fn(|i| {
            let (start, end) = self.ranges[i];
            core::str::from_utf8(&self.data[start as usize..end as usize]).unwrap()
        })
    }
}

fn write_word(addr: u64, value: u32) -> bool {
    addr == 0 || (uaccess::range_has(addr, 4, Access::ReadWrite)
        && unsafe { vm::write_user(addr, &value.to_le_bytes()) } == Some(4))
}

fn spawn_one(args: &[u64; 8]) -> Result<(), i32> {
    if !proc::is_system_initialization() || running_pid().is_some() {
        return Err(errno::ENOTSUP);
    }
    let [pid_out, path_addr, descriptor, argv, envp, ..] = *args;
    if descriptor != 0 || crate::thread::active() {
        return Err(errno::ENOTSUP);
    }
    let (at, pid) = vacant()?;
    // Invalid non-null output addresses are outside the portable Darwin
    // subset. Kitsune's narrowed contract rejects them before allocation.
    if pid_out != 0 && !uaccess::range_has(pid_out, 4, Access::ReadWrite) {
        return Err(errno::EFAULT);
    }
    let mut path = [0; crate::vfs::spec::PATH_MAX];
    let name = executable_path(path_addr, &mut path)?;
    let executable = process_image::resolve(name)?;
    let av = Vector::read(argv, ARG_BYTES)?;
    let ev = Vector::read(envp, ARG_BYTES - av.used)?;
    if av.count == 0 {
        return Err(errno::EINVAL);
    }
    let av_text = av.strings();
    let ev_text = ev.strings();
    // Take a kernel-owned copy before changing TTBR0; raw user addresses in
    // args never carry across the switch.
    let initial_frame = unsafe {
        if !space::init_child(slot(at)) {
            return Err(errno::ENOMEM);
        }
        let initial = process_image::prepare(&executable, &av_text[..av.count], &ev_text[..ev.count]);
        if initial.is_err() {
            assert!(space::retire_child(slot(at)), "failed child cleanup lost its root");
        } else {
            assert!(space::switch_to(0), "parent address space lost");
        }
        initial
    }?;
    if !write_word(pid_out, pid as u32) {
        unsafe { assert!(space::retire_child(slot(at)), "failed publication lost child root"); }
        return Err(errno::EFAULT);
    }
    let initial = Context {
        frame: initial_frame, simd: SimdState::zeroed(), read_only_tls: 0, writable_tls: 0,
    };
    let st = state();
    st.next_pid = pid + 1;
    st.jobs[at] = Job { pid, parent_pid: st.owner.unwrap().pid, phase: Phase::Runnable(initial), usage: Usage::ZERO, reaped: Usage::ZERO, pgid: st.owner.unwrap().pid, execed: true };
    super::credentials::inherit(slot(at));
    super::compat_identity::inherit(slot(at));
    Ok(())
}

pub fn spawn(args: &[u64; 8]) -> SyscallResult {
    match spawn_one(args) {
        Ok(()) => SyscallResult::ok(0),
        Err(e) => SyscallResult::err(e),
    }
}

fn executable_path(addr: u64, out: &mut [u8]) -> Result<&str, i32> {
    let count = c_string(addr, out, errno::ENAMETOOLONG)?;
    if count == 0 {
        return Err(errno::ENOENT);
    }
    if out[0] != b'/' {
        return Err(errno::ENOTSUP);
    }
    core::str::from_utf8(&out[..count]).map_err(|_| errno::EINVAL)
}

/// Raw Darwin ARM64 fork: successful trap returns PID in x0 in both images,
/// and x1 differentiates parent (0) and child (1). The libc API is separate.
pub(super) fn fork(_args: &[u64; 8]) -> SyscallResult {
    if !supervising() || (running_pid().is_some() && ordinary_signal_slot().is_none())
        || crate::thread::active() {
        return SyscallResult::err(errno::ENOTSUP);
    }
    if super::signals::in_handler() { return SyscallResult::err(errno::ENOTSUP); }
    let (at, pid) = match vacant() {
        Ok(pair) => pair,
        Err(e) => return SyscallResult::err(e),
    };
    if !unsafe { space::fork_child(slot(at)) } {
        return SyscallResult::err(errno::ENOMEM);
    }
    let st = state();
    st.next_pid += 1;
    st.fork_return = Some((at, pid));
    SyscallResult::ok(pid as u64)
}

fn replace_image(args: &[u64; 8]) -> Result<(), i32> {
    let ordinary_owner = state().owner.is_some_and(|o| o.ordinary)
        && space::current() == 0;
    if (!ordinary_owner && running_pid().is_none()) || crate::thread::active() {
        return Err(errno::ENOTSUP);
    }
    let mut path = [0; crate::vfs::spec::PATH_MAX];
    let name = executable_path(args[0], &mut path)?;
    let (executable, interpreter) = process_image::resolve_exec(name)?;
    let av = Vector::read(args[1], ARG_BYTES)?;
    let ev = Vector::read(args[2], ARG_BYTES - av.used)?;
    if av.count == 0 {
        return Err(errno::EINVAL);
    }
    let original = av.strings();
    let envp = ev.strings();
    let mut expanded = [""; MAX_VECTOR];
    let argv = if let Some((program, option)) = interpreter {
        let prefix = if option.is_some() { 3 } else { 2 };
        let count = av.count - 1 + prefix;
        let retained = av.used - (original[0].len() + 1);
        let added = program.len() + 1 + name.len() + 1
            + option.map_or(0, |text| text.len() + 1);
        if count > MAX_VECTOR || retained + added + ev.used > ARG_BYTES {
            return Err(errno::E2BIG);
        }
        expanded[0] = program;
        if let Some(text) = option { expanded[1] = text; }
        expanded[prefix - 1] = name;
        expanded[prefix..count].copy_from_slice(&original[1..av.count]);
        &expanded[..count]
    } else {
        &original[..av.count]
    };
    let initial = unsafe {
        process_image::replace_managed(&executable, argv, &envp[..ev.count])
    }?;
    crate::vfs::close_on_exec();
    state().exec_return = Some(initial);
    Ok(())
}

pub(super) fn execve(args: &[u64; 8]) -> SyscallResult {
    match replace_image(args) {
        Ok(()) => SyscallResult::ok(0),
        Err(e) => SyscallResult::err(e),
    }
}

/// Single-child signal subset. Zero queries; default TERM/KILL ends the
/// published task and makes a signalled status available to its parent.
pub(super) fn kill(pid: i32, signal: i32) -> SyscallResult {
    if !(0..=31).contains(&signal) {
        return SyscallResult::err(errno::EINVAL);
    }
    if pid <= 0 {
        return SyscallResult::err(errno::ENOTSUP);
    }
    const SIGTERM: i32 = 15;
    const SIGKILL: i32 = 9;
    let owned_termination = signal == SIGTERM || signal == SIGKILL;
    let owner = owner_pid().expect("kill dispatched outside supervisor");
    let caller = proc::current_pid();
    if pid == caller {
        if signal == 0 { return SyscallResult::ok(0); }
        if caller != owner && owned_termination {
            let word = proc::record_signal(signal);
            unsafe { arch::request_user_exit(word as i32) };
            return SyscallResult::ok(0);
        }
        return SyscallResult::err(errno::ENOTSUP);
    }
    if pid == owner {
        return if !super::credentials::may_signal(0) { SyscallResult::err(errno::EPERM) }
            else if signal == 0 { SyscallResult::ok(0) } else { SyscallResult::err(errno::ENOTSUP) };
    }
    let Some(at) = state().jobs.iter().position(|j| j.pid == pid && j.parent_pid == caller) else {
        return SyscallResult::err(errno::ESRCH);
    };
    if !super::credentials::may_signal(slot(at)) { return SyscallResult::err(errno::EPERM); }
    match state().jobs[at].phase {
        Phase::Runnable(_) | Phase::Sleeping(_, _) | Phase::Pipe(_, _) | Phase::Waiting(_, _) => {
            if signal == 0 { return SyscallResult::ok(0); }
            if !owned_termination { return SyscallResult::err(errno::ENOTSUP); }
            unsafe { assert!(space::retire_child(slot(at)), "signalled child root lost"); }
            let word = status_word::signalled(signal);
            publish_exit(at, word);
            crate::println!("[child] pid={} terminated: status={:#06x}", pid, word);
            SyscallResult::ok(0)
        }
        Phase::Exited(_) => SyscallResult::ok(0),
        _ => SyscallResult::err(errno::ESRCH),
    }
}

fn complete_wait(wait: Wait, at: usize, word: u32) -> SyscallResult {
    let job = state().jobs[at];
    if (wait.status != 0 && !uaccess::range_has(wait.status, 4, Access::ReadWrite))
        || (wait.rusage != 0 && !uaccess::range_has(wait.rusage, rusage::SIZE as u64, Access::ReadWrite))
    {
        return SyscallResult::err(errno::EFAULT);
    }
    let mut total = job.usage;
    total.merge(job.reaped);
    let bytes = if wait.rusage == 0 { None } else {
        match total.encode() {
            Some(b) => Some(b),
            None => return SyscallResult::err(errno::ENOTSUP),
        }
    };
    // No process can run or update mappings between preflight and both copies.
    if !write_word(wait.status, word)
        || bytes.is_some_and(|b| unsafe { vm::write_user(wait.rusage, &b) } != Some(b.len()))
    { return SyscallResult::err(errno::EFAULT); }
    let st = state();
    if let Some(parent) = st.active {
        st.jobs[parent].reaped.merge(total);
    } else {
        st.collected.merge(total);
    }
    st.jobs[at] = EMPTY;
    SyscallResult::ok(job.pid as u64)
}

fn completed(wait: Wait, parent: i32) -> Option<(usize, u32)> {
    state().jobs.iter().enumerate().find_map(|(at, job)| match job.phase {
        Phase::Exited(word) if job.parent_pid == parent && wait.matches(job.pid) => Some((at, word)),
        _ => None,
    })
}

fn has_live(wait: Wait, parent: i32) -> bool {
    state().jobs.iter().any(|j| j.parent_pid == parent && live_job(j) && wait.matches(j.pid))
}

/// A wait traverses only direct children of the calling logical process.
pub(super) fn wait4(args: &[u64; 8]) -> SyscallResult {
    let nested = running_pid().is_some();
    if nested && ordinary_signal_slot().is_none() { return SyscallResult::err(errno::ECHILD); }
    if crate::thread::active() { return SyscallResult::err(errno::ENOTSUP); }
    let selector = args[0] as i32;
    let options = args[2] as u32;
    // WUNTRACED/WCONTINUED are filters: this scheduler never stops/continues a
    // child by signal and therefore never manufactures those event statuses.
    if (selector < 1 && selector != -1) || options & !(1 | 2 | 0x10) != 0 {
        return SyscallResult::err(errno::ENOTSUP);
    }
    let wait = Wait { selector, status: args[1], rusage: args[3] };
    let parent = proc::current_pid();
    if let Some((at, word)) = completed(wait, parent) {
        return complete_wait(wait, at, word);
    }
    if !has_live(wait, parent) { return SyscallResult::err(errno::ECHILD); }
    if options & 1 == 0 {
        state().request = Some(if nested { Request::ChildWait(wait) }
                               else { Request::Parent(Continuation::Wait(wait)) });
    }
    SyscallResult::ok(0)
}

fn log_wait(frame: &ArmSavedState64, result: SyscallResult) {
    if let super::Route::Bsd { number, arg_base } = super::route(frame.x16(), frame.x0()) {
        let args = core::array::from_fn(|i| frame.x[arg_base + i]);
        super::trace::record_bsd(number, &args, frame.pc, result.value, result.error, true);
    }
}

fn capture(frame: &ArmSavedState64, simd: &SimdState) -> Context {
    let tls: u64;
    unsafe { core::arch::asm!("mrs {}, tpidr_el0", out(reg) tls, options(nomem, nostack)); }
    Context { frame: *frame, simd: *simd, read_only_tls: cpu::read_tpidrro_el0(), writable_tls: tls }
}

unsafe fn restore(context: Context, frame: &mut ArmSavedState64, simd: &mut SimdState) {
    *frame = context.frame;
    *simd = context.simd;
    cpu::write_tpidrro_el0(context.read_only_tls);
    core::arch::asm!("msr tpidr_el0, {}", in(reg) context.writable_tls, options(nomem, nostack));
}

unsafe fn resume_parent(parent: Parent, result: SyscallResult, frame: &mut ArmSavedState64, simd: &mut SimdState) {
    assert!(space::switch_to(0), "parent address space lost");
    state().parent = None;
    restore(parent.context, frame, simd);
    match parent.continuation {
        Continuation::Wait(_) | Continuation::Pipe(_) | Continuation::Signal => {
            log_wait(frame, result);
            apply_result(frame, result);
        }
        // A Mach result does not change the carry flag.
        Continuation::Clock(_) => frame.set_x0(result.value),
    }
}

unsafe fn schedule(frame: &mut ArmSavedState64, simd: &mut SimdState) {
    loop {
        let parent = state().parent.expect("scheduler must have a parked parent");
        let now = cpu::cntpct_el0();
        let owner_pid = owner_pid().expect("scheduler has no owner");
        match parent.continuation {
            Continuation::Signal => {
                if super::signals::suspend_ready() {
                    resume_parent(parent, SyscallResult::err(errno::EINTR), frame, simd);
                    return;
                }
                if !has_live(Wait { selector: -1, status: 0, rusage: 0 }, owner_pid) {
                    super::signals::cancel_suspend();
                    resume_parent(parent, SyscallResult::err(errno::ENOTSUP), frame, simd);
                    return;
                }
            }
            Continuation::Wait(wait) => {
                if let Some((at, word)) = completed(wait, owner_pid) {
                    assert!(space::switch_to(0), "parent address space lost");
                    let result = complete_wait(wait, at, word);
                    resume_parent(parent, result, frame, simd);
                    return;
                }
                if !has_live(wait, owner_pid) {
                    resume_parent(parent, SyscallResult::err(errno::ECHILD), frame, simd);
                    return;
                }
                if super::signals::child_notice_ready(None) {
                    resume_parent(parent, SyscallResult::err(errno::EINTR), frame, simd);
                    return;
                }
            }
            Continuation::Clock(deadline) if now >= deadline => {
                resume_parent(parent, SyscallResult::ok(0), frame, simd);
                return;
            }
            Continuation::Clock(_) => {}
            Continuation::Pipe(read) => {
                if read.ready() {
                    assert!(space::switch_to(0), "parent address space lost");
                    let result = read.finish();
                    resume_parent(parent, result, frame, simd);
                    return;
                }
                if super::signals::child_notice_ready(None) {
                    resume_parent(parent, SyscallResult::err(errno::EINTR), frame, simd);
                    return;
                }
                if !has_pipe_peer(read.pipe, None) {
                    resume_parent(parent, SyscallResult::err(errno::ENOTSUP), frame, simd);
                    return;
                }
            }
        }

        let mut earliest = match parent.continuation {
            Continuation::Clock(deadline) => Some(deadline),
            Continuation::Wait(_) | Continuation::Pipe(_) | Continuation::Signal => None,
        };
        for at in 0..CHILDREN {
            if let Phase::Sleeping(context, deadline) = state().jobs[at].phase {
                if now >= deadline {
                    state().jobs[at].phase = Phase::Runnable(context);
                } else {
                    earliest = Some(earliest.map_or(deadline, |old| old.min(deadline)));
                }
            }
        }

        for offset in 0..CHILDREN {
            let at = (state().cursor + offset) % CHILDREN;
            if let Phase::Waiting(context, wait) = state().jobs[at].phase {
                let pid = state().jobs[at].pid;
                let complete = completed(wait, pid);
                let error = if !has_live(wait, pid) { errno::ECHILD }
                    else if super::signals::child_notice_ready(Some(at)) { errno::EINTR }
                    else { 0 };
                if complete.is_some() || error != 0 {
                    assert!(space::switch_to(slot(at)), "waiter's address space lost");
                    restore(context, frame, simd);
                    {
                        let st = state();
                        st.active = Some(at);
                        st.jobs[at].phase = Phase::Running;
                        st.cursor = (at + 1) % CHILDREN;
                    }
                    let result = match complete {
                        Some((zombie, word)) => complete_wait(wait, zombie, word),
                        None => SyscallResult::err(error),
                    };
                    log_wait(frame, result);
                    apply_result(frame, result);
                    return;
                }
                continue;
            }
            let (context, operation) = match state().jobs[at].phase {
                Phase::Runnable(context) => (context, None),
                Phase::Pipe(context, io) if io.ready() => (context, Some((io, true))),
                Phase::Pipe(context, io) if !has_pipe_peer(io.pipe, Some(at)) => (context, Some((io, false))),
                _ => continue,
            };
            assert!(space::switch_to(slot(at)), "runnable child address space lost");
            restore(context, frame, simd);
            if let Some((io, ready)) = operation {
                let start = cpu::cntpct_el0();
                let result = if ready { io.finish() } else { SyscallResult::err(errno::ENOTSUP) };
                let child = &mut state().jobs[at];
                child.usage.system = child.usage.system.saturating_add(cpu::cntpct_el0().saturating_sub(start));
                log_wait(frame, result);
                apply_result(frame, result);
            }
            let st = state();
            st.active = Some(at);
            st.jobs[at].phase = Phase::Running;
            st.cursor = (at + 1) % CHILDREN;
            return;
        }
        let ordinary = ordinary_session().is_some();
        let waited = earliest.is_some_and(|deadline| {
            if ordinary { crate::drivers::virt_irq::wait_until_or_uart(deadline) }
            else { crate::drivers::virt_irq::wait_until(deadline) }
        });
        if waited && ordinary {
            crate::drivers::uart::defer_rx(super::tty::deferred_interrupt_byte);
        }
        if !waited {
            if matches!(parent.continuation, Continuation::Signal) { super::signals::cancel_suspend(); }
            let result = match parent.continuation {
                Continuation::Clock(_) => SyscallResult::ok(crate::ipc::KERN_FAILURE as u64),
                Continuation::Wait(_) | Continuation::Pipe(_) | Continuation::Signal => {
                    let blocked = state().jobs.iter().any(|j| matches!(j.phase, Phase::Pipe(_, _)));
                    SyscallResult::err(if blocked { errno::ENOTSUP } else { errno::EIO })
                }
            };
            resume_parent(parent, result, frame, simd);
            return;
        }
    }
}

/// Switch only after a real lower-EL trap has finished dispatching. IRQs do
/// not modify process tables; timer events only make a deadline observable.
pub(crate) unsafe fn on_exception_return(frame: &mut ArmSavedState64, simd: &mut SimdState) {
    if arch::exit_requested() {
        if let Some(at) = state().active {
            let pid = state().jobs[at].pid;
            let word = state().end.take().unwrap_or_else(|| status_word::signalled(crate::ipc::SIGSEGV as i32));
            assert!(space::retire_child(slot(at)), "finished child address space lost");
            arch::clear_exit_request();
            state().active = None;
            publish_exit(at, word);
            crate::println!("[child] pid={} completed status={:#06x}", pid, word);
            schedule(frame, simd);
        }
        return;
    }
    if let Some(initial) = state().exec_return.take() {
        let st = state();
        if let Some(at) = st.active { st.jobs[at].execed = true; }
        super::signals::exec_process();
        restore(Context { frame: initial, simd: SimdState::zeroed(), read_only_tls: 0, writable_tls: 0 }, frame, simd);
        // Close-on-exec can make the parked owner ready. Preserve the new
        // current process entry frame if we hand control back immediately.
    }
    if let Some((at, pid)) = state().fork_return.take() {
        super::signals::fork_child(at);
        frame.x[1] = 0;
        let mut initial = capture(frame, simd);
        initial.frame.x[0] = pid as u64;
        initial.frame.x[1] = 1;
        let parent_pid = proc::current_pid();
        let pgid = ordinary_group().unwrap_or_else(|| owner_pid().unwrap());
        state().jobs[at] = Job { pid, parent_pid, phase: Phase::Runnable(initial), usage: Usage::ZERO,
                                reaped: Usage::ZERO, pgid, execed: false };
        super::credentials::inherit(slot(at));
        super::compat_identity::inherit(slot(at));
        return;
    }
    match state().request.take() {
        Some(Request::Parent(continuation)) => {
            state().parent = Some(Parent { context: capture(frame, simd), continuation });
        }
        Some(Request::ChildSleep(deadline)) => {
            let at = state().active.take().expect("parked child must be active");
            state().jobs[at].phase = Phase::Sleeping(capture(frame, simd), deadline);
        }
        Some(Request::ChildPipe(io)) => {
            let at = state().active.take().expect("parked child must be active");
            state().jobs[at].phase = Phase::Pipe(capture(frame, simd), io);
        }
        Some(Request::ChildWait(wait)) => {
            let at = state().active.take().expect("waiting child must be active");
            state().jobs[at].phase = Phase::Waiting(capture(frame, simd), wait);
        }
        None => {
            let Some(Parent { continuation: Continuation::Pipe(read), .. }) = state().parent else { return; };
            if !read.ready() && has_pipe_peer(read.pipe, None) { return; }
            let at = state().active.take().expect("pipe waiter must have an active child");
            state().jobs[at].phase = Phase::Runnable(capture(frame, simd));
        }
    }
    schedule(frame, simd);
}

/// Until IDs, descriptor inheritance and Mach namespaces are fully modeled,
/// no child operation may reach a global task object of another process.
pub(super) fn allows_bsd(number: u32) -> bool {
    if cfg!(feature="experimental-tmpfs") && matches!(number,10|15|60|124|128|138|139|153|200|201|338..=340|398|399|414|463|469|470) {
        return true;
    }
    if matches!(number, 116 | 500) || crate::drivers::virtio_net::udp::allows(number)
        || crate::drivers::virtio_net::tcp::allows(number)
        || number == 274 && crate::drivers::virtio_net::admin::enabled()
    {
        return true;
    }
    if ordinary_signal_slot().is_some() && matches!(number, 2 | 46 | 48 | 52 | 81 | 82 | 117 | 184 | 274) {
        return true;
    }
    matches!(number, 1 | 3..=7 | 12 | 13 | 20 | 23..=25 | 33 | 37 | 39 | 41 | 42 | 43 | 47 | 54 | 58 | 59 | 73 | 74 | 90 | 92 | 116 | 181..=183 | 188..=190 | super::limits::GETRLIMIT | 196 | 197 | 199 | 202 | 230 | 400 | 466)
}
