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

const MAX_VECTOR: usize = 8;
const MAX_ARG: usize = 128;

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
}
impl Wait {
    fn matches(self, pid: i32) -> bool { self.selector == -1 || self.selector == pid }
}

#[derive(Clone, Copy)]
enum Phase {
    Empty,
    Runnable(Context),
    Sleeping(Context, u64),
    Running,
    Exited(u32),
}

#[derive(Clone, Copy)]
struct Job { pid: i32, phase: Phase }
const EMPTY: Job = Job { pid: 0, phase: Phase::Empty };
const CHILDREN: usize = space::LAST_CHILD - space::FIRST_CHILD + 1;
fn slot(index: usize) -> usize { index + space::FIRST_CHILD }

#[derive(Clone, Copy)]
enum Continuation {
    Wait(Wait),
    Clock(u64),
    PipeRead(PipeRead),
}

#[derive(Clone, Copy)]
struct PipeRead { pipe: crate::vfs::ParkedPipeRead, fd: i32, addr: u64, len: u64 }

#[derive(Clone, Copy)]
struct Parent {
    context: Context,
    continuation: Continuation,
}

#[derive(Clone, Copy)]
enum Request {
    Parent(Continuation),
    ChildSleep(u64),
}

struct State {
    jobs: [Job; CHILDREN],
    active: Option<usize>,
    parent: Option<Parent>,
    next_pid: i32,
    cursor: usize,
    request: Option<Request>,
    fork_return: Option<(usize, i32)>,
    exec_return: Option<ArmSavedState64>,
    end: Option<u32>,
}

static mut STATE: State = State {
    jobs: [EMPTY; CHILDREN],
    active: None,
    parent: None,
    next_pid: 2,
    cursor: 0,
    request: None,
    fork_return: None,
    exec_return: None,
    end: None,
};

// Single boot CPU. IRQs can acknowledge the timer while we sleep but cannot
// call this module or mutate these fields.
fn state() -> &'static mut State {
    unsafe { &mut *core::ptr::addr_of_mut!(STATE) }
}

pub(super) fn deferred_wait() -> bool {
    matches!(state().request, Some(Request::Parent(Continuation::Wait(_) | Continuation::PipeRead(_))))
}

pub(super) fn running_pid() -> Option<i32> {
    let st = state();
    st.active.map(|at| st.jobs[at].pid)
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
    if st.jobs.iter().any(|j| matches!(j.phase, Phase::Runnable(_) | Phase::Sleeping(_, _))) {
        st.request = Some(Request::Parent(Continuation::Clock(deadline)));
        return true;
    }
    false
}

fn has_pipe_writer(pipe: crate::vfs::ParkedPipeRead) -> bool {
    state().jobs.iter().enumerate().any(|(i, job)| {
        matches!(job.phase, Phase::Runnable(_) | Phase::Sleeping(_, _) | Phase::Running)
            && pipe.has_writer_in(slot(i))
    })
}

pub(super) fn park_pipe_read(pipe: crate::vfs::ParkedPipeRead, fd: i32, addr: u64, len: u64) -> bool {
    if !proc::is_system_initialization() || state().active.is_some() || crate::thread::active()
        || !has_pipe_writer(pipe)
    {
        return false;
    }
    state().request = Some(Request::Parent(Continuation::PipeRead(PipeRead { pipe, fd, addr, len })));
    true
}

fn vacant() -> Result<(usize, i32), i32> {
    let st = state();
    if st.next_pid == i32::MAX { return Err(errno::EAGAIN); }
    st.jobs.iter().position(|j| matches!(j.phase, Phase::Empty))
        .map(|at| (at, st.next_pid)).ok_or(errno::EAGAIN)
}

/// Discard a still-owned job when PID 1 itself returns to the kernel.
pub(crate) unsafe fn clear_session() {
    for at in 0..CHILDREN {
        if matches!(state().jobs[at].phase, Phase::Runnable(_) | Phase::Sleeping(_, _) | Phase::Running) {
            assert!(space::retire_child(slot(at)), "owned child address space lost");
        }
    }
    let st = state();
    st.jobs = [EMPTY; CHILDREN];
    st.active = None;
    st.parent = None;
    st.next_pid = 2;
    st.cursor = 0;
    st.request = None;
    st.fork_return = None;
    st.exec_return = None;
    st.end = None;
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
    data: [[u8; MAX_ARG]; MAX_VECTOR],
    lengths: [usize; MAX_VECTOR],
    count: usize,
}

impl Vector {
    fn read(addr: u64) -> Result<Self, i32> {
        let mut result = Self { data: [[0; MAX_ARG]; MAX_VECTOR], lengths: [0; MAX_VECTOR], count: 0 };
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
            result.lengths[i] = c_string(text, &mut result.data[i], errno::E2BIG)?;
            core::str::from_utf8(&result.data[i][..result.lengths[i]])
                .map_err(|_| errno::EINVAL)?;
            result.count += 1;
        }
        unreachable!()
    }

    fn strings(&self) -> [&str; MAX_VECTOR] {
        core::array::from_fn(|i| core::str::from_utf8(&self.data[i][..self.lengths[i]]).unwrap())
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
    let av = Vector::read(argv)?;
    let ev = Vector::read(envp)?;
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
    st.jobs[at] = Job { pid, phase: Phase::Runnable(initial) };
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
    if !proc::is_system_initialization() || running_pid().is_some() || crate::thread::active() {
        return SyscallResult::err(errno::ENOTSUP);
    }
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
    if running_pid().is_none() || crate::thread::active() {
        return Err(errno::ENOTSUP);
    }
    let mut path = [0; crate::vfs::spec::PATH_MAX];
    let name = executable_path(args[0], &mut path)?;
    let executable = process_image::resolve(name)?;
    let av = Vector::read(args[1])?;
    let ev = Vector::read(args[2])?;
    if av.count == 0 {
        return Err(errno::EINVAL);
    }
    let initial = unsafe {
        process_image::replace_child(&executable, &av.strings()[..av.count], &ev.strings()[..ev.count])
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
    if let Some(running) = running_pid() {
        if pid == 1 && signal == 0 {
            return SyscallResult::ok(0);
        }
        if pid != running {
            return SyscallResult::err(if pid == 1 { errno::ENOTSUP } else { errno::ESRCH });
        }
        if signal == 0 {
            return SyscallResult::ok(0);
        }
        if owned_termination {
            let word = proc::record_signal(signal);
            unsafe { arch::request_user_exit(word as i32) };
            return SyscallResult::ok(0);
        }
        return SyscallResult::err(errno::ENOTSUP);
    }
    if pid == 1 {
        return if signal == 0 { SyscallResult::ok(0) } else { SyscallResult::err(errno::ENOTSUP) };
    }
    let Some(at) = state().jobs.iter().position(|j| j.pid == pid) else {
        return SyscallResult::err(errno::ESRCH);
    };
    match state().jobs[at].phase {
        Phase::Runnable(_) | Phase::Sleeping(_, _) => {
            if signal == 0 { return SyscallResult::ok(0); }
            if !owned_termination { return SyscallResult::err(errno::ENOTSUP); }
            unsafe { assert!(space::retire_child(slot(at)), "signalled child root lost"); }
            let word = status_word::signalled(signal);
            state().jobs[at].phase = Phase::Exited(word);
            crate::println!("[child] pid={} terminated: status={:#06x}", pid, word);
            SyscallResult::ok(0)
        }
        Phase::Exited(_) => SyscallResult::ok(0),
        _ => SyscallResult::err(errno::ESRCH),
    }
}

fn complete_wait(status: u64, at: usize, word: u32) -> SyscallResult {
    if !write_word(status, word) {
        return SyscallResult::err(errno::EFAULT);
    }
    let st = state();
    let pid = st.jobs[at].pid;
    st.jobs[at] = EMPTY;
    SyscallResult::ok(pid as u64)
}

fn completed(wait: Wait) -> Option<(usize, u32)> {
    state().jobs.iter().enumerate().find_map(|(at, job)| match job.phase {
        Phase::Exited(word) if wait.matches(job.pid) => Some((at, word)),
        _ => None,
    })
}

fn has_live(wait: Wait) -> bool {
    state().jobs.iter().any(|job| matches!(job.phase, Phase::Runnable(_) | Phase::Sleeping(_, _) | Phase::Running) && wait.matches(job.pid))
}

/// POSIX no-hang and exact ownership for the initial PID 1 process.
pub(super) fn wait4(args: &[u64; 8]) -> SyscallResult {
    if running_pid().is_some() { return SyscallResult::err(errno::ECHILD); }
    if crate::thread::active() { return SyscallResult::err(errno::ENOTSUP); }
    let selector = args[0] as i32;
    let options = args[2] as u32;
    if (selector < 1 && selector != -1) || options & !1 != 0 || args[3] != 0 {
        return SyscallResult::err(errno::ENOTSUP);
    }
    let wait = Wait { selector, status: args[1] };
    if let Some((at, word)) = completed(wait) {
        return complete_wait(wait.status, at, word);
    }
    if !has_live(wait) { return SyscallResult::err(errno::ECHILD); }
    if options & 1 == 0 {
        state().request = Some(Request::Parent(Continuation::Wait(wait)));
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
        Continuation::Wait(_) | Continuation::PipeRead(_) => {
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
        match parent.continuation {
            Continuation::Wait(wait) => {
                if let Some((at, word)) = completed(wait) {
                    assert!(space::switch_to(0), "parent address space lost");
                    let result = complete_wait(wait.status, at, word);
                    resume_parent(parent, result, frame, simd);
                    return;
                }
                if !has_live(wait) {
                    resume_parent(parent, SyscallResult::err(errno::ECHILD), frame, simd);
                    return;
                }
            }
            Continuation::Clock(deadline) if now >= deadline => {
                resume_parent(parent, SyscallResult::ok(0), frame, simd);
                return;
            }
            Continuation::Clock(_) => {}
            Continuation::PipeRead(read) => {
                if read.pipe.ready() {
                    assert!(space::switch_to(0), "parent address space lost");
                    let result = crate::vfs::ops::read_file(read.fd, read.addr, read.len);
                    resume_parent(parent, result, frame, simd);
                    return;
                }
                if !has_pipe_writer(read.pipe) {
                    resume_parent(parent, SyscallResult::err(errno::ENOTSUP), frame, simd);
                    return;
                }
            }
        }

        let mut earliest = match parent.continuation {
            Continuation::Clock(deadline) => Some(deadline),
            Continuation::Wait(_) | Continuation::PipeRead(_) => None,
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
            if let Phase::Runnable(context) = state().jobs[at].phase {
                assert!(space::switch_to(slot(at)), "runnable child address space lost");
                let st = state();
                st.active = Some(at);
                st.jobs[at].phase = Phase::Running;
                st.cursor = (at + 1) % CHILDREN;
                restore(context, frame, simd);
                return;
            }
        }
        if !earliest.is_some_and(crate::drivers::virt_irq::wait_until) {
            let result = match parent.continuation {
                Continuation::Clock(_) => SyscallResult::ok(crate::ipc::KERN_FAILURE as u64),
                Continuation::Wait(_) | Continuation::PipeRead(_) => SyscallResult::err(errno::EIO),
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
            let st = state();
            st.active = None;
            st.jobs[at].phase = Phase::Exited(word);
            crate::println!("[child] pid={} completed status={:#06x}", pid, word);
            schedule(frame, simd);
        }
        return;
    }
    if let Some(initial) = state().exec_return.take() {
        restore(Context { frame: initial, simd: SimdState::zeroed(), read_only_tls: 0, writable_tls: 0 }, frame, simd);
        return;
    }
    if let Some((at, pid)) = state().fork_return.take() {
        frame.x[1] = 0;
        let mut initial = capture(frame, simd);
        initial.frame.x[0] = pid as u64;
        initial.frame.x[1] = 1;
        state().jobs[at] = Job { pid, phase: Phase::Runnable(initial) };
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
        None => {
            let Some(Parent { continuation: Continuation::PipeRead(read), .. }) = state().parent else { return; };
            if !read.pipe.ready() && has_pipe_writer(read.pipe) { return; }
            let at = state().active.take().expect("pipe waiter must have an active child");
            state().jobs[at].phase = Phase::Runnable(capture(frame, simd));
        }
    }
    schedule(frame, simd);
}

/// Until IDs, descriptor inheritance and Mach namespaces are fully modeled,
/// no child operation may reach a global task object of another process.
pub(super) fn allows_bsd(number: u32) -> bool {
    matches!(number, 1 | 3..=7 | 12 | 13 | 20 | 24 | 25 | 37 | 39 | 41 | 42 | 43 | 47 | 54 | 58 | 59 | 73 | 74 | 90 | 92 | 188..=190 | super::limits::GETRLIMIT | 196 | 197 | 199 | 202 | 400)
}
