//! First Darwin-shaped child lifecycle: one child of PID 1 at a time.
//! Input: specs/56_darwin_child_lifecycle.jsonl. Licence: MIT OR Apache-2.0.
//!
//! The pending image owns an independent TTBR0 root. A blocking wait swaps the
//! full saved CPU state at the ordinary EL0 exception-return boundary. There
//! is no second kernel continuation, no preemption and no shared userspace
//! memory. Completion restores the original saved trap and completes its wait.

use crate::abi::{constants::MH_EXECUTE, contract::status_word, errno};
use crate::arch::{self, cpu, saved_state::SimdState, ArmSavedState64};
use crate::exec::{self, space, MAIN_BASE};
use crate::macho::{fat, MachOImage};
use crate::mm::{commpage, uaccess::{self, Access}, vm};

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
    status: u64,
}

#[derive(Clone, Copy)]
enum Phase {
    Empty,
    Runnable { pid: i32, initial: ArmSavedState64 },
    Running { pid: i32, parent: Context, wait: Wait },
    Exited { pid: i32, word: u32 },
}

struct State {
    phase: Phase,
    next_pid: i32,
    requested_wait: Option<Wait>,
    end: Option<u32>,
}

static mut STATE: State = State {
    phase: Phase::Empty,
    next_pid: 2,
    requested_wait: None,
    end: None,
};

// Called only on the boot CPU, with exceptions masked except inside the timer
// waiter. No Rust reference to STATE is retained while entering that waiter.
fn state() -> &'static mut State {
    unsafe { &mut *core::ptr::addr_of_mut!(STATE) }
}

pub(super) fn deferred_wait() -> bool {
    state().requested_wait.is_some()
}

pub(super) fn running_pid() -> Option<i32> {
    match state().phase {
        Phase::Running { pid, .. } => Some(pid),
        _ => None,
    }
}

/// Record completion without overwriting the ordinary diagnostic slot.
pub(super) fn record_child_end(word: u32) -> bool {
    if running_pid().is_none() {
        return false;
    }
    state().end = Some(word);
    true
}

/// Boot init only runs one process instance; discard any pending child when
/// the entire session ends without waiting for it.
pub(crate) unsafe fn clear_session() {
    if !matches!(state().phase, Phase::Empty | Phase::Exited { .. }) {
        assert!(space::retire_second(), "owned child address space lost");
    }
    let st = state();
    st.phase = Phase::Empty;
    st.next_pid = 2;
    st.requested_wait = None;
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
    if !matches!(state().phase, Phase::Empty) || state().next_pid == i32::MAX {
        return Err(errno::EAGAIN);
    }
    // Invalid non-null output addresses are outside the portable Darwin
    // subset. Kitsune's narrowed contract rejects them before allocation.
    if pid_out != 0 && !uaccess::range_has(pid_out, 4, Access::ReadWrite) {
        return Err(errno::EFAULT);
    }
    let mut path = [0; crate::vfs::spec::PATH_MAX];
    let count = c_string(path_addr, &mut path, errno::ENAMETOOLONG)?;
    if count == 0 {
        return Err(errno::ENOENT);
    }
    if path[0] != b'/' {
        return Err(errno::ENOTSUP);
    }
    let obj = crate::vfs::resolve(&path[..count], true)?;
    if obj.kind != crate::vfs::Kind::File {
        return Err(errno::EACCES);
    }
    // This checkpoint admits staged static images, not execution from KBLKFS1
    // or an installed Apple loader. A directory must not become ENOENT.
    let image = crate::vfs::tree::data(obj.loc).ok_or(errno::ENOTSUP)?;
    let selected = fat::select_arm64_image(image).map_err(|_| errno::ENOEXEC)?;
    let macho = MachOImage::parse(selected.bytes).map_err(|_| errno::ENOEXEC)?;
    if macho.header.filetype != MH_EXECUTE {
        return Err(errno::ENOEXEC);
    }
    if macho.dylinker().is_some() || macho.chained_fixups().is_some() {
        return Err(errno::ENOTSUP);
    }

    // Take a kernel-owned copy before changing TTBR0; raw user addresses in
    // args never carry across the switch.
    let av = Vector::read(argv)?;
    let ev = Vector::read(envp)?;
    if av.count == 0 {
        return Err(errno::EINVAL);
    }
    let av_text = av.strings();
    let ev_text = ev.strings();
    let loaded = unsafe {
        if !space::init_second() {
            return Err(errno::ENOMEM);
        }
        let loaded = exec::load_at(selected.bytes, &av_text[..av.count], &ev_text[..ev.count], Some(MAIN_BASE))
            .and_then(|image| {
                let (_, ap, execute_never) = crate::mm::paging::user_page_bits(image.entry)
                    .ok_or(exec::LoadError::BadAddr)?;
                if execute_never || !matches!(ap, 1 | 3) {
                    return Err(exec::LoadError::BadAddr);
                }
                commpage::install().ok_or(exec::LoadError::OutOfMemory)?;
                Ok(image)
            });
        if loaded.is_err() {
            assert!(space::retire_second(), "failed child cleanup lost its root");
        } else {
            assert!(space::switch_to(0), "parent address space lost");
        }
        loaded
    }.map_err(|e| match e {
        exec::LoadError::OutOfMemory => errno::ENOMEM,
        _ => errno::ENOEXEC,
    })?;
    let pid = state().next_pid;
    if !write_word(pid_out, pid as u32) {
        unsafe { assert!(space::retire_second(), "failed publication lost child root"); }
        return Err(errno::EFAULT);
    }
    let mut initial = ArmSavedState64::zeroed();
    initial.pc = loaded.entry;
    initial.sp = loaded.user_sp;
    initial.x[0] = loaded.argc;
    initial.x[1] = loaded.argv;
    initial.x[2] = loaded.envp;
    let st = state();
    st.next_pid = pid + 1;
    st.phase = Phase::Runnable { pid, initial };
    Ok(())
}

pub fn spawn(args: &[u64; 8]) -> SyscallResult {
    match spawn_one(args) {
        Ok(()) => SyscallResult::ok(0),
        Err(e) => SyscallResult::err(e),
    }
}

fn complete_wait(status: u64, pid: i32, word: u32) -> SyscallResult {
    if !write_word(status, word) {
        return SyscallResult::err(errno::EFAULT);
    }
    state().phase = Phase::Empty;
    SyscallResult::ok(pid as u64)
}

/// POSIX no-hang and exact ownership for the initial PID 1 process.
pub(super) fn wait4(args: &[u64; 8]) -> SyscallResult {
    if running_pid().is_some() {
        return SyscallResult::err(errno::ECHILD);
    }
    if crate::thread::active() {
        return SyscallResult::err(errno::ENOTSUP);
    }
    let selector = args[0] as i32;
    let options = args[2] as u32;
    if (selector < 1 && selector != -1) || options & !1 != 0 || args[3] != 0 {
        return SyscallResult::err(errno::ENOTSUP);
    }
    let matches = |pid| selector == -1 || selector == pid;
    match state().phase {
        Phase::Runnable { pid, .. } if matches(pid) => {
            if options & 1 == 0 {
                state().requested_wait = Some(Wait { status: args[1] });
            }
            SyscallResult::ok(0)
        }
        Phase::Exited { pid, word } if matches(pid) => complete_wait(args[1], pid, word),
        _ => SyscallResult::err(errno::ECHILD),
    }
}

fn log_wait(frame: &ArmSavedState64, result: SyscallResult) {
    if let super::Route::Bsd { number, arg_base } = super::route(frame.x16(), frame.x0()) {
        let args = core::array::from_fn(|i| frame.x[arg_base + i]);
        super::trace::record_bsd(number, &args, frame.pc, result.value, result.error, true);
    }
}

/// Switch only after a real lower-EL trap has finished dispatching. IRQs have
/// a different return path and cannot interrupt the switching transaction.
pub(crate) unsafe fn on_exception_return(frame: &mut ArmSavedState64, simd: &mut SimdState) {
    if arch::exit_requested() {
        if let Phase::Running { pid, parent, wait } = state().phase {
            // Generic child user faults are signalled. A normal exit handler
            // has already recorded the Darwin-format wait status word.
            let word = state().end.take().unwrap_or_else(|| status_word::signalled(crate::ipc::SIGSEGV as i32));
            assert!(space::retire_second(), "finished child address space lost");
            arch::clear_exit_request();
            state().phase = Phase::Exited { pid, word };
            *frame = parent.frame;
            *simd = parent.simd;
            cpu::write_tpidrro_el0(parent.read_only_tls);
            core::arch::asm!("msr tpidr_el0, {}", in(reg) parent.writable_tls, options(nomem, nostack));
            let result = complete_wait(wait.status, pid, word);
            log_wait(frame, result);
            apply_result(frame, result);
            crate::println!("[child] pid={} completed status={:#06x} wait={}", pid, word, result.value);
        }
        return;
    }
    if let Some(wait) = state().requested_wait.take() {
        let Phase::Runnable { pid, initial } = state().phase else {
            let res = SyscallResult::err(errno::ECHILD);
            log_wait(frame, res);
            apply_result(frame, res);
            return;
        };
        let tls: u64;
        core::arch::asm!("mrs {}, tpidr_el0", out(reg) tls, options(nomem, nostack));
        let parent = Context { frame: *frame, simd: *simd, read_only_tls: cpu::read_tpidrro_el0(), writable_tls: tls };
        assert!(space::switch_to(1), "runnable child address space lost");
        state().phase = Phase::Running { pid, parent, wait };
        *frame = initial;
        *simd = SimdState::zeroed();
        cpu::write_tpidrro_el0(0);
        core::arch::asm!("msr tpidr_el0, xzr", options(nomem, nostack));
        crate::println!("[child] entering pid={} ppid=1 on own address space", pid);
    }
}

/// Until IDs, descriptor inheritance and Mach namespaces are fully modeled,
/// no child operation may reach a global task object of another process.
pub(super) fn allows_bsd(number: u32) -> bool {
    matches!(number, 1 | 3..=7 | 20 | 24 | 25 | 39 | 43 | 47 | 58 | 188..=190 | 196 | 199 | 400)
}
