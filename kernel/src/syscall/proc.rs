//! The end of a process and the status word a parent reads.
//!
//! Three records of `specs/30_report_and_exit.jsonl` decide this module:
//!
//!   * `syscall_contract/exit` — the low 8 bits of the argument become the exit
//!     code, the rest is discarded, and the call does not return;
//!   * `exit_status_encoding/wait_status_word` — the word is 32 bits, the
//!     terminating signal sits in the low seven bits, bit 7 is the core-file
//!     hint and the exit code is one byte at bit 8. An ordinary end therefore has
//!     zeros in the low seven bits;
//!   * `abnormal_termination/signal_path` — an abnormal end is signalled, not
//!     exited: the signal number is in the low seven bits and the exit-code field
//!     is 0.
//!
//! The encoding itself, the masks and the shift are generated into
//! `abi::contract::status_word` from those records; this module only keeps the
//! state a parent can observe and the calls that produce it.
//!
//! This kernel runs one process at a time and has no signal facility, so the
//! parts of the records that need one are stated where they are decided:
//!
//! | record | here |
//! |---|---|
//! | `exit.requirements.single_status` | there is one thread, so the first (and only) status stands |
//! | `signal_path` "returns 0 while the signal is caught or blocked" | cannot hold: no handler can be installed, so the abort signal always ends the caller |
//! | `signal_path.requirements.degradation` | the abort-with-reason call ends the caller through the abort signal instead of answering 78 |
//! | `no_console` | decided in `syscall::bsd::h_write`, not here |
//!
//! Licence: MIT OR Apache-2.0.

use core::sync::atomic::{AtomicBool, Ordering};

use crate::abi::contract::{process_identity, signals, status_word};

/// Deterministic identifier retained for ordinary launches and fixtures.
pub use process_identity::ORDINARY_PID as SELF_PID;

// The current kernel runs just one task at a time. Scope the additional role
// to the explicit system-init image, not to every boot payload or its threads.
static SYSTEM_INITIALIZATION: AtomicBool = AtomicBool::new(false);

pub fn is_system_initialization() -> bool {
    SYSTEM_INITIALIZATION.load(Ordering::Relaxed)
}

pub fn current_pid() -> i32 {
    if let Some(pid) = super::child::running_pid() {
        return pid;
    }
    if is_system_initialization() {
        process_identity::SYSTEM_INITIALIZATION_PID
    } else {
        SELF_PID
    }
}

pub(super) const ORDINARY_PARENT_PID: i32 = 100;
pub fn parent_pid() -> i32 {
    if let Some(pid) = super::child::running_parent_pid() {
        return pid;
    }
    if is_system_initialization() {
        process_identity::KERNEL_OR_SELECTOR_PID
    } else {
        ORDINARY_PARENT_PID
    }
}

pub fn uid() -> u64 { super::credentials::current().user.real.into() }
pub fn gid() -> u64 { super::credentials::current().group.real.into() }
pub fn euid() -> u64 { super::credentials::current().user.effective.into() }
pub fn egid() -> u64 { super::credentials::current().group.effective.into() }

/// Install the init role only for the actual EL0 execution window.
pub fn begin_system_initialization() {
    reset();
    SYSTEM_INITIALIZATION.store(true, Ordering::Relaxed);
}

/// Keep init's completion diagnostic separate from the ordinary wait fixture.
pub fn end_system_initialization() {
    SYSTEM_INITIALIZATION.store(false, Ordering::Relaxed);
    reset();
}

/// The end of one program, as a parent observes it.
#[derive(Clone, Copy)]
pub struct End {
    /// The identifier the parent sees (`getpid` reports the same value).
    pub pid: i32,
    /// The `wait_status_word` of the end.
    pub word: u32,
    /// True while no `wait4` has collected it.
    pub pending: bool,
}

impl End {
    const NONE: Self = Self {
        pid: 0,
        word: 0,
        pending: false,
    };

    /// The exit code field, `0..=255`.
    pub fn exit_code(self) -> i32 {
        status_word::exit_code(self.word)
    }

    /// The terminating signal, `0` for an ordinary end.
    pub fn signal(self) -> i32 {
        status_word::signal(self.word)
    }
}

struct State {
    /// The most recent end and whether a parent has collected it.
    last: End,
    /// How many programs have ended since boot (diagnostics).
    ends: u32,
    /// The reason an `abort_with_payload` recorded last, kept for a parent to
    /// read: namespace, code, payload size and whether a string was supplied.
    reason: Reason,
}

/// The recorded reason of the last abnormal end.
#[derive(Clone, Copy)]
pub struct Reason {
    pub namespace: u32,
    pub code: u64,
    pub payload_size: u32,
    pub has_string: bool,
    pub recorded: bool,
}

impl Reason {
    const NONE: Self = Self {
        namespace: 0,
        code: 0,
        payload_size: 0,
        has_string: false,
        recorded: false,
    };
}

static mut STATE: State = State {
    last: End::NONE,
    ends: 0,
    reason: Reason::NONE,
};

#[inline]
fn state() -> &'static mut State {
    unsafe { &mut *core::ptr::addr_of_mut!(STATE) }
}

/// Forget every end (called when a new program is started).
pub fn reset() {
    let st = state();
    st.last = End::NONE;
    st.ends = 0;
    st.reason = Reason::NONE;
}

/// Record an ordinary end and produce its status word.
///
/// `exit.status.rule`: the low 8 bits of the argument are the exit code and the
/// other 24 bits are discarded, so a code outside `0..=255` cannot be observed
/// by any means — which is why the record's examples map 256 to 0 and -1 to 255.
pub fn record_exit(rval: i32) -> u32 {
    let word = status_word::ordinary(rval);
    record(word);
    word
}

/// Record a signal end and produce its status word.
///
/// The signal number occupies the low seven bits and the exit-code field stays
/// 0 (`signal_path`: "the abort signal number in the low 7 bits, exit code 0").
pub fn record_signal(signal: i32) -> u32 {
    let word = status_word::signalled(signal);
    record(word);
    word
}

fn record(word: u32) {
    if super::child::record_child_end(word) {
        return;
    }
    let st = state();
    st.last = End {
        pid: current_pid(),
        word,
        pending: !is_system_initialization(),
    };
    st.ends += 1;
}

/// Record the reason of an abnormal end (`abort_with_payload`).
///
/// The record marks the shape of the recorded reason and where a supervisor can
/// read it as unobserved, so a kernel-side record of the four argument values is
/// what this implementation keeps.
pub fn record_reason(namespace: u32, code: u64, payload_size: u32, has_string: bool) {
    state().reason = Reason {
        namespace,
        code,
        payload_size,
        has_string,
        recorded: true,
    };
}

/// The reason recorded last.
pub fn reason() -> Reason {
    state().reason
}

/// The last end, whether a parent collected it or not.
pub fn last_end() -> End {
    state().last
}

/// Number of programs that have ended since the last [`reset`].
pub fn end_count() -> u32 {
    state().ends
}

/// Collect the status of a child, as `wait4` does.
///
/// * `pid` – `-1` or `0` selects any child, a positive value selects that child.
/// * the return value is the identifier of the child whose status was read, or
///   the error value the caller reports (`EINVAL` for a negative identifier other
///   than -1, `ECHILD` when no child is waiting).
///
/// The status word is produced only by [`record_exit`] and [`record_signal`], so
/// a parent always reads a word whose fields mean what the encoding says.
pub fn collect(pid: i32) -> Result<(i32, u32), i32> {
    use crate::abi::errno;
    if pid < -1 {
        return Err(errno::EINVAL);
    }
    if is_system_initialization() {
        return Err(errno::ECHILD);
    }
    let st = state();
    let end = st.last;
    if !end.pending {
        return Err(errno::ECHILD);
    }
    if pid > 0 && pid != end.pid {
        return Err(errno::ECHILD);
    }
    st.last.pending = false;
    Ok((end.pid, end.word))
}

/// Self-test of the encoding and of the two paths that produce a status word.
///
/// Every example the exit contract lists is evaluated against the generated
/// encoding, the encoding itself is checked against the bitfields of
/// `exit_status_encoding/wait_status_word`, and the word the kernel records for
/// an abort end is compared with the signal number of the record.
///
/// Returns `true` when every check held.
pub fn selftest() -> bool {
    println!("---------------------------------------------");
    println!("[proc] exit status word (exit_status_encoding/wait_status_word)");
    let mut ok = true;

    // ---- the bit layout ----
    let layout = status_word::SIGNAL_MASK == 0x7f
        && status_word::CORE_FLAG == 0x80
        && status_word::EXIT_SHIFT == 8
        && status_word::EXIT_CODE_MASK == 0xff;
    println!(
        "[proc]   {} fields: signal mask {:#04x}, core flag {:#04x}, exit shift {}, exit mask {:#04x}",
        if layout { "ok  " } else { "FAIL" },
        status_word::SIGNAL_MASK,
        status_word::CORE_FLAG,
        status_word::EXIT_SHIFT,
        status_word::EXIT_CODE_MASK
    );
    ok &= layout;

    // ---- the examples of the exit contract ----
    // `exit.status.examples`, transcribed as (argument, exit code): the
    // build checks the same six against the same encoding, so a specification
    // edit and an implementation drift cannot both stay unnoticed.
    for (rval, want) in [
        (0i32, 0i32),
        (1, 1),
        (255, 255),
        (256, 0),
        (258, 2),
        (-1, 255),
    ] {
        let word = status_word::ordinary(rval);
        let got = status_word::exit_code(word);
        let pass = got == want && status_word::ended_by_exit(word) && !status_word::ended_by_signal(word);
        println!(
            "[proc]   {} exit({}) -> word {:#06x}: exit code {}, signal {}, ordinary end {}",
            if pass { "ok  " } else { "FAIL" },
            rval,
            word,
            got,
            status_word::signal(word),
            status_word::ended_by_exit(word)
        );
        ok &= pass;
    }

    // ---- an ordinary end through the recorded state ----
    reset();
    let word = record_exit(1);
    let last = last_end();
    let ordinary = word == 0x0100
        && last.exit_code() == 1
        && last.signal() == 0
        && status_word::ended_by_exit(word);
    println!(
        "[proc]   {} recorded ordinary end -> word {:#06x} (exit code {}, signal {}, low 7 bits 0)",
        if ordinary { "ok  " } else { "FAIL" },
        word,
        last.exit_code(),
        last.signal()
    );
    ok &= ordinary;

    // ---- a signal end ----
    let word = record_signal(signals::ABORT);
    let last = last_end();
    let signalled = word == 6
        && last.signal() == signals::ABORT
        && last.exit_code() == 0
        && status_word::ended_by_signal(word);
    println!(
        "[proc]   {} recorded abort end -> word {:#06x} (signal {}, exit code {}, low 7 bits != 0)",
        if signalled { "ok  " } else { "FAIL" },
        word,
        last.signal(),
        last.exit_code()
    );
    ok &= signalled;

    // ---- the parent reads it once ----
    let first = collect(-1);
    let second = collect(-1);
    let once = matches!(first, Ok((_, 6)))
        && matches!(second, Err(e) if e == crate::abi::errno::ECHILD);
    println!(
        "[proc]   {} wait4 collects the end once: first {:?}, second {:?}",
        if once { "ok  " } else { "FAIL" },
        first,
        second
    );
    ok &= once;
    reset();

    println!("[proc] exit status word: {}", if ok { "PASS" } else { "FAIL" });
    ok
}
