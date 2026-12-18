//! Self-tests of the report path and of the end of a process.
//!
//! Every case drives the *real* syscall handlers through the dispatcher and
//! compares the answer with `specs/30_report_and_exit.jsonl`:
//!
//! | case | record |
//! |---|---|
//! | `write` of n readable bytes to descriptor 2 returns n | `acceptance_criteria` R1 |
//! | `write` to a descriptor that is not open returns -1 with 9 and the program continues | R2 |
//! | `write` of a length above 0x7fffffff returns -1 with 22 and transfers nothing | R3 |
//! | `exit(256)` produces a status word of 0 and `exit(-1)` of 255 | R4 |
//! | the abort signal path produces a word whose low 7 bits are 6 and whose exit code is 0 | R5 |
//! | on a system without a console the same program still ends with its code | R6 |
//! | no required entry is answered with 78, and each one answers as itself when it is called | R8, R10 and `unimplemented_detection/answered_by_response` |
//! | with a console and without one, the same program derives the same verdict from the answer of its report call, and the parent reads that code | R9 and `degradation_rule/no_console.program_verdict` |
//! | a program that writes and then ends reaches its own end | `report_path_requirements/report_order` |
//! | **the descriptor-flags query of call 92** reports descriptors 1 and 2 open and a descriptor that was never opened as not open | `degradation_rule/no_console.console_absence_observation.observations[0]` |
//! | **the destination side of the same program**: the reference run's bytes arrive and the console-less run's arrive nowhere, on the bytes the program itself reported | `console_absence_observation.observations[1]` and its `table` |
//! | **the values the program receives are the same on both sides**, which is why a second observation is needed at all | `console_absence_observation.verdict_split` |
//!
//! The "program" of R6 is the embedded EL0 image the kernel already boots: the
//! console is switched off, the program runs, writes and exits with the code it
//! computes, and the console comes back afterwards. Nothing about the *kernel*
//! diagnostics changes; the console is simply absent while the program runs,
//! which is the case the record describes.
//!
//! Licence: MIT OR Apache-2.0.

use crate::abi::contract::{abnormal, console, response, signals, status_word, write_entry};
use crate::abi::errno;
use crate::arch::saved_state::{ArmSavedState64, PSR_C};
use crate::drivers::uart;
use crate::mm::desc::PAGE_SIZE;
use crate::mm::paging;
use crate::mm::vm::{self, Placement};
use crate::mm::vma::VmaKind;
use crate::syscall::proc;
use crate::syscall::{dispatch_from_frame, Route};

/// Print one case and fold it into `ok`.
macro_rules! check {
    ($ok:ident, $name:literal, $pass:expr, $($arg:tt)*) => {{
        let pass = $pass;
        crate::println!(
            "[report]   {} {}: {}",
            if pass { "ok  " } else { "FAIL" },
            $name,
            format_args!($($arg)*)
        );
        $ok &= pass;
    }};
}

/// What one synthetic syscall produced.
#[derive(Clone, Copy)]
struct Answer {
    value: u64,
    carry: bool,
}

impl Answer {
    /// The errno of a failed call, when it failed.
    fn errno(self) -> i32 {
        if self.carry {
            self.value as i32
        } else {
            0
        }
    }
}

/// Run one BSD syscall through the real dispatcher with synthetic arguments.
fn call(number: u32, args: [u64; 8]) -> Answer {
    let mut frame = ArmSavedState64::zeroed();
    for (i, a) in args.iter().enumerate() {
        frame.x[i] = *a;
    }
    frame.x[16] = number as u64;
    dispatch_from_frame(&mut frame, Route::Bsd { number, arg_base: 0 });
    Answer {
        value: frame.x[0],
        carry: (frame.cpsr & PSR_C as u32) != 0,
    }
}

/// The verdict `unimplemented_detection/answered_by_response` is taken from.
///
/// The record's `rule.decision_surface` names three inputs and nothing else — the
/// value in the return register, the carry flag and the error value — and its
/// `absent` row reads the value **78 out of the error value**, not out of the sign
/// of the return, because every failing call of this interface answers the same
/// way in `x0` and the carry flag. `forbidden_inputs` puts the call table first on
/// the list of inputs that may not be used, so nothing in this module asks whether
/// a handler is registered any more: a table names a number and says nothing about
/// the code behind it.
fn absent(answer: Answer) -> bool {
    answer.carry && answer.errno() == response::NOT_IMPLEMENTED
}

// `response::NOT_IMPLEMENTED` is generated from `answered_by_response` and
// cross-checked against the error table of the syscall records by `build.rs`; the
// kernel's own constant must be the same number, and this assertion is where a
// divergence stops the build.
const _: () = assert!(errno::ENOSYS == response::NOT_IMPLEMENTED);

/// One required entry, the call that was made of it and the answer it gave.
///
/// `per_entry_evidence` names the answer that shows the entry implemented: the
/// success value of the entry **and** the effect the entry defines. `effect`
/// carries the second half; the answer carries the first.
#[derive(Clone, Copy)]
struct EntryCall {
    number: u32,
    name: &'static str,
    answer: Answer,
    effect: bool,
}

/// A user page filled with a report, used as the buffer of a write.
unsafe fn message_page() -> Option<(u64, u64)> {
    let page = vm::map_region(
        Placement::Anywhere { hint: 0 },
        PAGE_SIZE as u64,
        vm::PROT_READ | vm::PROT_WRITE,
        0,
        VmaKind::Anon,
        "report-buf",
    )
    .ok()?;
    let text = b"kitsune: a report that must not end the program\n";
    let _ = vm::write_user(page, text);
    Some((page, text.len() as u64))
}

/// PID target and audit-token checks through the ordinary syscall dispatcher.
unsafe fn check_code_status_identity(buf: u64) -> bool {
    use crate::abi::contract::process_identity::{
        KERNEL_OR_SELECTOR_PID, ORDINARY_PID, SYSTEM_INITIALIZATION_PID,
    };
    const SENTINEL: u64 = 0xabcd_1234;
    let cells = [buf + 0x100, buf + 0x108, buf + 0x110, buf + 0x118, buf + 0x120];
    let token = buf + 0x140;
    let mut ok = true;
    // SAFETY: the message buffer is a writable user page owned by this test.
    let writable = cells.iter().all(|addr| {
        vm::write_user_u64(*addr, SENTINEL).is_some()
            && vm::read_user_u64(*addr) == Some(SENTINEL)
    });
    let mut fixture = [0u8; 32];
    fixture[20..24].copy_from_slice(&ORDINARY_PID.to_le_bytes());
    let mut readback = [0u8; 32];
    let fixture_ready = vm::write_user(token, &fixture) == Some(fixture.len())
        && vm::read_user(token, &mut readback) == Some(readback.len())
        && readback == fixture;
    if !writable || !fixture_ready {
        crate::println!("[report] FAIL premise 'writable csops cells and readable audit token'");
        crate::println!("[report] FAIL PID-4: observation premise failed");
        crate::println!("[report] FAIL PID-5: observation premise failed");
        return false;
    }

    let selector = call(169, [KERNEL_OR_SELECTOR_PID as u64, 0, cells[0], 4, 0, 0, 0, 0]);
    let explicit = call(169, [ORDINARY_PID as u64, 0, cells[1], 4, 0, 0, 0, 0]);
    let reserved = call(169, [SYSTEM_INITIALIZATION_PID as u64, 0, cells[2], 4, 0, 0, 0, 0]);
    let flags = vm::read_user_u64(cells[0]);
    let explicit_flags = vm::read_user_u64(cells[1]);
    let untouched = vm::read_user_u64(cells[2]) == Some(SENTINEL);
    check!(ok, "PID-4",
        !selector.carry && selector.value == 0 && !explicit.carry && explicit.value == 0
            && flags.is_some() && flags != Some(SENTINEL) && explicit_flags == flags
            && reserved.carry && reserved.errno() == errno::ESRCH && untouched,
        "csops selector flags {:?}, explicit flags {:?}, init errno {}, untouched {}",
        flags, explicit_flags, reserved.errno(), untouched);

    let matching = call(170, [ORDINARY_PID as u64, 0, cells[3], 4, token, 0, 0, 0]);
    let matching_flags = vm::read_user_u64(cells[3]);
    // Change only the PID in the existing readable fixture.
    fixture[20..24].copy_from_slice(&SYSTEM_INITIALIZATION_PID.to_le_bytes());
    let mismatch_ready = vm::write_user(token, &fixture) == Some(fixture.len())
        && vm::read_user(token, &mut readback) == Some(readback.len())
        && readback == fixture
        && vm::read_user_u64(cells[4]) == Some(SENTINEL);
    if !mismatch_ready {
        crate::println!("[report] FAIL premise 'mismatched readable audit token and output sentinel'");
        crate::println!("[report] FAIL PID-5: observation premise failed");
        return false;
    }
    let mismatching = call(170, [ORDINARY_PID as u64, 0, cells[4], 4, token, 0, 0, 0]);
    let untouched = vm::read_user_u64(cells[4]) == Some(SENTINEL);
    check!(ok, "PID-5",
        !matching.carry && matching.value == 0 && matching_flags.is_some()
            && matching_flags != Some(SENTINEL) && matching_flags == flags
            && mismatching.carry && mismatching.errno() == errno::ESRCH && untouched,
        "matching flags {:?}, mismatching errno {}, untouched {}",
        matching_flags, mismatching.errno(), untouched);
    ok
}

/// Observe a real completed EL0 launch through selective wait4 calls.
unsafe fn check_wait_identity(ended: bool) -> bool {
    use crate::abi::contract::process_identity::{ORDINARY_PID, SYSTEM_INITIALIZATION_PID};
    let end = proc::last_end();
    let expected_word = status_word::ordinary(crate::exec::TEST_EXIT_CODE);
    if !ended || !end.pending || end.word != expected_word {
        crate::println!("[report] FAIL premise 'ordinary launch ended with known uncollected status'");
        crate::println!("[report] FAIL PID-6: observation premise failed");
        return false;
    }
    let (buf, _) = match message_page() {
        Some(pair) => pair,
        None => {
            crate::println!("[report] FAIL premise 'wait4 status observation cell mapped'");
            crate::println!("[report] FAIL PID-6: observation premise failed");
            return false;
        }
    };
    let cell = buf + 0x100;
    const SENTINEL: u64 = 0xbeef_4321;
    let writable = vm::write_user_u64(cell, SENTINEL).is_some()
        && vm::read_user_u64(cell) == Some(SENTINEL);
    if !writable {
        crate::println!("[report] FAIL premise 'wait4 status observation cell writable'");
        crate::println!("[report] FAIL PID-6: observation premise failed");
        let _ = crate::exec::release_address_space();
        return false;
    }
    let wait = crate::abi::contract::observe::WAIT4 as u32;
    let wrong = call(wait, [SYSTEM_INITIALIZATION_PID as u64, cell, 0, 0, 0, 0, 0, 0]);
    let pending = proc::last_end();
    let untouched = vm::read_user_u64(cell) == Some(SENTINEL);
    let correct = call(wait, [ORDINARY_PID as u64, cell, 0, 0, 0, 0, 0, 0]);
    let word = vm::read_user_u64(cell);
    let repeated = call(wait, [ORDINARY_PID as u64, cell, 0, 0, 0, 0, 0, 0]);
    let mut ok = true;
    check!(ok, "PID-6",
        wrong.carry && wrong.errno() == errno::ECHILD && untouched && pending.pending
            && pending.pid == end.pid && pending.word == end.word
            && !correct.carry && correct.value == ORDINARY_PID as u64
            && word == Some(expected_word as u64)
            && repeated.carry && repeated.errno() == errno::ECHILD && !proc::last_end().pending,
        "init errno {}, pending {}, untouched {}, ordinary PID {}, word {:?}, repeat errno {}",
        wrong.errno(), pending.pending, untouched, correct.value, word, repeated.errno());
    let _ = crate::exec::release_address_space();
    ok
}

/// Run every case and print the transcript.
///
/// # Safety
/// Requires the MMU to be up; every mapping it creates is released again.
pub unsafe fn selftest() -> bool {
    println!("---------------------------------------------");
    println!("[report] the report path and the end of a process (30_report_and_exit.jsonl)");
    let mut ok = true;

    let (buf, len) = match message_page() {
        Some(v) => v,
        None => {
            println!("[report]   FAIL no buffer page: the frame pool is empty");
            println!("[report] report and exit: FAIL");
            return false;
        }
    };

    ok &= check_code_status_identity(buf);

    // ---- R1: a write of n readable bytes to descriptor 2 returns n ----
    let r1 = call(write_entry::NUMBER as u32, [write_entry::FD_STDERR as u64, buf, len, 0, 0, 0, 0, 0]);
    check!(
        ok,
        "R1 write(stderr, n)",
        !r1.carry && r1.value == len,
        "-> {} (want {}), carry {}",
        r1.value,
        len,
        r1.carry
    );

    // A length of 0 is a success that transfers nothing.
    let zero = call(write_entry::NUMBER as u32, [write_entry::FD_STDOUT as u64, buf, 0, 0, 0, 0, 0, 0]);
    check!(
        ok,
        "write of length 0",
        !zero.carry && zero.value == 0,
        "-> {} (want 0), carry {}",
        zero.value,
        zero.carry
    );

    // ---- R2: a descriptor that is not open ----
    let closed = call(write_entry::NUMBER as u32, [5, buf, len, 0, 0, 0, 0, 0]);
    let stdin = call(write_entry::NUMBER as u32, [0, buf, len, 0, 0, 0, 0, 0]);
    check!(
        ok,
        "R2 write to a closed descriptor",
        closed.carry && closed.errno() == write_entry::EBADF
            && stdin.carry
            && stdin.errno() == write_entry::EBADF,
        "fd 5 -> errno {}, fd 0 (read-only) -> errno {} (want {}), carry {} / {}",
        closed.errno(),
        stdin.errno(),
        write_entry::EBADF,
        closed.carry,
        stdin.carry
    );

    // ---- R3: a length above 0x7fffffff ----
    let too_long = call(
        write_entry::NUMBER as u32,
        [write_entry::FD_STDERR as u64, buf, 0x8000_0000, 0, 0, 0, 0, 0],
    );
    check!(
        ok,
        "R3 write of a length above 0x7fffffff",
        too_long.carry && too_long.errno() == write_entry::EINVAL,
        "-> errno {} (want {}), carry {}",
        too_long.errno(),
        write_entry::EINVAL,
        too_long.carry
    );

    // An unreadable buffer is EFAULT and transfers nothing.
    let bad_buf = call(
        write_entry::NUMBER as u32,
        [write_entry::FD_STDERR as u64, 0xdead_0000, 8, 0, 0, 0, 0, 0],
    );
    check!(
        ok,
        "write from an unreadable buffer",
        bad_buf.carry && bad_buf.errno() == write_entry::EFAULT,
        "-> errno {} (want {}), carry {}",
        bad_buf.errno(),
        write_entry::EFAULT,
        bad_buf.carry
    );

    // ---- R6 first half: with no console the bytes are discarded, the count is
    // the one asked for, and no error is set ----
    uart::set_console_present(false);
    let silent = call(write_entry::NUMBER as u32, [write_entry::FD_STDERR as u64, buf, len, 0, 0, 0, 0, 0]);
    uart::set_console_present(true);
    check!(
        ok,
        "no console: accepted and discarded",
        !silent.carry && silent.value == len,
        "-> {} (want {}, no error), carry {}",
        silent.value,
        len,
        silent.carry
    );

    // ---- R4: the exit code is the low byte of the argument ----
    proc::reset();
    let mut r4 = true;
    let mut detail: [u32; 2] = [0; 2];
    for (i, (rval, want)) in [(256i32, 0i32), (-1, 255)].iter().enumerate() {
        proc::reset();
        let answer = call(
            crate::abi::contract::exit_entry::NUMBER as u32,
            [*rval as u64, 0, 0, 0, 0, 0, 0, 0],
        );
        // The handler asks the vector code to leave EL0; the recorded word is
        // what a parent would read.
        let end = proc::last_end();
        let pass = !answer.carry
            && end.exit_code() == *want
            && end.signal() == 0
            && status_word::ended_by_exit(end.word);
        detail[i] = end.word;
        r4 &= pass;
        crate::arch::clear_exit_request();
    }
    check!(
        ok,
        "R4 exit(256) -> 0 and exit(-1) -> 255",
        r4,
        "status words {:#06x} and {:#06x}",
        detail[0],
        detail[1]
    );

    // ---- R4 second half: the parent reads the same word through wait4 ----
    proc::reset();
    let status_cell = buf + PAGE_SIZE as u64 - 16;
    let _ = vm::write_user_u64(status_cell, 0xdead_beef);
    let _ = call(
        crate::abi::contract::exit_entry::NUMBER as u32,
        [1, 0, 0, 0, 0, 0, 0, 0],
    );
    crate::arch::clear_exit_request();
    let waited = call(
        crate::abi::contract::observe::WAIT4 as u32,
        [-1i64 as u64, status_cell, 0, 0, 0, 0, 0, 0],
    );
    let word = vm::read_user_u64(status_cell).unwrap_or(0);
    let twice = call(
        crate::abi::contract::observe::WAIT4 as u32,
        [-1i64 as u64, 0, 0, 0, 0, 0, 0, 0],
    );
    check!(
        ok,
        "wait4 reads one status word, then reports ECHILD",
        !waited.carry
            && waited.value == proc::SELF_PID as u64
            && word == status_word::ordinary(1) as u64
            && twice.carry
            && twice.errno() == errno::ECHILD,
        "pid {}, word {:#06x} (want {:#06x}), second call errno {} (want {})",
        waited.value,
        word,
        status_word::ordinary(1),
        twice.errno(),
        errno::ECHILD
    );

    // ---- R5: the abort signal path ----
    proc::reset();
    let aborted = call(
        abnormal::ABORT_WITH_PAYLOAD as u32,
        [1, 0xdead, 0, 0, 0, 0, 0, 0],
    );
    let end = proc::last_end();
    let reason = proc::reason();
    crate::arch::clear_exit_request();
    check!(
        ok,
        "R5 abort_with_payload ends through SIGABRT",
        !aborted.carry
            && end.signal() == signals::ABORT
            && end.exit_code() == 0
            && end.word == abnormal::STATUS_WORD
            && reason.recorded
            && reason.namespace == 1
            && reason.code == 0xdead,
        "signal {}, exit code {}, word {:#06x} (want {:#06x}), reason recorded {} ns={} code={}",
        end.signal(),
        end.exit_code(),
        end.word,
        abnormal::STATUS_WORD,
        reason.recorded,
        reason.namespace,
        reason.code
    );

    // `kill` with the abort signal takes the same path; with an unknown signal it
    // answers an error and the program continues.
    proc::reset();
    let killed = call(abnormal::KILL as u32, [proc::SELF_PID as u64, signals::ABORT as u64, 0, 0, 0, 0, 0, 0]);
    let killed_end = proc::last_end();
    crate::arch::clear_exit_request();
    let bad_signal = call(abnormal::KILL as u32, [proc::SELF_PID as u64, 99, 0, 0, 0, 0, 0, 0]);
    check!(
        ok,
        "kill: abort signal ends, an unknown one is an error",
        killed_end.signal() == signals::ABORT
            && bad_signal.carry
            && bad_signal.errno() == errno::EINVAL,
        "signal {}, unknown signal -> errno {} (want {}), carry {}",
        killed_end.signal(),
        bad_signal.errno(),
        errno::EINVAL,
        bad_signal.carry
    );
    let _ = killed;

    // ---- R8 and R10: the verdict is the answer of a call, not a table ----
    //
    // `unimplemented_detection/answered_by_response`: an entry is absent when a
    // call of it, made with arguments that are valid for it, is answered with the
    // error value 78; it is present only when the call is answered with the success
    // value of the entry *and* the effect the entry defines is observed. Every line
    // of the block below is therefore an answer, and `per_entry_evidence` supplies
    // the success shape each one is compared with.
    //
    // The status cell of the wait call is inside the buffer page this check mapped,
    // so no new mapping is needed for it.
    let status_cell = buf + PAGE_SIZE as u64 - 16;

    let write_call = {
        let answer = call(
            write_entry::NUMBER as u32,
            [write_entry::FD_STDERR as u64, buf, len, 0, 0, 0, 0, 0],
        );
        EntryCall {
            number: write_entry::NUMBER as u32,
            name: "write",
            answer,
            effect: !answer.carry && answer.value == len,
        }
    };
    let exit_call = {
        proc::reset();
        let answer = call(
            crate::abi::contract::exit_entry::NUMBER as u32,
            [0, 0, 0, 0, 0, 0, 0, 0],
        );
        let end = proc::last_end();
        crate::arch::clear_exit_request();
        EntryCall {
            number: crate::abi::contract::exit_entry::NUMBER as u32,
            name: "exit",
            answer,
            // "the call does not return and the parent reads a status word whose
            // low 7 bits are 0 and whose exit code is the code the program passed".
            effect: end.exit_code() == 0 && end.signal() == 0 && status_word::ended_by_exit(end.word),
        }
    };
    let wait_call = {
        proc::reset();
        let _ = call(
            crate::abi::contract::exit_entry::NUMBER as u32,
            [3, 0, 0, 0, 0, 0, 0, 0],
        );
        crate::arch::clear_exit_request();
        let _ = vm::write_user_u64(status_cell, 0xdead_beef);
        let answer = call(
            crate::abi::contract::observe::WAIT4 as u32,
            [-1i64 as u64, status_cell, 0, 0, 0, 0, 0, 0],
        );
        let word = vm::read_user_u64(status_cell).unwrap_or(0);
        EntryCall {
            number: crate::abi::contract::observe::WAIT4 as u32,
            name: "wait4",
            answer,
            // "the identifier of the child and the status word written to the cell".
            effect: !answer.carry
                && answer.value == proc::SELF_PID as u64
                && word == status_word::ordinary(3) as u64,
        }
    };
    let kill_call = {
        proc::reset();
        // Signal 0 is the existence check: the effect on the target the call names
        // is that nothing about it changes.
        let answer = call(abnormal::KILL as u32, [proc::SELF_PID as u64, 0, 0, 0, 0, 0, 0, 0]);
        let end = proc::last_end();
        EntryCall {
            number: abnormal::KILL as u32,
            name: "kill",
            answer,
            effect: !answer.carry && answer.value == 0 && end.word == 0 && end.pending == false,
        }
    };
    let pthread_call = {
        proc::reset();
        // The thread name is the null name: this kernel has one thread, and the
        // entry accepts the null name as it stands.
        let answer = call(abnormal::PTHREAD_KILL as u32, [0, 0, 0, 0, 0, 0, 0, 0]);
        let end = proc::last_end();
        EntryCall {
            number: abnormal::PTHREAD_KILL as u32,
            name: "__pthread_kill",
            answer,
            effect: !answer.carry && answer.value == 0 && end.word == 0,
        }
    };
    let abort_call = {
        proc::reset();
        let answer = call(
            abnormal::ABORT_WITH_PAYLOAD as u32,
            [1, 0xbeef, 0, 0, 0, 0, 0, 0],
        );
        let end = proc::last_end();
        crate::arch::clear_exit_request();
        EntryCall {
            number: abnormal::ABORT_WITH_PAYLOAD as u32,
            name: "abort_with_payload",
            answer,
            // "the process ends by the abort signal (the low 7 bits are 6)", and
            // the answer is not a failure the caller has to live with.
            effect: end.signal() == signals::ABORT && end.exit_code() == 0 && !absent(answer),
        }
    };

    let entries = [
        write_call,
        exit_call,
        wait_call,
        kill_call,
        pthread_call,
        abort_call,
    ];
    // One line per entry: the call, its value, its carry flag and its error value.
    // This is the evidence the two verdicts below rest on.
    let mut r8 = true;
    let mut r10 = true;
    for entry in entries.iter() {
        let absent = absent(entry.answer);
        r8 &= !absent;
        r10 &= !absent && entry.effect;
        crate::println!(
            "[report]     {} call {} -> value {}, carry {}, error value {}: {}, effect {}",
            entry.name,
            entry.number,
            entry.answer.value,
            entry.answer.carry,
            entry.answer.errno(),
            if absent { "ABSENT (78)" } else { "answered" },
            entry.effect
        );
    }
    check!(
        ok,
        "R8 no required entry is answered 78",
        r8,
        "six entries called with arguments valid for them; the error value of each answer is above"
    );
    check!(
        ok,
        "R10 every required entry answers as itself",
        r10,
        "the success value of each entry and the effect it defines were observed in the answers above"
    );
    // The other error values are the entry's own failures and are not evidence of
    // absence: 9 here came from the write call of R2, which ran.
    check!(
        ok,
        "an entry that answered 9 ran",
        !absent(closed),
        "the closed descriptor's answer carried error value {} and is the entry's own failure, not absence",
        closed.errno()
    );

    // ---- R6 second half: a program reaches its own end with no console ----
    //
    // The embedded image runs `mmap`, `write`, `mprotect` and `exit(0)` at EL0.
    // With the destination absent, the write must be accepted and discarded, and
    // the program must still end with the code it asked for.
    proc::reset();
    // The program needs its own address space: whatever the previous milestone
    // left is released first, exactly as the 2C path does before a load.
    let _ = crate::exec::release_address_space();
    let frames_before = paging::frames_in_use();
    uart::set_console_present(false);
    let (status, image) = crate::exec::run_test_program(None);
    uart::set_console_present(true);
    // The run leaves its address space behind (the 2C path releases it when it
    // starts the next program), so it is torn down here before the frame count
    // is compared.
    let (freed_frames, _freed_tables) = crate::exec::release_address_space();
    let code = proc::last_end().exit_code();
    let ended = image.is_some()
        && status == crate::exec::TEST_EXIT_CODE
        && proc::last_end().signal() == 0
        && code == crate::exec::TEST_EXIT_CODE;
    check!(
        ok,
        "R6 a program with no console reaches its own end",
        ended,
        "exit status {}, status word exit code {}, image {}, signal {}",
        status,
        code,
        image.is_some(),
        proc::last_end().signal()
    );

    // The run leaves no frame behind either: the console changed nothing about
    // the address space.
    let released = paging::frames_in_use() <= frames_before;
    check!(
        ok,
        "the no-console run left no frame behind",
        released,
        "frames {} -> {} after releasing {} frame(s)",
        frames_before,
        paging::frames_in_use(),
        freed_frames
    );

    // PID-6 uses this already observed real launch rather than manufacturing
    // a completed task with the status-recording helper.
    ok &= check_wait_identity(ended);

    // `buf` was part of the address space the run released above.
    let _ = buf;
    proc::reset();

    // ---- R9: the console-less run judged by the program's own values ----
    //
    // `degradation_rule/no_console.program_verdict`: "the correct operation of this
    // degradation must be decidable from the values the program itself receives and
    // returns: the count the write call reports, the error value, and the code the
    // program passes to its end call." The program run here is the probe page of
    // `exec::report_run`: it derives its own code from the answer of its report call
    // and ends with it, so the two runs below differ in nothing the system says
    // about itself — only in whether a destination exists.
    //
    // Nothing in this block reads a log line, a message the system wrote about the
    // run, a configuration switch, or the mere fact that the process ended:
    // `must_not_be_the_evidence` names each of those, and the verdict is taken from
    // the program's code and from the status word the parent reads.
    //
    // The second question — *was the degradation in force* — is a different one and
    // needs different evidence (`console_absence_observation`): "the three carriers of
    // program_verdict are the same in the two runs … Those values decide whether the
    // degradation is correct and cannot decide whether it took place, so the second
    // question needs a second observation". The three observations of that record are
    // made below, in its own order: the attributes of the descriptors, the destination
    // side of the same program, and the run that must not be possible.
    let frames_before_probe = paging::frames_in_use();

    // ---- (a) the attributes of the descriptors ----
    //
    // "the descriptor-flags query of the descriptor call (92) on descriptor 1 and on
    // descriptor 2, which transfers no bytes: -1 in the return register with the error
    // value 9 for a descriptor that is not open, and the descriptor's flag word with the
    // carry flag clear for one that is open (0 when no flag is set)."
    //
    // "A descriptor that is open decides nothing by itself, because a system may keep
    // both open on a sink that discards" — so this observation separates the branch of
    // `permitted_alternatives` the run must take, and it is not a switch: it is a call
    // of the interface under test, answered by the interface.
    let _ = crate::exec::release_address_space();
    let flags_out = call(
        console::DESCRIPTOR_CALL as u32,
        [1, console::F_GETFD as u64, 0, 0, 0, 0, 0, 0],
    );
    let flags_err = call(
        console::DESCRIPTOR_CALL as u32,
        [2, console::F_GETFD as u64, 0, 0, 0, 0, 0, 0],
    );
    let flags_closed = call(
        console::DESCRIPTOR_CALL as u32,
        [5, console::F_GETFD as u64, 0, 0, 0, 0, 0, 0],
    );
    let descriptors_open = !flags_out.carry
        && flags_out.value == console::OPEN_FLAGS
        && !flags_err.carry
        && flags_err.value == console::OPEN_FLAGS;
    check!(
        ok,
        "the descriptor-flags query reports descriptor 1 and descriptor 2 open, and 5 not open",
        descriptors_open
            && flags_closed.carry
            && flags_closed.errno() == console::EBADF,
        "fd 1 -> flag word {:#x} carry {}; fd 2 -> flag word {:#x} carry {}; fd 5 -> errno {} carry {} (want flag word {} with the carry clear, and {} for the descriptor that is not open)",
        flags_out.value,
        flags_out.carry,
        flags_err.value,
        flags_err.carry,
        flags_closed.errno(),
        flags_closed.carry,
        console::OPEN_FLAGS,
        console::EBADF
    );

    // ---- (b) the destination side of the same program ----
    //
    // One program, the same bytes, run twice: once where the destination is known to
    // receive them, once on the configuration under test. `uart::delivered_bytes` counts
    // what the sink accepted, so the difference between the two runs is the observation
    // — not a message the system wrote about the run, and not the value of a switch
    // (`the_configuration_switch_is_not_the_observation`: "The switch chooses the run;
    // the destination observation decides what the run was").
    // The capture holds the bytes themselves, so the check compares what the
    // destination accepted with the program's own report instead of counting the
    // lines the kernel writes about itself (`console_absence_observation`,
    // `why_it_is_not_a_system_side_log`: "the bytes observed are the program's own
    // report and not a message the system writes about itself").
    uart::set_console_present(true);
    uart::tap_arm();
    let tap_before = uart::delivered_bytes();
    let with_console = crate::exec::report_run::run_entry(crate::exec::report_run::ENTRY_REPORT);
    let delivered_with = uart::delivered_bytes().wrapping_sub(tap_before);
    uart::tap_disarm();
    let mut arrived_reference = [0u8; uart::TAP_CAPACITY];
    let captured = uart::tap_bytes();
    let arrived_reference_len = captured.len().min(arrived_reference.len());
    arrived_reference[..arrived_reference_len].copy_from_slice(&captured[..arrived_reference_len]);
    let _ = crate::exec::release_address_space();

    uart::set_console_present(false);
    uart::tap_arm();
    let tap_before = uart::delivered_bytes();
    let without_console = crate::exec::report_run::run_entry(crate::exec::report_run::ENTRY_REPORT);
    let delivered_without = uart::delivered_bytes().wrapping_sub(tap_before);
    uart::tap_disarm();
    let mut arrived_silent = [0u8; uart::TAP_CAPACITY];
    let captured = uart::tap_bytes();
    let arrived_silent_len = captured.len().min(arrived_silent.len());
    arrived_silent[..arrived_silent_len].copy_from_slice(&captured[..arrived_silent_len]);
    let _ = crate::exec::release_address_space();
    uart::set_console_present(true);

    // The report the program writes. The write path turns the newline into CRLF
    // (`h_write`), so the text before the newline is compared byte for byte and the
    // captured prefix must be at least as long as that text.
    let report = crate::exec::report_run::MESSAGE;
    let text = &report[..report.len().saturating_sub(1)];
    let reference_received_the_report =
        arrived_reference_len >= text.len() && &arrived_reference[..text.len()] == text;

    let probes_ok = match (with_console, without_console) {
        (Some(with), Some(without)) => {
            with.code == crate::exec::report_run::CODE_ACCEPTED
                && without.code == crate::exec::report_run::CODE_ACCEPTED
                && with.carried()
                && without.carried()
        }
        _ => false,
    };
    check!(
        ok,
        "R9 the same program reaches the same verdict with and without a console",
        probes_ok,
        "console present: code {:#04x}, status word {:#06x}, faults {}; no console: code {:#04x}, status word {:#06x}, faults {} (both want code {:#04x}, an ordinary end and no fault)",
        with_console.map(|v| v.code).unwrap_or(-1),
        with_console.map(|v| v.word).unwrap_or(0),
        with_console.map(|v| v.faults).unwrap_or(u32::MAX),
        without_console.map(|v| v.code).unwrap_or(-1),
        without_console.map(|v| v.word).unwrap_or(0),
        without_console.map(|v| v.faults).unwrap_or(u32::MAX),
        crate::exec::report_run::CODE_ACCEPTED
    );

    // ---- the destination observation decides what the run was ----
    //
    // Row 1 of the record's table: "a destination known to receive bytes" — the
    // reference run "shows that the program and its report path work and that this
    // check can see a destination at all". Row 2: "no bytes arrive anywhere, while the
    // call reported them accepted". Row 3 is the run that must not be possible.
    let message_len = crate::exec::report_run::MESSAGE_LEN;
    check!(
        ok,
        "the reference run put the program's own bytes on a destination",
        reference_received_the_report && delivered_with >= message_len,
        "the destination accepted \"{}\" (the program's own report, {} byte(s) of {}), {} byte(s) in all, so this check can see a destination at all",
        crate::exec::stack::written(&arrived_reference[..text.len()]),
        text.len(),
        message_len,
        delivered_with
    );
    check!(
        ok,
        "the console-less run accepts the bytes and no byte reaches any destination",
        delivered_without == 0
            && arrived_silent_len == 0
            && with_console.map(|v| v.code) == Some(crate::exec::report_run::CODE_ACCEPTED)
            && without_console.map(|v| v.code) == Some(crate::exec::report_run::CODE_ACCEPTED),
        "{} byte(s) reached a destination and the capture holds {} byte(s) (both want 0: the bytes were reported accepted and discarded), the program's codes were {:#04x} and {:#04x}",
        delivered_without,
        arrived_silent_len,
        with_console.map(|v| v.code).unwrap_or(-1),
        without_console.map(|v| v.code).unwrap_or(-1)
    );
    // Row 3, "the run that must not be possible": the same program again on the
    // console-less configuration, after the descriptor query above has reported both
    // descriptors open. Bytes that reach a destination here show that an open
    // descriptor still had one, "which contradicts requirement. The check reports FAIL
    // and names the degradation".
    uart::set_console_present(false);
    let tap_before = uart::delivered_bytes();
    let third = crate::exec::report_run::run_entry(crate::exec::report_run::ENTRY_REPORT);
    let delivered_third = uart::delivered_bytes().wrapping_sub(tap_before);
    let _ = crate::exec::release_address_space();
    uart::set_console_present(true);
    check!(
        ok,
        "a third console-less run with both descriptors open reaches no destination",
        descriptors_open
            && delivered_third == 0
            && third.map(|v| v.code) == Some(crate::exec::report_run::CODE_ACCEPTED),
        "the descriptors were reported open {}, {} byte(s) reached a destination (want 0), the program's code was {:#04x} — bytes here would mean the degradation was not in force",
        descriptors_open,
        delivered_third,
        third.map(|v| v.code).unwrap_or(-1)
    );
    // `verdict_split`: the values the program receives are the same on both sides, which
    // is exactly why they cannot decide the absence. This line states the observation the
    // split rests on, so a check that lost the destination side is visible.
    check!(
        ok,
        "the program's own values are the same with and without a destination, so they cannot decide the absence",
        with_console.map(|v| (v.code, v.word, v.faults))
            == without_console.map(|v| (v.code, v.word, v.faults))
            && delivered_with != delivered_without,
        "with a destination {:?}, without one {:?} (want the same triple), and the two destination observations differ ({} vs {} byte(s))",
        with_console.map(|v| (v.code, v.word, v.faults)),
        without_console.map(|v| (v.code, v.word, v.faults)),
        delivered_with,
        delivered_without
    );

    // The code the program passes to its end call is derived from the answer of its
    // report call: a call the entry must reject produces a different code from the
    // same program, so the code above is a verdict and not a constant.
    uart::set_console_present(false);
    let ebadf = crate::exec::report_run::run_entry(crate::exec::report_run::ENTRY_EBADF);
    let _ = crate::exec::release_address_space();
    let efault = crate::exec::report_run::run_entry(crate::exec::report_run::ENTRY_EFAULT);
    let _ = crate::exec::release_address_space();
    uart::set_console_present(true);
    let derived_ok = match (ebadf, efault) {
        (Some(a), Some(b)) => {
            a.code == crate::exec::report_run::CODE_EBADF
                && b.code == crate::exec::report_run::CODE_EFAULT
                && a.carried()
                && b.carried()
        }
        _ => false,
    };
    check!(
        ok,
        "the program's code follows the answer of its own report call",
        derived_ok,
        "write to a closed descriptor -> code {:#04x} (want {:#04x}), write from a null buffer -> code {:#04x} (want {:#04x})",
        ebadf.map(|v| v.code).unwrap_or(-1),
        crate::exec::report_run::CODE_EBADF,
        efault.map(|v| v.code).unwrap_or(-1),
        crate::exec::report_run::CODE_EFAULT
    );

    let no_probe_residue = paging::frames_in_use() <= frames_before_probe;
    check!(
        ok,
        "the probe runs left no frame behind",
        no_probe_residue,
        "frames {} -> {} after four runs and four teardowns",
        frames_before_probe,
        paging::frames_in_use()
    );

    println!(
        "[report] report and exit: {}",
        if ok { "PASS" } else { "FAIL" }
    );
    ok
}
