//! Ordinary-process ITIMER_REAL. LP64 contract: Darwin getitimer(2).
//! Licence: MIT OR Apache-2.0.

use crate::{abi::errno, arch::cpu, drivers::virt_irq, mm::{uaccess::{self, Access}, vm}};
use super::{signals, SyscallResult};

const SIZE: usize = 32;
const MICROS: u128 = 1_000_000;
#[derive(Clone, Copy)]
struct Timer { deadline: Option<u64>, interval: u64, el0_armed: bool }
const EMPTY: Timer = Timer { deadline: None, interval: 0, el0_armed: false };
static mut TIMER: Timer = EMPTY;
fn timer() -> &'static mut Timer {
    // Only the boot CPU owns this timer; all calls are IRQ-masked EL1.
    unsafe { &mut *core::ptr::addr_of_mut!(TIMER) }
}
pub(super) fn reset() {
    suspend_el0();
    *timer() = EMPTY;
}
pub(crate) fn suspend_el0() {
    let timer = timer();
    if timer.el0_armed {
        virt_irq::disarm_el0_timer();
        timer.el0_armed = false;
    }
}
pub(crate) fn arm_el0() {
    if !signals::active() { return; }
    let t = timer();
    if let Some(deadline) = t.deadline {
        t.el0_armed = virt_irq::arm_el0_timer(deadline);
    }
}
/// Queue expiration once; advance a periodic timer without accumulating drift.
/// True only for a newly expired and deliverable SIGALRM (e.g. to wake read).
pub(crate) fn poll() -> bool {
    if !signals::active() { return false; }
    let t = timer();
    let Some(old) = t.deadline else { return false; };
    let now = cpu::cntpct_el0();
    if now < old { return false; }
    t.deadline = if t.interval == 0 { None } else {
        let remainder = (now - old) % t.interval;
        now.checked_add(t.interval - remainder)
    };
    signals::alarm_expired()
}
fn timeval_ticks(b: &[u8], freq: u64) -> Option<u64> {
    let sec = i64::from_le_bytes(b[..8].try_into().ok()?);
    let usec = i32::from_le_bytes(b[8..12].try_into().ok()?);
    if sec < 0 || !(0..1_000_000).contains(&usec) { return None; }
    let duration = sec as u128 * MICROS + usec as u128;
    u64::try_from((duration * u128::from(freq)).div_ceil(MICROS)).ok()
}
fn put_timeval(b: &mut [u8], ticks: u64, freq: u64) {
    let us = (u128::from(ticks) * MICROS).div_ceil(u128::from(freq));
    b[..8].copy_from_slice(&((us / MICROS) as i64).to_le_bytes());
    b[8..12].copy_from_slice(&((us % MICROS) as i32).to_le_bytes());
}
fn check(which: i32) -> Result<u64, i32> {
    if !(0..=2).contains(&which) { return Err(errno::EINVAL); }
    if which != 0 || !signals::active() { return Err(errno::ENOTSUP); }
    let freq = cpu::read_cntfrq_el0();
    if freq == 0 { return Err(errno::ENOTSUP); }
    Ok(freq)
}
fn copyout(addr: u64, freq: u64, now: u64) -> Result<(), i32> {
    let t = *timer();
    let mut out = [0u8; SIZE];
    put_timeval(&mut out[..16], t.interval, freq);
    put_timeval(&mut out[16..], t.deadline.map_or(0, |end| end.saturating_sub(now)), freq);
    if !uaccess::range_has(addr, SIZE as u64, Access::ReadWrite)
        || unsafe { vm::write_user(addr, &out) } != Some(SIZE)
    { return Err(errno::EFAULT); }
    Ok(())
}
fn outcome(r: Result<(), i32>) -> SyscallResult {
    match r { Ok(()) => SyscallResult::ok(0), Err(e) => SyscallResult::err(e) }
}
pub(super) fn get(a: &[u64; 8]) -> SyscallResult {
    outcome((|| {
        let freq = check(a[0] as i32)?;
        poll();
        copyout(a[1], freq, cpu::cntpct_el0())
    })())
}
pub(super) fn set(a: &[u64; 8]) -> SyscallResult {
    outcome((|| {
        let freq = check(a[0] as i32)?;
        let mut b = [0u8; SIZE];
        if !uaccess::range_has(a[1], SIZE as u64, Access::Read)
            || unsafe { vm::read_user(a[1], &mut b) } != Some(SIZE)
        { return Err(errno::EFAULT); }
        let interval = timeval_ticks(&b[..16], freq).ok_or(errno::EINVAL)?;
        let value = timeval_ticks(&b[16..], freq).ok_or(errno::EINVAL)?;
        poll();
        let now = cpu::cntpct_el0();
        let deadline = if value == 0 { None } else {
            Some(now.checked_add(value).ok_or(errno::EINVAL)?)
        };
        if a[2] != 0 { copyout(a[2], freq, now)?; }
        *timer() = Timer { deadline, interval, el0_armed: false };
        Ok(())
    })())
}
