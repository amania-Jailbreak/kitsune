//! Mach absolute deadline waits and timebase publication.
//! Licence: MIT OR Apache-2.0.

use crate::arch::{self, cpu};
use crate::drivers::virt_irq;
use crate::ipc::{KERN_FAILURE, KERN_INVALID_ADDRESS, KERN_SUCCESS};
use crate::mm::{desc::PAGE_SIZE, uaccess::{self, Access}, vm, vma::VmaKind};
use crate::thread;
use core::arch::global_asm;

include!(concat!(env!("OUT_DIR"), "/mach_clock_spec.rs"));

fn ratio(freq: u64) -> Option<(u32, u32)> {
    if freq == 0 { return None; }
    let ns = NS_PER_SECOND as u64;
    let (mut a, mut b) = (ns, freq);
    while b != 0 {
        (a, b) = (b, a % b);
    }
    Some((u32::try_from(ns / a).ok()?, u32::try_from(freq / a).ok()?))
}

fn h_timebase(args: &[u64; 8]) -> u64 {
    let addr = args[0];
    if addr == 0 || !uaccess::range_has(addr, 8, Access::ReadWrite) {
        return KERN_INVALID_ADDRESS as u64;
    }
    let Some((n, d)) = ratio(cpu::read_cntfrq_el0()) else { return KERN_FAILURE as u64; };
    let mut bytes = [0; 8];
    bytes[..4].copy_from_slice(&n.to_le_bytes());
    bytes[4..].copy_from_slice(&d.to_le_bytes());
    // SAFETY: the caller's complete eight-byte output range is validated.
    if unsafe { vm::write_user(addr, &bytes) } == Some(bytes.len()) {
        KERN_SUCCESS as u64
    } else {
        KERN_INVALID_ADDRESS as u64
    }
}

fn h_wait(args: &[u64; 8]) -> u64 {
    let deadline = args[0];
    if deadline <= cpu::cntpct_el0() {
        if thread::active() { thread::unblock_current(); }
        return KERN_SUCCESS as u64;
    }
    if !virt_irq::available() {
        return KERN_FAILURE as u64;
    }
    if thread::active() {
        // SAFETY: called by the Mach dispatcher; the non-null frame is the
        // current EL0 SVC frame, not the frame of a different thread.
        let frame = unsafe { thread::dispatch_frame().as_mut() };
        if let Some(frame) = frame {
            // SAFETY: the scheduler will save the argument and restart the SVC.
            unsafe { thread::block(frame, thread::Wait::Timer, Some(deadline), true) };
            return KERN_SUCCESS as u64;
        }
        return KERN_FAILURE as u64;
    }
    if (crate::syscall::proc::is_system_initialization() || super::child::running_pid().is_some())
        && super::child::park_for_deadline(deadline)
    {
        return KERN_SUCCESS as u64;
    }
    if virt_irq::wait_until(deadline) { KERN_SUCCESS as u64 } else { KERN_FAILURE as u64 }
}

pub fn install() {
    crate::syscall::register_mach(TIMEBASE_INDEX, h_timebase);
    crate::syscall::register_mach(WAIT_INDEX, h_wait);
}

global_asm!(include_str!("clock_probe.S"),
    timebase = const TIMEBASE_INDEX,
    wait = const WAIT_INDEX);
extern "C" {
    static wait_probe_start: u8;
    static wait_probe_peer: u8;
    static wait_probe_end: u8;
}

fn probe(with_peer: bool) -> Option<([u64; 11], u32, u32)> {
    // SAFETY: called after the boot's previous user probe; this one reserves
    // its own pages and does not share its user context with another run.
    unsafe {
        let code = vm::map_anon(0, PAGE_SIZE as u64, vm::PROT_ALL, false, VmaKind::Anon, "wait-code").ok()?;
        let data = vm::map_anon(0, PAGE_SIZE as u64, vm::PROT_READ | vm::PROT_WRITE, false, VmaKind::Anon, "wait-data").ok()?;
        let stack = vm::map_anon(0, (2 * PAGE_SIZE) as u64, vm::PROT_READ | vm::PROT_WRITE, false, VmaKind::Stack, "wait-stack").ok()?;
        let start = core::ptr::addr_of!(wait_probe_start);
        let len = (core::ptr::addr_of!(wait_probe_end) as usize).checked_sub(start as usize)?;
        let peer = (core::ptr::addr_of!(wait_probe_peer) as usize).checked_sub(start as usize)?;
        if len == 0 || len > PAGE_SIZE || peer >= len { return None; }
        let bytes = core::slice::from_raw_parts(start, len);
        if vm::write_user(code, bytes)? != len { return None; }
        vm::protect(code, PAGE_SIZE as u64, vm::PROT_READ | vm::PROT_EXEC).ok()?;
        cpu::clean_dcache_range(code, len as u64);
        cpu::invalidate_icache_all();

        if with_peer {
            thread::begin_task();
            let port = crate::ipc::new_thread_port(1);
            if port == crate::ipc::NONE_OBJECT
                || thread::create(code + peer as u64, data, stack + PAGE_SIZE as u64, port).is_none()
            { return None; }
        }
        let before = virt_irq::deliveries();
        crate::syscall::proc::reset();
        crate::syscall::trace::begin();
        crate::exception::set_user_fault_recovery(true);
        arch::clear_exit_request();
        arch::run_user(code, stack + (2 * PAGE_SIZE) as u64, data, cpu::read_cntfrq_el0() / 25, 0, 0);
        crate::exception::set_user_fault_recovery(false);
        let faults = crate::syscall::trace::counters().faults;
        crate::syscall::trace::end();
        let exit = core::ptr::read_volatile(core::ptr::addr_of!(crate::arch::vectors::user_exit_code));
        let mut observed = [0; 11];
        for (i, value) in observed.iter_mut().enumerate() {
            *value = vm::read_user_u64(data + (8 * i) as u64)?;
        }
        if faults != 0 { return None; }
        Some((observed, virt_irq::deliveries().wrapping_sub(before), exit))
    }
}

pub fn selftest() {
    if !virt_irq::available() {
        crate::println!("[wait] Mach deadline wait: not run (no verified hardware timer)");
        return;
    }
    // SAFETY: all guest work from the previous boot block has ended. Release
    // after each isolated run, including an early error during probe setup.
    unsafe { let _ = crate::exec::release_address_space(); }
    let solo = probe(false);
    unsafe { let _ = crate::exec::release_address_space(); }
    let peer = probe(true);
    if thread::active() { thread::end_task(); }
    unsafe { let _ = crate::exec::release_address_space(); }
    let (Some((s, irq, exit)), Some((p, peer_irq, peer_exit))) = (solo, peer) else {
        crate::println!("[wait] Mach deadline wait: FAIL missing EL0 observation");
        return;
    };
    let n = s[0] as u32 as u64;
    let d = s[0] >> 32;
    let freq = cpu::read_cntfrq_el0();
    let timebase = n > 0 && d > 0 && n as u128 * freq as u128 == d as u128 * NS_PER_SECOND as u128
        && s[1] == KERN_SUCCESS as u64 && s[2] == KERN_INVALID_ADDRESS as u64
        && s[3] == KERN_SUCCESS as u64;
    let delivered = s[6] == KERN_SUCCESS as u64 && s[4] < s[5] && s[7] >= s[5]
        && s[8] & (1 << 29) != 0 && irq == 1 && exit == 0;
    let cooperative = p[6] == KERN_SUCCESS as u64 && p[9] == 1 && p[4] <= p[10] && p[10] < p[5]
        && p[7] >= p[5] && p[8] & (1 << 29) != 0 && peer_irq == 1 && peer_exit == 0;
    fn label(pass: bool) -> &'static str { if pass { "PASS" } else { "FAIL" } }
    crate::println!("[wait] WAIT-1: {} ratio={}/{} invalid={} past={}", label(timebase), n, d, s[2], s[3]);
    crate::println!("[wait] WAIT-2: {} before={} deadline={} after={} irq={} status={}", label(delivered), s[4], s[5], s[7], irq, s[6]);
    crate::println!("[wait] WAIT-3: {} peer={} deadline={} after={} irq={}", label(cooperative), p[10], p[5], p[7], peer_irq);
    crate::println!("[wait] Mach deadline wait: {}", label(timebase && delivered && cooperative));
}
