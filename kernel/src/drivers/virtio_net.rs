//! Polled modern virtio-net for QEMU virt; one RX and one TX buffer.
//! Hardware protocol: OASIS VirtIO 1.2, sections 2.7, 4.2, 5.1.
use core::arch::asm;
use core::ptr::{addr_of_mut, read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, Ordering};
use crate::arch::cpu::{cntpct_el0, read_cntfrq_el0};
use super::virtio_blk::{MMIO_BASE, MMIO_SIZE};

const HEADER: usize = 12;
const FRAME: usize = 1514;
const LEN: usize = HEADER + FRAME;
const STATUS: u64 = 0x70;
const READY: u32 = 1 | 2 | 8 | 4;
const FAILED: u32 = 128;
const NEEDS_RESET: u32 = 64;
const MAC: u32 = 1 << 5;
const LINK: u32 = 1 << 16;

#[repr(C, align(16))]
struct Desc { addr: u64, len: u32, flags: u16, next: u16 }
#[repr(C)]
struct Avail { flags: u16, idx: u16, elem: u16 }
#[derive(Clone, Copy)]
#[repr(C)]
struct Elem { id: u32, len: u32 }
#[repr(C)]
struct Used { flags: u16, idx: u16, elem: Elem }
struct Queue { desc: Desc, avail: Avail, used: Used, data: [u8; LEN] }
impl Queue {
    const ZERO: Self = Self { desc: Desc { addr: 0, len: 0, flags: 0, next: 0 },
        avail: Avail { flags: 1, idx: 0, elem: 0 },
        used: Used { flags: 0, idx: 0, elem: Elem { id: 0, len: 0 } },
        data: [0; LEN] };
}
static mut RX: Queue = Queue::ZERO;
static mut TX: Queue = Queue::ZERO;
static CLAIMED: AtomicBool = AtomicBool::new(false);
#[derive(Debug)]
enum Error { Absent, Legacy, Claimed, Features, Config, LinkDown, Queue, Timeout, Protocol }
struct Nic { base: u64, mac: [u8; 6], has_link: bool, rx: u16, tx: u16 }

fn barrier() { unsafe { asm!("dmb sy", options(nostack, preserves_flags)); } }
fn bounded(mut f: impl FnMut() -> bool) -> bool {
    let start = cntpct_el0();
    let limit = read_cntfrq_el0().max(1);
    for _ in 0..12_000_000 {
        if f() { return true; }
        if cntpct_el0().wrapping_sub(start) >= limit { break; }
        core::hint::spin_loop();
    }
    false
}
impl Nic {
    fn open() -> Result<Self, Error> {
        let mut legacy = false;
        for base in (MMIO_BASE..MMIO_BASE + MMIO_SIZE).step_by(0x200) {
            let mut nic = Self { base, mac: [0; 6], has_link: false, rx: 0, tx: 0 };
            if nic.reg(0) != 0x74726976 || nic.reg(8) != 1 { continue; }
            if nic.reg(4) != 2 { legacy = true; continue; }
            if CLAIMED.swap(true, Ordering::Relaxed) { return Err(Error::Claimed); }
            if let Err(error) = nic.init() {
                nic.poison();
                let _ = nic.quiesce();
                return Err(error);
            }
            return Ok(nic);
        }
        Err(if legacy { Error::Legacy } else { Error::Absent })
    }
    fn reg(&self, off: u64) -> u32 { unsafe { read_volatile((self.base + off) as *const u32) } }
    fn set(&self, off: u64, n: u32) { unsafe { write_volatile((self.base + off) as *mut u32, n); } }
    fn reg_byte(&self, off: u64) -> u8 { unsafe { read_volatile((self.base + off) as *const u8) } }
    fn addr(&self, off: u64, ptr: u64) { self.set(off, ptr as u32); self.set(off + 4, (ptr >> 32) as u32); }
    fn quiesce(&self) -> bool {
        self.set(STATUS, 0);
        bounded(|| self.reg(STATUS) == 0)
    }
    fn poison(&self) { self.set(STATUS, self.reg(STATUS) | FAILED); }
    fn live(&self) -> bool { self.reg(STATUS) & (READY | NEEDS_RESET | FAILED) == READY }
    fn init(&mut self) -> Result<(), Error> {
        self.set(STATUS, 0);
        if !bounded(|| self.reg(STATUS) == 0) { return Err(Error::Timeout); }
        self.set(STATUS, 1);
        self.set(STATUS, 3);
        self.set(0x14, 1);
        if self.reg(0x10) & 1 == 0 { return Err(Error::Features); }
        self.set(0x14, 0);
        let features = self.reg(0x10) & (MAC | LINK);
        if features & MAC == 0 { return Err(Error::Features); }
        self.has_link = features & LINK != 0;
        self.set(0x24, 1);
        self.set(0x20, 1);
        self.set(0x24, 0);
        self.set(0x20, features);
        self.set(STATUS, 11);
        if self.reg(STATUS) & 8 == 0 { return Err(Error::Features); }
        let (mac, link) = self.config()?;
        if mac == [0; 6] || mac[0] & 1 != 0 { return Err(Error::Config); }
        self.mac = mac;
        if link == Some(false) { return Err(Error::LinkDown); }
        self.setup(0, addr_of_mut!(RX))?;
        self.setup(1, addr_of_mut!(TX))?;
        self.set(STATUS, READY);
        if !self.live() { return Err(Error::Protocol); }
        barrier();
        self.set(0x50, 0);
        Ok(())
    }
    fn config(&self) -> Result<([u8; 6], Option<bool>), Error> {
        for _ in 0..16 {
            let gen = self.reg(0xfc);
            let mut mac = [0; 6];
            for (i, b) in mac.iter_mut().enumerate() { *b = self.reg_byte(0x100 + i as u64); }
            let link = self.has_link.then(|| unsafe { read_volatile((self.base + 0x106) as *const u16) } & 1 != 0);
            if gen == self.reg(0xfc) { return Ok((mac, link)); }
        }
        Err(Error::Config)
    }
    fn setup(&self, index: u32, q: *mut Queue) -> Result<(), Error> {
        self.set(0x30, index);
        if self.reg(0x44) != 0 || self.reg(0x34) == 0 { return Err(Error::Queue); }
        self.set(0x38, 1);
        unsafe {
            self.addr(0x80, addr_of_mut!((*q).desc) as u64);
            self.addr(0x90, addr_of_mut!((*q).avail) as u64);
            self.addr(0xa0, addr_of_mut!((*q).used) as u64);
            if index == 0 {
                write_volatile(addr_of_mut!((*q).desc), Desc { addr: addr_of_mut!((*q).data) as u64, len: LEN as u32, flags: 2, next: 0 });
                barrier();
                write_volatile(addr_of_mut!((*q).avail.idx), 1);
            }
        }
        barrier();
        self.set(0x44, 1);
        Ok(())
    }
    fn ack(&self) { self.set(0x64, self.reg(0x60) & 3); }
    fn tx(&mut self, frame: &[u8]) -> Result<(), Error> {
        if !self.live() || !(14..=FRAME).contains(&frame.len()) { return Err(Error::Protocol); }
        let next = self.tx.wrapping_add(1);
        unsafe {
            let data = addr_of_mut!(TX.data).cast::<u8>();
            for (i, b) in [0; HEADER].into_iter().chain(frame.iter().copied()).enumerate() {
                write_volatile(data.add(i), b);
            }
            write_volatile(addr_of_mut!(TX.desc), Desc { addr: data as u64, len: (HEADER + frame.len()) as u32, flags: 0, next: 0 });
            barrier();
            write_volatile(addr_of_mut!(TX.avail.idx), next);
        }
        barrier();
        self.set(0x50, 1);
        if !bounded(|| unsafe { read_volatile(addr_of_mut!(TX.used.idx)) } != self.tx || !self.live()) {
            self.poison();
            return Err(Error::Timeout);
        }
        barrier();
        if !self.live() || unsafe { read_volatile(addr_of_mut!(TX.used.idx)) != next || read_volatile(addr_of_mut!(TX.used.elem)).id != 0 } {
            self.poison();
            return Err(Error::Protocol);
        }
        self.tx = next;
        self.ack();
        Ok(())
    }
    fn rx(&mut self, out: &mut [u8; FRAME]) -> Result<Option<usize>, Error> {
        if !self.live() { return Err(Error::Protocol); }
        let idx = unsafe { read_volatile(addr_of_mut!(RX.used.idx)) };
        if idx == self.rx { return Ok(None); }
        barrier();
        let elem = unsafe { read_volatile(addr_of_mut!(RX.used.elem)) };
        let valid = idx == self.rx.wrapping_add(1) && elem.id == 0 &&
            ((HEADER + 14)..=LEN).contains(&(elem.len as usize));
        if !valid { self.poison(); return Err(Error::Protocol); }
        let n = elem.len as usize - HEADER;
        let has_offload = unsafe {
            let data = addr_of_mut!(RX.data).cast::<u8>();
            let offload = read_volatile(data) != 0 || read_volatile(data.add(1)) != 0;
            if !offload {
                for (i, b) in out[..n].iter_mut().enumerate() { *b = read_volatile(data.add(HEADER + i)); }
            }
            offload
        };
        self.rx = idx;
        barrier();
        unsafe { write_volatile(addr_of_mut!(RX.avail.idx), idx.wrapping_add(1)); }
        barrier();
        self.set(0x50, 0);
        self.ack();
        Ok((!has_offload).then_some(n))
    }
}

mod probe;
pub(crate) mod admin;
mod dhcp;
pub(crate) mod udp;
pub(crate) mod tcp;
pub(crate) mod sockopt;
pub fn selftest() {
    if admin::enabled() { return; }
    start();
}
pub fn prepare_admin() {
    if admin::enabled() { start(); }
}
fn start() {
    match Nic::open() {
        Ok(mut nic) => {
            crate::println!("[net] modern virtio-net base={:#x} mac={:02x?} link={:?}", nic.base, nic.mac, nic.config().ok().and_then(|x| x.1));
            if admin::enabled() {
                admin::attach(nic);
                return;
            }
            if option_env!("KITSUNE_NET_PROBE") == Some("1") {
                match probe::exchange(&mut nic) {
                    Ok(()) => crate::println!("[net] NET-1: PASS ARP and UDP request/reply"),
                    Err(e) => crate::println!("[net] NET-1: FAIL {:?}", e),
                }
            }
            // No persistent stack owns these queues yet; stop DMA after the bounded boot probe.
            // CLAIMED stays set and buffers are never reused in this boot, even on timeout.
            if !nic.quiesce() {
                crate::println!("[net] device reset not acknowledged; DMA arena quarantined");
            }
        }
        Err(Error::Absent) => {}
        Err(e) => crate::println!("[net] modern virtio-net unavailable: {:?}", e),
    }
}
