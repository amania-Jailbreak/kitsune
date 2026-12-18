//! Single-CPU polled modern VirtIO MMIO entropy driver, OASIS VirtIO 1.2
//! sections 2.7, 4.2 and 5.4. Host VMM/backend is the randomness trust anchor.
use super::virtio_blk::{MMIO_BASE, MMIO_SIZE};
use crate::arch::cpu::{cntpct_el0, read_cntfrq_el0};
use core::arch::asm;
use core::ptr::{addr_of_mut, read_volatile, write_volatile};

pub const MAX: usize = 256;
const STATUS: u64 = 0x70;
const READY: u32 = 1 | 2 | 4 | 8;
const FAILED: u32 = 128;
const NEEDS_RESET: u32 = 64;

#[repr(C, align(16))]
struct Desc { address: u64, len: u32, flags: u16, next: u16 }
#[repr(C)]
struct Available { flags: u16, index: u16, entry: u16 }
#[repr(C)]
struct Used { flags: u16, index: u16, id: u32, len: u32 }
static mut DESC: Desc = Desc { address: 0, len: 0, flags: 0, next: 0 };
static mut AVAIL: Available = Available { flags: 1, index: 0, entry: 0 };
static mut USED: Used = Used { flags: 0, index: 0, id: 0, len: 0 };
static mut DATA: [u8; MAX] = [0; MAX];

struct Device { base: u64, next: u16, healthy: bool }
static mut DEVICE: Option<Device> = None;
static mut BOOT_CHECKED: bool = false;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure { Unavailable, Io }

fn barrier() { unsafe { asm!("dmb sy", options(nostack, preserves_flags)); } }
fn within(start: u64, ticks: u64) -> bool { cntpct_el0().wrapping_sub(start) < ticks }
fn budget() -> u64 { (read_cntfrq_el0() / 4).max(1) }

pub fn erase(bytes: &mut [u8]) {
    for byte in bytes {
        // Keep the temporary secret wipe observable to the compiler.
        unsafe { write_volatile(byte, 0); }
    }
}

/// Called on the boot CPU after MMU setup, before a payload is executed.
pub fn init_boot() {
    // No interrupt path or other CPU accesses the queue or handle.
    unsafe {
        if *addr_of_mut!(BOOT_CHECKED) { return; }
        *addr_of_mut!(BOOT_CHECKED) = true;
    }
    for base in (MMIO_BASE..MMIO_BASE + MMIO_SIZE).step_by(0x200) {
        let mut dev = Device { base, next: 0, healthy: false };
        if dev.read(0) != 0x74726976 || dev.read(4) != 2 || dev.read(8) != 4 { continue; }
        if dev.initialize().is_ok() {
            crate::println!("[rng] modern virtio-rng ready base={:#x}", base);
            unsafe { *addr_of_mut!(DEVICE) = Some(dev); }
        } else {
            dev.fail();
            unsafe { *addr_of_mut!(DEVICE) = Some(dev); }
            crate::println!("[rng] modern virtio-rng setup failed");
        }
        return;
    }
    crate::println!("[rng] modern virtio-rng absent; no entropy fallback");
}

/// Exact-length trusted backend read. Returns no partial output on failure.
/// This consumes device bytes directly; it is not an in-kernel PRNG or a source
/// of fresh entropy if the host/VMM supplies an untrusted backend.
pub fn fill_exact(out: &mut [u8]) -> Result<(), Failure> {
    if out.is_empty() { return Ok(()); }
    if out.len() > MAX { return Err(Failure::Io); }
    let dev = unsafe { (&mut *addr_of_mut!(DEVICE)).as_mut() }.ok_or(Failure::Unavailable)?;
    let mut staging = [0; MAX];
    let result = dev.fill(&mut staging[..out.len()]);
    if result.is_ok() { out.copy_from_slice(&staging[..out.len()]); }
    erase(&mut staging);
    result
}

impl Device {
    fn read(&self, offset: u64) -> u32 { unsafe { read_volatile((self.base + offset) as *const u32) } }
    fn write(&self, offset: u64, value: u32) { unsafe { write_volatile((self.base + offset) as *mut u32, value); } }
    fn address(&self, off: u64, address: u64) {
        self.write(off, address as u32);
        self.write(off + 4, (address >> 32) as u32);
    }
    fn live(&self) -> bool { self.healthy && self.read(STATUS) & (READY | NEEDS_RESET | FAILED) == READY }
    fn fail(&mut self) -> Failure {
        self.healthy = false;
        // DMA may still own the buffer. Quarantine the request state until the VM ends.
        self.write(STATUS, self.read(STATUS) | FAILED);
        Failure::Io
    }
    fn initialize(&mut self) -> Result<(), Failure> {
        self.write(STATUS, 0);
        let start = cntpct_el0();
        let max = budget();
        for _ in 0..4_000_000 {
            if self.read(STATUS) == 0 || !within(start, max) { break; }
            core::hint::spin_loop();
        }
        if self.read(STATUS) != 0 { return Err(Failure::Io); }
        self.write(STATUS, 1);
        self.write(STATUS, 3);
        self.write(0x14, 1);
        if self.read(0x10) & 1 == 0 { return Err(Failure::Io); }
        self.write(0x24, 0);
        self.write(0x20, 0);
        self.write(0x24, 1);
        self.write(0x20, 1); // VIRTIO_F_VERSION_1 only.
        self.write(STATUS, 11);
        if self.read(STATUS) & 8 == 0 { return Err(Failure::Io); }
        self.write(0x30, 0);
        if self.read(0x44) != 0 || self.read(0x34) == 0 { return Err(Failure::Io); }
        self.write(0x38, 1);
        self.address(0x80, addr_of_mut!(DESC) as u64);
        self.address(0x90, addr_of_mut!(AVAIL) as u64);
        self.address(0xa0, addr_of_mut!(USED) as u64);
        barrier();
        self.write(0x44, 1);
        self.write(STATUS, READY);
        self.healthy = true;
        if self.live() { Ok(()) } else { Err(Failure::Io) }
    }
    fn fill(&mut self, staging: &mut [u8]) -> Result<(), Failure> {
        let start = cntpct_el0();
        let max = budget();
        let mut done = 0;
        while done < staging.len() {
            if !self.live() { return Err(Failure::Io); }
            if !within(start, max) { return Err(self.fail()); }
            let remaining = staging.len() - done;
            let expected = self.next.wrapping_add(1);
            unsafe {
                write_volatile(addr_of_mut!(DESC), Desc {
                    address: addr_of_mut!(DATA) as u64, len: remaining as u32, flags: 2, next: 0
                });
                barrier();
                write_volatile(addr_of_mut!(AVAIL.index), expected);
            }
            barrier();
            self.write(0x50, 0);
            let mut idx = self.next;
            // Overall budget across shorts, with a second hard iteration ceiling.
            for _ in 0..4_000_000 {
                idx = unsafe { read_volatile(addr_of_mut!(USED.index)) };
                if idx != self.next || !within(start, max) || !self.live() { break; }
                core::hint::spin_loop();
            }
            if idx != expected || !self.live() { return Err(self.fail()); }
            barrier();
            let (id, n) = unsafe {
                (read_volatile(addr_of_mut!(USED.id)), read_volatile(addr_of_mut!(USED.len)) as usize)
            };
            if id != 0 || n == 0 || n > remaining || !self.live() {
                return Err(self.fail());
            }
            self.next = expected;
            unsafe {
                let ptr = addr_of_mut!(DATA).cast::<u8>();
                for i in 0..n {
                    staging[done + i] = read_volatile(ptr.add(i));
                    write_volatile(ptr.add(i), 0);
                }
            }
            done += n;
            self.write(0x64, self.read(0x60) & 3);
        }
        Ok(())
    }
}
