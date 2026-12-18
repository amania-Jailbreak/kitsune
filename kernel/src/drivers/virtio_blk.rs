//! Modern virtio-mmio block transport for QEMU virt: one read-only split queue.
//! Only the boot CPU uses this driver; no interrupt, write, or hotplug support.
//! Licence: MIT OR Apache-2.0.

use core::arch::asm;
use core::ptr::{addr_of, addr_of_mut, read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, Ordering::Relaxed};
use crate::arch::cpu::{cntpct_el0, read_cntfrq_el0};

mod spec { include!(concat!(env!("OUT_DIR"), "/virtio_block_spec.rs")); }
use spec::{MMIO_BASE as BASE, *};

pub const MMIO_BASE: u64 = BASE as u64;
pub const MMIO_SIZE: u64 = STRIDE as u64 * TRANSPORTS as u64;
const Q: usize = QUEUE_LEN as usize;
pub const SECTOR: usize = SECTOR_BYTES as usize;

#[repr(C)]
#[derive(Clone, Copy)]
struct Desc { addr: u64, len: u32, flags: u16, next: u16 }
const EMPTY: Desc = Desc { addr: 0, len: 0, flags: 0, next: 0 };
const _: () = assert!(core::mem::size_of::<Desc>() == 16);
#[repr(C, align(16))]
struct Descs([Desc; Q]);
#[repr(C, align(2))]
struct Avail { flags: u16, idx: u16, ring: [u16; Q] }
#[repr(C)]
#[derive(Clone, Copy)]
struct Elem { id: u32, len: u32 }
#[repr(C, align(4))]
struct Used { flags: u16, idx: u16, ring: [Elem; Q] }
#[repr(C)]
struct Header { operation: u32, reserved: u32, sector: u64 }
const _: () = assert!(core::mem::size_of::<Header>() == 16);

static mut DESC: Descs = Descs([EMPTY; Q]);
static mut AVAIL: Avail = Avail { flags: NO_INTERRUPT as u16, idx: 0, ring: [0; Q] };
static mut USED: Used = Used { flags: 0, idx: 0, ring: [Elem { id: 0, len: 0 }; Q] };
static mut HEADER: Header = Header { operation: BLK_IN, reserved: 0, sector: 0 };
static mut DATA: [u8; SECTOR] = [0; SECTOR];
static mut STATUS: u8 = 0xff;
static CLAIMED: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure { Absent, Legacy, Claimed, Offline, Features, Queue, Capacity, OutOfRange, Timeout, Protocol, Io }

pub struct Disk { base: u64, capacity: u64, next: u16, healthy: bool, read_only: bool, #[cfg(feature="experimental-hfsplus-writer-test")] flush:bool }

fn barrier() {
    // SAFETY: order DMA descriptor, ring and Device MMIO loads and stores.
    unsafe { asm!("dmb sy", options(nostack, preserves_flags)) };
}

impl Disk {
    /// Take the only queue supported by this driver. Use from the masked boot
    /// CPU after the device window has been mapped.
    pub fn open() -> Result<Self, Failure> {
        let mut legacy = false;
        for base in (MMIO_BASE..MMIO_BASE + MMIO_SIZE).step_by(STRIDE as usize) {
            let mut disk = Disk { base, capacity: 0, next: 0, healthy: true, read_only: false, #[cfg(feature="experimental-hfsplus-writer-test")] flush:false };
            if disk.read(REG_MAGIC) != MAGIC_VALUE || disk.read(REG_DEVICE_ID) != BLOCK_DEVICE {
                continue;
            }
            if disk.read(REG_VERSION) != MODERN {
                legacy = true;
                continue;
            }
            if CLAIMED.swap(true, Relaxed) { return Err(Failure::Claimed); }
            disk.init()?;
            return Ok(disk);
        }
        Err(if legacy { Failure::Legacy } else { Failure::Absent })
    }

    pub fn is_read_only(&self) -> bool { self.read_only }

    pub fn capacity(&self) -> u64 { self.capacity }

    fn read(&self, off: u32) -> u32 {
        // SAFETY: this transport's register window is aligned and Device-mapped.
        unsafe { read_volatile((self.base + off as u64) as *const u32) }
    }
    fn write(&self, off: u32, value: u32) {
        // SAFETY: this transport's register window is aligned and Device-mapped.
        unsafe { write_volatile((self.base + off as u64) as *mut u32, value) }
    }
    fn address(&self, off: u32, address: u64) {
        self.write(off, address as u32);
        self.write(off + 4, (address >> 32) as u32);
    }
    fn fail(&mut self, why: Failure) -> Failure {
        self.healthy = false;
        // Do not reset or reuse this DMA memory after uncertain completion.
        self.write(STATUS_REG, self.read(STATUS_REG) | FAILED);
        why
    }

    fn init(&mut self) -> Result<(), Failure> {
        self.write(STATUS_REG, 0);
        if !bounded(|| self.read(STATUS_REG) == 0) { return Err(self.fail(Failure::Timeout)); }
        self.write(STATUS_REG, ACK);
        self.write(STATUS_REG, ACK | DRIVER);
        self.write(DEV_FEATURE_SEL, 1);
        if self.read(DEV_FEATURES) & VERSION_1_HIGH_BIT == 0 { return Err(self.fail(Failure::Features)); }
        self.write(DEV_FEATURE_SEL, 0);
        let ro = self.read(DEV_FEATURES) & BLK_RO_BIT;
        #[allow(unused_mut)] let mut features = ro;
        #[cfg(feature="experimental-hfsplus-writer-test")]
        {
            // OASIS Virtio 1.2 §§5.2.3, 5.2.6, writeback durability.
            const FLUSH_FEATURE:u32=1<<9;
            self.flush=ro==0 && self.read(DEV_FEATURES)&FLUSH_FEATURE!=0;
            if self.flush {features|=FLUSH_FEATURE;}
        }
        self.write(DRV_FEATURE_SEL, 0);
        self.write(DRV_FEATURES, features);
        self.write(DRV_FEATURE_SEL, 1);
        self.write(DRV_FEATURES, VERSION_1_HIGH_BIT);
        self.write(STATUS_REG, ACK | DRIVER | FEATURES_OK);
        if self.read(STATUS_REG) & FEATURES_OK == 0 { return Err(self.fail(Failure::Features)); }
        self.read_only = ro != 0;
        self.write(QUEUE_SEL, 0);
        if self.read(QUEUE_READY) != 0 || self.read(QUEUE_NUM_MAX) < QUEUE_LEN { return Err(self.fail(Failure::Queue)); }
        self.write(QUEUE_NUM, QUEUE_LEN);

        // These static DMA allocations are in coherent identity-mapped QEMU RAM.
        self.address(QUEUE_DESC, addr_of!(DESC) as u64);
        self.address(QUEUE_DRIVER, addr_of!(AVAIL) as u64);
        self.address(QUEUE_DEVICE, addr_of!(USED) as u64);
        barrier();
        self.write(QUEUE_READY, 1);
        for _ in 0..16 {
            let generation = self.read(CONFIG_GEN);
            let lo = self.read(CAPACITY_LO) as u64;
            let hi = self.read(CAPACITY_HI) as u64;
            if generation == self.read(CONFIG_GEN) {
                self.capacity = lo | (hi << 32);
                break;
            }
        }
        if self.capacity == 0 { return Err(self.fail(Failure::Capacity)); }
        self.write(STATUS_REG, ACK | DRIVER | FEATURES_OK | DRIVER_OK);
        if self.read(STATUS_REG) & (DRIVER_OK | NEEDS_RESET) != DRIVER_OK {
            return Err(self.fail(Failure::Offline));
        }
        Ok(())
    }

    /// Read one 512-byte sector. Refusals and failed completion leave out intact.
    pub fn read_sector(&mut self, number: u64, out: &mut [u8; SECTOR]) -> Result<(), Failure> {
        if !self.healthy { return Err(Failure::Offline); }
        if self.read(STATUS_REG) & NEEDS_RESET != 0 { return Err(self.fail(Failure::Offline)); }
        if number >= self.capacity { return Err(Failure::OutOfRange); }
        self.request(BLK_IN,number,Some(out),None)
    }

    #[cfg(feature="experimental-hfsplus-writer-test")]
    pub(crate) fn can_flush_writes(&self)->bool { self.flush && !self.read_only }
    #[cfg(feature="experimental-hfsplus-writer-test")]
    pub(crate) fn write_sector_test(&mut self, number:u64, sector:&[u8;SECTOR])->Result<(),Failure>{
        if !self.can_flush_writes(){return Err(Failure::Features)}
        if number>=self.capacity{return Err(Failure::OutOfRange)}
        self.request(1,number,None,Some(sector))
    }
    #[cfg(feature="experimental-hfsplus-writer-test")]
    pub(crate) fn flush_test(&mut self)->Result<(),Failure>{
        if !self.can_flush_writes(){return Err(Failure::Features)}
        self.request(4,0,None,None)
    }
    fn request(&mut self,op:u32,number:u64,read_out:Option<&mut[u8;SECTOR]>,write_in:Option<&[u8;SECTOR]>)->Result<(),Failure>{
        if !self.healthy { return Err(Failure::Offline); }
        if self.read(STATUS_REG) & NEEDS_RESET != 0 { return Err(self.fail(Failure::Offline)); }
        let max_written=if read_out.is_some(){SECTOR_BYTES+1}else{1};
        let slot = self.next as usize % Q;
        let after = self.next.wrapping_add(1);
        // SAFETY: only this exclusive handle submits. The queue was empty,
        // and the prior request transferred all buffers back before returning.
        unsafe {
            write_volatile(addr_of_mut!(HEADER), Header { operation: op, reserved: 0, sector: number });
            write_volatile(addr_of_mut!(STATUS), 0xff);
            let desc = addr_of_mut!(DESC.0).cast::<Desc>();
            write_volatile(desc, Desc { addr: addr_of!(HEADER) as u64, len: 16, flags: DESC_NEXT as u16, next: 1 });
            let has_data=read_out.is_some()||write_in.is_some();
            if let Some(data)=write_in {
                let dest=addr_of_mut!(DATA).cast::<u8>();
                for (i,&byte) in data.iter().enumerate(){write_volatile(dest.add(i),byte);}
            }
            if has_data{
                let flags=DESC_NEXT|if read_out.is_some(){DESC_WRITE}else{0};
                write_volatile(desc.add(1), Desc { addr: addr_of!(DATA) as u64, len: SECTOR_BYTES, flags: flags as u16, next: 2 });
            }
            write_volatile(desc.add(if has_data{2}else{1}), Desc { addr: addr_of!(STATUS) as u64, len: 1, flags: DESC_WRITE as u16, next: 0 });
            write_volatile(addr_of_mut!(AVAIL.ring).cast::<u16>().add(slot), 0);
            barrier();
            write_volatile(addr_of_mut!(AVAIL.idx), after);
        }
        barrier();
        self.write(QUEUE_NOTIFY, 0);
        // SAFETY: the device owns idx. Acquire before reading its other writes.
        if !bounded(|| unsafe { read_volatile(addr_of!(USED.idx)) } != self.next) {
            return Err(self.fail(Failure::Timeout));
        }
        barrier();
        // SAFETY: a used index was published; these are volatile DMA observations.
        let (idx, result, status) = unsafe {
            (read_volatile(addr_of!(USED.idx)),
             read_volatile(addr_of!(USED.ring).cast::<Elem>().add(slot)),
             read_volatile(addr_of!(STATUS)) as u32)
        };
        self.next = after;
        self.write(INT_ACK, self.read(INT_STATUS) & INT_ACK_MASK);
        if idx != after || result.id != 0 || result.len == 0 || result.len > max_written {
            return Err(self.fail(Failure::Protocol));
        }
        if status == BLK_IOERR || status == BLK_UNSUPP { return Err(Failure::Io); }
        if status != BLK_OK || result.len != max_written { return Err(self.fail(Failure::Protocol)); }
        // SAFETY: ownership returned with a valid descriptor and exact write count.
        if let Some(out)=read_out { unsafe {
            let data = addr_of!(DATA).cast::<u8>();
            for (i, byte) in out.iter_mut().enumerate() { *byte = read_volatile(data.add(i)); }
        }}
        Ok(())
    }
}

fn bounded(mut condition: impl FnMut() -> bool) -> bool {
    let start = cntpct_el0();
    let budget = (read_cntfrq_el0() / 2).max(1);
    for _ in 0..2_000_000 {
        if condition() { return true; }
        if cntpct_el0().wrapping_sub(start) >= budget { break; }
        core::hint::spin_loop();
    }
    condition()
}

fn fixture_matches(bytes: &[u8; SECTOR], sector: usize) -> bool {
    const MARKER: &[u8] = b"KITSUNE-BLOCK-v1";
    bytes.iter().enumerate().all(|(i, &actual)| {
        let expected = if sector == 0 && i < MARKER.len() { MARKER[i] }
            else { ((i * 31 + 7 + sector * 13) & 0xff) as u8 };
        actual == expected
    })
}

/// Built-in test for the explicit QEMU fixture. Absence of a block device
/// leaves a normal kernel boot unchanged.
pub fn selftest() {
    #[allow(unused_mut)] let mut disk = match Disk::open() {
        Ok(disk) => disk,
        Err(Failure::Absent) => {
            crate::println!("[blk] modern virtio-blk: not run (no block device)");
            return;
        }
        Err(Failure::Legacy) => {
            crate::println!("[blk] modern virtio-blk: not run (legacy transport)");
            return;
        }
        Err(err) => {
            crate::println!("[blk] BLK-1: FAIL setup={:?}", err);
            crate::println!("[blk] modern virtio-blk: FAIL");
            return;
        }
    };
    crate::println!("[blk] BLK-1: PASS base={:#x} capacity={}", disk.base, disk.capacity());
    #[cfg(feature="experimental-hfsplus-journal-replay-test")]
    if crate::vfs::hfsplus_journal_replay_probe::run(&mut disk) {return;}
    #[cfg(feature="experimental-hfsplus-journal-audit")]
    if crate::vfs::hfsplus_journal_probe::run(&mut disk) {return;}
    #[cfg(all(feature="experimental-hfsplus-writer-test",not(feature="experimental-hfsplus-vfs-write-test")))]
    if crate::vfs::hfsplus_writer_probe::run(&mut disk) {return;}
    #[cfg(feature = "experimental-hfsplus-root")]
    { crate::vfs::hfsplus_root::mount_at_boot(disk); return; }
    #[cfg(not(feature = "experimental-hfsplus-root"))]
    ordinary_selftest(disk);
}

#[cfg(not(feature = "experimental-hfsplus-root"))]
fn ordinary_selftest(disk: Disk) {
    let Some((mut disk, sector0)) = crate::vfs::disk::try_mount(disk) else { return; };
    if !fixture_matches(&sector0, 0) && crate::vfs::probe_hfsplus(&mut disk) { return; }
    let mut sector1 = [0x5a; SECTOR];
    let b = disk.read_sector(1, &mut sector1);
    let reads = b.is_ok() && disk.next == 2
        && fixture_matches(&sector0, 0) && fixture_matches(&sector1, 1);
    crate::println!("[blk] BLK-2: {} sector0=Ok(()) sector1={:?} completed={}", if reads {"PASS"} else {"FAIL"}, b, disk.next);

    let next = disk.next;
    let mut untouched = [0x5a; SECTOR];
    let outside = disk.read_sector(disk.capacity(), &mut untouched);
    let boundary = outside == Err(Failure::OutOfRange) && untouched == [0x5a; SECTOR] && next == disk.next;
    crate::println!("[blk] BLK-3: {} outside={:?} completed={}", if boundary {"PASS"} else {"FAIL"}, outside, disk.next);
    crate::println!("[blk] modern virtio-blk: {}", if reads && boundary {"PASS"} else {"FAIL"});
}
