//! KBLKFS1, a flat read-only bring-up volume backed by actual virtio sectors.
//! This project-local test format is not HFS+, APFS, or an Apple root image.
//! Licence: MIT OR Apache-2.0.

use crate::abi::errno;
use crate::drivers::virtio_blk::{Disk, SECTOR};

pub(super) const VOLUMES: &[u8] = b"Volumes";
pub(super) const VOLUME: &[u8] = b"KitDisk";
pub(super) const MOUNT: &[u8] = b"/Volumes/KitDisk";

const MAGIC: &[u8; 8] = b"KBLKFS1\0";
const ENTRY_SIZE: usize = 64;
const TABLE_OFFSET: usize = 16;
const NAME_BYTES: usize = 40;
const MAX_ENTRIES: usize = (SECTOR - TABLE_OFFSET) / ENTRY_SIZE;

#[derive(Clone, Copy)]
struct Entry {
    name: [u8; NAME_BYTES],
    name_len: usize,
    lba: u64,
    len: u64,
}
const EMPTY: Entry = Entry { name: [0; NAME_BYTES], name_len: 0, lba: 0, len: 0 };
struct Volume {
    disk: Disk,
    files: [Entry; MAX_ENTRIES],
    count: usize,
}

static mut VOLUME_STATE: Option<Volume> = None;

// The boot CPU installs the volume once. It services all VFS calls with IRQs
// masked; device completion is polled and cannot reenter a VFS operation.
unsafe fn state() -> &'static mut Option<Volume> {
    &mut *core::ptr::addr_of_mut!(VOLUME_STATE)
}

pub(super) fn mounted() -> bool {
    // SAFETY: the masked boot CPU owns the only volume.
    unsafe { state().is_some() }
}

pub(super) fn count() -> usize {
    // SAFETY: the masked boot CPU owns the only volume.
    unsafe { state().as_ref().map_or(0, |v| v.count) }
}

fn entry(slot: u8) -> Option<Entry> {
    // SAFETY: copy the metadata; never retain a reference across disk I/O.
    let volume = unsafe { state().as_ref() }?;
    if slot as usize >= volume.count { return None; }
    Some(volume.files[slot as usize])
}

pub(super) fn name(slot: u8) -> Option<crate::vfs::Name> {
    let entry = entry(slot)?;
    let mut name = crate::vfs::Name::new();
    name.set(&entry.name[..entry.name_len]).then_some(name)
}

pub(super) fn find(name: &[u8]) -> Option<u8> {
    (0..count() as u8).find(|&i| {
        entry(i).is_some_and(|e| &e.name[..e.name_len] == name)
    })
}

pub(super) fn size(slot: u8) -> Option<u64> {
    Some(entry(slot)?.len)
}

/// On I/O failure before copying any bytes return EIO. A partial transfer is a
/// successful short read that lets the caller retry from the next byte.
pub(super) fn read(slot: u8, off: u64, out: &mut [u8]) -> Result<usize, i32> {
    let e = entry(slot).ok_or(errno::ENOENT)?;
    let want = e.len.saturating_sub(off).min(out.len() as u64) as usize;
    if want == 0 { return Ok(0); }
    // SAFETY: no other VFS call or device IRQ can access this single queue.
    let disk = &mut unsafe { state().as_mut() }.ok_or(errno::EIO)?.disk;
    let mut sector = [0; SECTOR];
    let mut done = 0;
    while done < want {
        let p = off + done as u64;
        let lba = e.lba + p / SECTOR as u64;
        let from = (p % SECTOR as u64) as usize;
        let len = (SECTOR - from).min(want - done);
        if disk.read_sector(lba, &mut sector).is_err() {
            return if done == 0 { Err(errno::EIO) } else { Ok(done) };
        }
        out[done..done + len].copy_from_slice(&sector[from..from + len]);
        done += len;
    }
    Ok(done)
}

fn u64_at(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

fn parse(header: &[u8; SECTOR], capacity: u64) -> Option<([Entry; MAX_ENTRIES], usize)> {
    let count = u16::from_le_bytes([header[8], header[9]]) as usize;
    if count == 0 || count > MAX_ENTRIES || header[10..TABLE_OFFSET].iter().any(|&b| b != 0) {
        return None;
    }
    let mut entries = [EMPTY; MAX_ENTRIES];
    for i in 0..count {
        let p = TABLE_OFFSET + ENTRY_SIZE * i;
        let bytes = &header[p..p + NAME_BYTES];
        let nl = bytes.iter().position(|&b| b == 0)?;
        let name = &bytes[..nl];
        if name.is_empty() || name == b"." || name == b".." || bytes[nl..].iter().any(|&b| b != 0)
            || !name.iter().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b))
            || header[p + 56..p + 64].iter().any(|&b| b != 0)
        {
            return None;
        }
        let mut e = EMPTY;
        e.name[..nl].copy_from_slice(name);
        e.name_len = nl;
        e.lba = u64_at(header, p + 40);
        e.len = u64_at(header, p + 48);
        // Keep stat's signed size/block count representable as well.
        if e.lba == 0 || e.len > (i64::MAX as u64) - 511 { return None; }
        let end = e.lba.checked_add(e.len.div_ceil(SECTOR as u64))?;
        if e.lba >= capacity || end > capacity { return None; }
        for f in &entries[..i] {
            let earlier_end = f.lba + f.len.div_ceil(SECTOR as u64);
            if &f.name[..f.name_len] == name || (e.len != 0 && f.len != 0 && e.lba < earlier_end && f.lba < end) {
                return None;
            }
        }
        entries[i] = e;
    }
    Some((entries, count))
}

/// Called from the driver's existing boot self-test. A non-KBLKFS1 drive is
/// returned to the original block test after the identifying read.
pub(crate) fn try_mount(mut disk: Disk) -> Option<(Disk, [u8; SECTOR])> {
    let mut sector = [0; SECTOR];
    if let Err(err) = disk.read_sector(0, &mut sector) {
        crate::println!("[disk-vfs] sector zero: FAIL {:?}", err);
        return None;
    }
    if &sector[..MAGIC.len()] != MAGIC { return Some((disk, sector)); }
    let Some((files, count)) = parse(&sector, disk.capacity()) else {
        crate::println!("[disk-vfs] KBLKFS1 mount: REJECTED malformed metadata");
        return None;
    };
    if mounted() {
        crate::println!("[disk-vfs] KBLKFS1 mount: FAIL already mounted");
        return None;
    }
    // SAFETY: mount claims the boot CPU's unique, initialized queue.
    unsafe { *state() = Some(Volume { disk, files, count }); }
    crate::println!("[disk-vfs] KBLKFS1 mount: PASS /Volumes/KitDisk files={}", count);
    super::selftest::disk_volume();
    None
}
