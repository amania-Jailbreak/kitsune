//! Shared anonymous pipes. Raw FIFO transfers never block here; the
//! supervisor may defer a BSD read until the FIFO can make progress.
//! Licence: MIT OR Apache-2.0.
use crate::abi::errno;
use crate::exec::space;
use crate::mm::{uaccess::{self, Access}, vm};

const CAPACITY: usize = 4096;
const BASE_SLOTS: usize = 4;
const SLOTS: usize = if crate::exec::payload::ORDINARY_SUPERVISOR { 8 } else { BASE_SLOTS };

#[derive(Clone, Copy)]
pub(super) struct End {
    pub(super) slot: usize,
    pub(super) writer: bool,
}
struct Pipe {
    reader: bool,
    writer: bool,
    head: usize,
    len: usize,
    bytes: [u8; CAPACITY],
}
const EMPTY: Pipe = Pipe { reader: false, writer: false, head: 0, len: 0, bytes: [0; CAPACITY] };
const TOTAL: usize = SLOTS * space::COUNT;
static mut PIPES: [Pipe; TOTAL] = [const { EMPTY }; TOTAL];

fn table() -> &'static mut [Pipe; TOTAL] {
    // One CPU; syscall data transfers execute with IRQs masked.
    unsafe { &mut *core::ptr::addr_of_mut!(PIPES) }
}

pub(super) fn allocate() -> Option<usize> {
    // Preserve the per-creator slot limit. An inherited endpoint may keep
    // its creator's slot occupied after the creator has closed its own fd.
    let start = space::current() * SLOTS;
    let limit = if crate::syscall::child::ordinary_profile() { SLOTS } else { BASE_SLOTS };
    let at = (start..start + limit).find(|&i| !table()[i].reader && !table()[i].writer)?;
    let p = &mut table()[at];
    p.reader = true;
    p.writer = true;
    p.head = 0;
    p.len = 0;
    Some(at)
}

pub(super) fn close(end: End) {
    let p = &mut table()[end.slot];
    if end.writer { p.writer = false; } else { p.reader = false; }
    if !p.reader && !p.writer { p.head = 0; p.len = 0; }
}

pub(super) fn metadata(end: End) -> (u64, i64) {
    (end.slot as u64 + 1, table()[end.slot].len as i64)
}

pub(super) fn readable(slot: usize) -> bool {
    let p = &table()[slot];
    p.len != 0 || !p.writer
}

fn write_ready(p: &Pipe, count: u64) -> bool {
    let free = CAPACITY - p.len;
    !p.reader || free != 0 && (count > CAPACITY as u64 || count <= free as u64)
}

pub(super) fn writable(slot: usize, count: u64) -> bool { write_ready(&table()[slot], count) }

pub(super) fn read(end: End, addr: u64, count: u64) -> Result<u64, i32> {
    if end.writer { return Err(errno::EBADF); }
    if count == 0 { return Ok(0); }
    let p = &mut table()[end.slot];
    if p.len == 0 {
        return if p.writer { Err(errno::EAGAIN) } else { Ok(0) };
    }
    let n = count.min(p.len as u64) as usize;
    if !uaccess::range_has(addr, n as u64, Access::ReadWrite) { return Err(errno::EFAULT); }
    let first = n.min(CAPACITY - p.head);
    if unsafe { vm::write_user(addr, &p.bytes[p.head..p.head + first]) } != Some(first)
        || unsafe { vm::write_user(addr + first as u64, &p.bytes[..n - first]) } != Some(n - first)
    {
        return Err(errno::EFAULT);
    }
    p.head = (p.head + n) % CAPACITY;
    p.len -= n;
    Ok(n as u64)
}

pub(super) fn write(end: End, addr: u64, count: u64) -> Result<u64, i32> {
    if !end.writer { return Err(errno::EBADF); }
    if count == 0 { return Ok(0); }
    let p = &mut table()[end.slot];
    if !p.reader { return Err(errno::EPIPE); }
    let free = CAPACITY - p.len;
    if !write_ready(p, count) {
        return Err(errno::EAGAIN);
    }
    let n = count.min(free as u64) as usize;
    if !uaccess::range_has(addr, n as u64, Access::Read) { return Err(errno::EFAULT); }
    let offset = (p.head + p.len) % CAPACITY;
    let first = n.min(CAPACITY - offset);
    if unsafe { vm::read_user(addr, &mut p.bytes[offset..offset + first]) } != Some(first)
        || unsafe { vm::read_user(addr + first as u64, &mut p.bytes[..n - first]) } != Some(n - first)
    {
        return Err(errno::EFAULT);
    }
    p.len += n;
    Ok(n as u64)
}

// Darwin POLLIN/POLLRDNORM, POLLOUT, POLLERR and POLLHUP.
pub(super) fn poll(end: End, events: u16) -> u16 {
    let p = &table()[end.slot];
    if end.writer {
        if !p.reader { 0x8 } else if p.len < CAPACITY { events & 0x4 } else { 0 }
    } else {
        (if p.len != 0 { events & 0x41 } else { 0 })
            | (if !p.writer { 0x10 } else { 0 })
    }
}
