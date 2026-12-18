//! Process-local anonymous pipes; cooperative reads/writes never block.
//! Licence: MIT OR Apache-2.0.
use crate::abi::errno;
use crate::exec::space;
use crate::mm::{uaccess::{self, Access}, vm};

const CAPACITY: usize = 4096;
const SLOTS: usize = 4;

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
static mut PIPES: [[Pipe; SLOTS]; space::COUNT] = [const { [const { EMPTY }; SLOTS] }; space::COUNT];

fn table() -> &'static mut [Pipe; SLOTS] {
    // One CPU; syscall data transfers execute with IRQs masked.
    unsafe { &mut (*core::ptr::addr_of_mut!(PIPES))[space::current()] }
}

pub(super) fn allocate() -> Option<usize> {
    let at = table().iter().position(|p| !p.reader && !p.writer)?;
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

pub(super) fn reset() {
    for p in table() {
        p.reader = false;
        p.writer = false;
        p.len = 0;
        p.head = 0;
    }
}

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
    if free == 0 || (count <= CAPACITY as u64 && count > free as u64) {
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
