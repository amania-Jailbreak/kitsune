//! Embedded file table: the smallest VFS that lets a real dynamic linker try.
//!
//! There is no disk, no vnode layer and no vnode-backed `mmap` in this kernel.
//! What exists is a read-only table of images the kernel itself carries
//! (`exec::dyld::embedded_files`) plus, when a build staged one, the external
//! payload tree (`exec::payload`): the dynamic linker, the main executable and
//! `/dev/null`. `open`/`pread`/`fstat`/`close` are served from that table so a
//! user-space loader can stat and read the same bytes the kernel loaded, and any
//! other path fails with `ENOENT` — which is exactly what a missing
//! `libSystem.B.dylib` has to look like from user space.
//!
//! Descriptors are indices into a small static table; the kernel is single-core
//! and the syscall path runs with interrupts masked, so plain statics suffice.
//!
//! Licence: MIT OR Apache-2.0.

/// First descriptor number handed out (0/1/2 stay the console).
pub const FIRST_FD: i32 = 3;
/// Number of concurrent descriptors.
pub const MAX_FDS: usize = 8;

#[derive(Clone, Copy)]
struct OpenFile {
    open: bool,
    data: &'static [u8],
    pos: u64,
}

const CLOSED: OpenFile = OpenFile {
    open: false,
    data: &[],
    pos: 0,
};

static mut FILES: [OpenFile; MAX_FDS] = [CLOSED; MAX_FDS];

#[inline]
fn table() -> &'static mut [OpenFile; MAX_FDS] {
    // SAFETY: single-core kernel, interrupts masked on the syscall path; the
    // table is only touched from the syscall handlers.
    unsafe { &mut *core::ptr::addr_of_mut!(FILES) }
}

#[inline]
fn index_of(fd: i32) -> Option<usize> {
    let idx = fd - FIRST_FD;
    if idx < 0 || idx as usize >= MAX_FDS {
        return None;
    }
    let i = idx as usize;
    if table()[i].open {
        Some(i)
    } else {
        None
    }
}

/// Find a file by path.
///
/// The external payload tree staged from `KITSUNE_PAYLOAD_DIR` is searched
/// first (`exec::payload`), then the images `build.rs` generates
/// (`exec::dyld::embedded_files`). An empty payload bundle leaves the lookup
/// exactly as before.
pub fn lookup(path: &str) -> Option<&'static [u8]> {
    if let Some(data) = crate::exec::payload::lookup(path) {
        return Some(data);
    }
    crate::exec::dyld::embedded_files()
        .iter()
        .find(|(p, _)| *p == path)
        .map(|(_, d)| *d)
}

/// Open `path`; returns a descriptor or an errno.
pub fn open(path: &str) -> Result<i32, i32> {
    let data = lookup(path).ok_or(crate::abi::errno::ENOENT)?;
    let files = table();
    for (i, slot) in files.iter_mut().enumerate() {
        if !slot.open {
            *slot = OpenFile {
                open: true,
                data,
                pos: 0,
            };
            return Ok(FIRST_FD + i as i32);
        }
    }
    Err(crate::abi::errno::EMFILE)
}

/// Close a descriptor.
pub fn close(fd: i32) -> Result<(), i32> {
    match index_of(fd) {
        Some(i) => {
            table()[i] = CLOSED;
            Ok(())
        }
        None => Err(crate::abi::errno::EBADF),
    }
}

/// Size of the file behind `fd`.
pub fn size(fd: i32) -> Result<u64, i32> {
    match index_of(fd) {
        Some(i) => Ok(table()[i].data.len() as u64),
        None => Err(crate::abi::errno::EBADF),
    }
}

/// Read at an absolute offset (does not move the cursor).
pub fn read_at(fd: i32, off: u64, out: &mut [u8]) -> Result<usize, i32> {
    let i = index_of(fd).ok_or(crate::abi::errno::EBADF)?;
    let data = table()[i].data;
    if off >= data.len() as u64 {
        return Ok(0);
    }
    let start = off as usize;
    let n = core::cmp::min(out.len(), data.len() - start);
    out[..n].copy_from_slice(&data[start..start + n]);
    Ok(n)
}
