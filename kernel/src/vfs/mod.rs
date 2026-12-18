//! The filesystem layer: a directory is an object, a descriptor is the base of a
//! relative name, and a refusal says which of the two failed.
//!
//! The contract is `specs/50_vfs_contract.jsonl`. This module owns the parts of
//! it that are the same for every call:
//!
//! * **name resolution** (`name_resolution/path_grammar`): one walk from either
//!   the mount table's root or a directory the caller names, the special
//!   components, the separator runs, the trailing-slash rule, the two length
//!   limits, and the error value of each way a walk can fail;
//! * **descriptors** (`descriptor_contract/directory_descriptor`): a table of
//!   open objects, one enumeration position per descriptor, a current directory
//!   whose initial value is the root, and the rule that a closed number answers
//!   `EBADF` to everything;
//! * **the mount table** (`mount_model/volume_table`): the one mount at `/`,
//!   which holds the tree `vfs::tree` presents, and the reserved surface above it.
//!
//! What is *not* here is the decision which refusal wins when two apply: that is
//! `refusal_order/decision_order`, and it is answered in `vfs::ops`, next to the
//! calls it orders. This module answers only what a walk itself decides, and a
//! caller that has a descriptor already has the answer of step 2.
//!
//! Licence: MIT OR Apache-2.0.

pub(crate) mod disk;
pub mod ops;
mod pipe;
pub mod selftest;
pub mod tree;
#[cfg(feature="experimental-tmpfs")]
mod tmpfs;

/// The values `build.rs` generates from the records, and the tree this build
/// places (`backend_contract/staging_tree`).
pub mod spec {
    include!(concat!(env!("OUT_DIR"), "/vfs_contract_spec.rs"));
}

use crate::abi::errno;

pub use tree::{Kind, Loc, Name, Obj};

/// The first descriptor number this layer hands out (0, 1 and 2 are the console,
/// `descriptor_contract/standard_descriptors`).
pub const FIRST_FD: i32 = 3;
/// The number of descriptors this layer can hold open at once.
pub const MAX_FDS: usize = 61;
/// The number of symbolic links one resolution may follow before it answers
/// `ELOOP` (`path_grammar.symbolic_links.depth`, this specification's default).
pub const LINK_DEPTH: u32 = 32;

/// One open object.
#[derive(Clone, Copy)]
struct Open {
    refs: u16,
    obj: Obj,
    pos: u64,
    index: u32,
    status: u32,
    pipe: Option<pipe::End>,
    udp: Option<u8>,
    tcp: bool,
    console: bool,
}

const VACANT: Open = Open {
    refs: 0,
    obj: Obj { kind: Kind::Dir, loc: tree::ROOT },
    pos: 0, index: 0, status: 0, pipe: None, udp: None, tcp: false, console: false,
};

#[derive(Clone, Copy)]
struct Descriptor {
    description: Option<usize>,
    flags: u32,
}
const CLOSED: Descriptor = Descriptor { description: None, flags: 0 };

use crate::exec::space;

// The boot CPU accesses these per-process tables with IRQs masked.
const FDS_PER_SPACE: usize = FIRST_FD as usize + MAX_FDS;
const DESCRIPTIONS: usize = FDS_PER_SPACE * space::COUNT;
const _: () = assert!(DESCRIPTIONS <= u16::MAX as usize);
// Descriptor references survive process switching; flags and fd numbers are
// still stored separately per address-space slot.
static mut FILES: [Open; DESCRIPTIONS] = [VACANT; DESCRIPTIONS];
static mut FDS: [[Descriptor; FDS_PER_SPACE]; space::COUNT] = [[CLOSED; FDS_PER_SPACE]; space::COUNT];
static mut WORKING_DIRS: [Loc; space::COUNT] = [tree::ROOT; space::COUNT];

#[cfg(feature="experimental-tmpfs")]
static mut UMASKS:[u16;space::COUNT]=[0o022;space::COUNT];

#[cfg(feature="experimental-tmpfs")]
fn umask_slot()->&'static mut u16 {
    unsafe { &mut (*core::ptr::addr_of_mut!(UMASKS))[space::current()] }
}

fn table() -> &'static mut [Open; DESCRIPTIONS] {
    unsafe { &mut *core::ptr::addr_of_mut!(FILES) }
}
static mut FD_INITIALIZED: [bool; space::COUNT] = [false; space::COUNT];
fn fds() -> &'static mut [Descriptor; FDS_PER_SPACE] {
    let slot = space::current();
    unsafe {
        let initialized = &mut (*core::ptr::addr_of_mut!(FD_INITIALIZED))[slot];
        let descriptors = &mut (*core::ptr::addr_of_mut!(FDS))[slot];
        if !*initialized {
            let files = table();
            for (n, d) in descriptors.iter_mut().take(FIRST_FD as usize).enumerate() {
                // Each supported descriptor slot corresponds to at most one
                // live description; this unopened map leaves three vacancies.
                let id = files.iter().position(|o| o.refs == 0).expect("console OFD capacity");
                files[id] = Open { refs: 1, status: u32::from(n != 0), console: true, ..VACANT };
                *d = Descriptor {
                    description: Some(id), flags: crate::abi::contract::console::OPEN_FLAGS as u32,
                };
            }
            *initialized = true;
        }
        descriptors
    }
}

/// A free VM slot must have no outstanding descriptor references.
pub(crate) fn descriptor_slot_empty(slot: usize) -> bool {
    unsafe { (*core::ptr::addr_of!(FDS))[slot].iter().all(|d| d.description.is_none()) }
}

/// Copy the parent fd map after memory cloning succeeds. No allocation is
/// necessary: a child inherits open descriptions, not new copies of them.
///
/// # Safety
/// Both slots must be valid and the destination must be empty. Boot CPU only.
pub(crate) unsafe fn inherit_descriptors(from: usize, into: usize) {
    assert!(from == space::current() && from != into && descriptor_slot_empty(into));
    let _ = fds();
    let fds = &mut *core::ptr::addr_of_mut!(FDS);
    let copied = fds[from];
    let files = table();
    for descriptor in copied {
        if let Some(id) = descriptor.description {
            assert!(files[id].refs != 0);
            files[id].refs += 1;
        }
    }
    fds[into] = copied;
    (*core::ptr::addr_of_mut!(FD_INITIALIZED))[into] = true;
}

pub(crate) unsafe fn copy_cwd(from: usize, into: usize) {
    let dirs = &mut *core::ptr::addr_of_mut!(WORKING_DIRS);
    dirs[into] = dirs[from];
    #[cfg(feature="experimental-tmpfs")]
    {
        let masks=&mut *core::ptr::addr_of_mut!(UMASKS);
        masks[into]=masks[from];
    }
}

/// The current directory (`path_grammar.current_directory`).
pub fn cwd() -> Loc {
    // SAFETY: as `table`; this is a single word-sized copy of a `Copy` value.
    unsafe { (*core::ptr::addr_of!(WORKING_DIRS))[space::current()] }
}

/// Set the current directory. The caller has checked that it is a directory.
pub fn set_cwd(loc: Loc) {
    // SAFETY: as `table`.
    unsafe {
        (*core::ptr::addr_of_mut!(WORKING_DIRS))[space::current()] = loc;
    }
}

fn fd_slot(fd: i32) -> Option<usize> {
    (0..FDS_PER_SPACE as i32).contains(&fd).then_some(fd as usize)
}

fn index_of(fd: i32) -> Option<usize> {
    fds()[fd_slot(fd)?].description
}

fn number_of(i: usize) -> i32 { i as i32 }

pub fn is_open(fd: i32) -> bool { index_of(fd).is_some() }

pub fn object(fd: i32) -> Option<Obj> { index_of(fd).and_then(|i| {
        let item = table()[i];
        if item.console {
            resolve(b"/dev/tty", true).ok()
        } else {
            (item.pipe.is_none() && item.udp.is_none() && !item.tcp).then_some(item.obj)
        }
    }) }

pub fn open_obj(obj: Obj) -> Result<i32, i32> {
    open_with_flags(obj, 0, 0)
}

pub fn open_with_flags(obj: Obj, status: u32, flags: u32) -> Result<i32, i32> {
    let fd = fds().iter().position(|d| d.description.is_none()).ok_or(errno::EMFILE)?;
    let i = table().iter().position(|o| o.refs == 0).ok_or(errno::EMFILE)?;
    #[cfg(feature="experimental-tmpfs")]
    if let Loc::TmpFile(id)=obj.loc { tmpfs::retain(id)?; }
    table()[i] = Open { refs: 1, obj, pos: 0, index: 0, status, pipe: None, udp: None, tcp: false, console: false };
    fds()[fd] = Descriptor { description: Some(i), flags };
    Ok(number_of(fd))
}

pub(crate) fn open_udp(slot: u8) -> Result<i32, i32> {
    let fd = fds().iter().position(|d| d.description.is_none()).ok_or(errno::EMFILE)?;
    let i = table().iter().position(|o| o.refs == 0).ok_or(errno::EMFILE)?;
    table()[i] = Open { refs: 1, status: 2, udp: Some(slot), ..VACANT };
    fds()[fd] = Descriptor { description: Some(i), flags: 0 };
    Ok(number_of(fd))
}

pub(crate) fn open_tcp() -> Result<i32, i32> {
    let fd = fds().iter().position(|d| d.description.is_none()).ok_or(errno::EMFILE)?;
    let i = table().iter().position(|o| o.refs == 0).ok_or(errno::EMFILE)?;
    table()[i] = Open { refs: 1, status: 2, tcp: true, ..VACANT };
    fds()[fd] = Descriptor { description: Some(i), flags: 0 };
    Ok(number_of(fd))
}
pub(crate) fn tcp_endpoint(fd: i32) -> bool {
    index_of(fd).is_some_and(|id| table()[id].tcp)
}

pub(crate) fn udp_endpoint(fd: i32) -> Option<u8> {
    table()[index_of(fd)?].udp
}

pub fn close(fd: i32) -> Result<(), i32> {
    let slot = fd_slot(fd).ok_or(errno::EBADF)?;
    let i = fds()[slot].description.ok_or(errno::EBADF)?;
    fds()[slot] = CLOSED;
    table()[i].refs -= 1;
    if table()[i].refs == 0 {
        #[cfg(feature="experimental-tmpfs")]
        if let Loc::TmpFile(id)=table()[i].obj.loc { tmpfs::release(id); }
        if let Some(end) = table()[i].pipe { pipe::close(end); }
        if let Some(slot) = table()[i].udp { crate::drivers::virtio_net::udp::release(slot); }
        if table()[i].tcp { crate::drivers::virtio_net::tcp::release(); }
        table()[i] = VACANT;
    }
    Ok(())
}

pub fn duplicate(fd: i32, minimum: i32) -> Result<i32, i32> {
    let i = checked_duplicate_source(fd)?;
    if !(0..number_of(FDS_PER_SPACE)).contains(&minimum) { return Err(errno::EINVAL); }
    let from = minimum as usize;
    let at = (from..FDS_PER_SPACE).find(|&slot| fds()[slot].description.is_none()).ok_or(errno::EMFILE)?;
    install_duplicate(at, i);
    Ok(number_of(at))
}

fn checked_duplicate_source(fd: i32) -> Result<usize, i32> {
    index_of(fd).ok_or(errno::EBADF)
}

pub fn duplicate_to(fd: i32, target: i32) -> Result<i32, i32> {
    let i = checked_duplicate_source(fd)?;
    let at = fd_slot(target).ok_or(errno::EBADF)?;
    if fd != target {
        if fds()[at].description.is_some() { close(target)?; }
        install_duplicate(at, i);
    }
    Ok(target)
}

fn install_duplicate(at: usize, i: usize) {
    table()[i].refs += 1;
    fds()[at] = Descriptor { description: Some(i), flags: 0 };
}

pub fn descriptor_flags(fd: i32) -> Result<u32, i32> {
    let at = fd_slot(fd).ok_or(errno::EBADF)?;
    let d = fds()[at];
    d.description.map(|_| d.flags).ok_or(errno::EBADF)
}

pub fn set_descriptor_flags(fd: i32, flags: u32) -> Result<(), i32> {
    let at = fd_slot(fd).ok_or(errno::EBADF)?;
    if fds()[at].description.is_none() { return Err(errno::EBADF); }
    if flags & !1 != 0 { return Err(errno::EINVAL); }
    fds()[at].flags = flags;
    Ok(())
}

pub fn status_flags(fd: i32) -> Result<u32, i32> {
    Ok(table()[index_of(fd).ok_or(errno::EBADF)?].status)
}

/// True for a console endpoint even without a connected sink (the bootstrap
/// contract still accepts writes in that configuration).
pub fn is_console_endpoint(fd: i32) -> bool {
    index_of(fd).is_some_and(|id| {
        let item = table()[id];
        item.console || (item.pipe.is_none() && item.udp.is_none() && !item.tcp && tree::is_tty(item.obj.loc))
    })
}

pub fn is_tty(fd: i32) -> bool {
    crate::drivers::uart::console_present() && is_console_endpoint(fd)
}

pub fn tty_readable(fd: i32) -> bool {
    is_console_endpoint(fd)
        && status_flags(fd).is_ok_and(|status| status & spec::O_ACCMODE != spec::O_WRONLY)
}

pub fn tty_writable(fd: i32) -> bool {
    is_console_endpoint(fd)
        && status_flags(fd).is_ok_and(|status| status & spec::O_ACCMODE != spec::O_RDONLY)
}

pub fn close_on_exec() {
    for at in 0..FDS_PER_SPACE {
        if fds()[at].flags & 1 != 0 {
            let _ = close(number_of(at));
        }
    }
}

pub fn close_all() -> usize {
    let mut n = 0;
    for slot in 0..FDS_PER_SPACE {
        if close(number_of(slot)).is_ok() { n += 1; }
    }
    unsafe { (*core::ptr::addr_of_mut!(FD_INITIALIZED))[space::current()] = false; }
    set_cwd(tree::ROOT);
    #[cfg(feature="experimental-tmpfs")]
    { *umask_slot()=0o022; }
    n
}

/// Reserve both descriptors, both OFDs and the FIFO before publishing any FD.
pub fn create_pipe() -> Result<(i32, i32), i32> {
    let mut descriptors = (0..FDS_PER_SPACE).filter(|&at| fds()[at].description.is_none());
    let read_at = descriptors.next().ok_or(errno::EMFILE)?;
    let write_at = descriptors.next().ok_or(errno::EMFILE)?;
    let mut descriptions = (0..DESCRIPTIONS).filter(|&at| table()[at].refs == 0);
    let read_id = descriptions.next().ok_or(errno::EMFILE)?;
    let write_id = descriptions.next().ok_or(errno::EMFILE)?;
    let slot = pipe::allocate().ok_or(errno::ENFILE)?;
    for (fd, id, writer) in [(read_at, read_id, false), (write_at, write_id, true)] {
        table()[id] = Open { refs: 1, status: u32::from(writer), pipe: Some(pipe::End { slot, writer }), ..VACANT };
        fds()[fd] = Descriptor { description: Some(id), flags: 0 };
    }
    Ok((number_of(read_at), number_of(write_at)))
}

const PIPE_NONBLOCK: u32 = crate::abi::constants::open_flags::O_NONBLOCK as u32;

pub(crate) fn tcp_nonblocking(fd:i32)->bool {
    tcp_endpoint(fd) && pipe_nonblocking(fd)
}

pub(crate) fn pipe_nonblocking(fd: i32) -> bool {
    status_flags(fd).is_ok_and(|flags| flags & PIPE_NONBLOCK != 0)
}

fn set_pollable_status(fd: i32, flags: u64) -> Result<(), i32> {
    let id = index_of(fd).ok_or(errno::EBADF)?;
    let file = &mut table()[id];
    if (file.pipe.is_none() && !file.tcp) || flags & !u64::from(PIPE_NONBLOCK | spec::O_ACCMODE) != 0 {
        return Err(errno::ENOTSUP);
    }
    file.status = (file.status & !PIPE_NONBLOCK) | (flags as u32 & PIPE_NONBLOCK);
    Ok(())
}

// The parked caller's fd cannot close or change identity while its sole
// context is saved. Its reference keeps the FIFO slot from being recycled.
#[derive(Clone, Copy)]
pub(crate) struct ParkedPipe(pipe::End);

impl ParkedPipe {
    pub(crate) fn for_fd(fd: i32, write: bool) -> Option<Self> {
        let end = table()[index_of(fd)?].pipe?;
        (end.writer == write).then_some(Self(end))
    }

    pub(crate) fn ready(self, len: u64) -> bool {
        let end = self.0;
        if end.writer { pipe::writable(end.slot, len) } else { pipe::readable(end.slot) }
    }

    pub(crate) fn writing(self) -> bool { self.0.writer }

    pub(crate) fn has_peer_in(self, slot: usize) -> bool {
        let entries = unsafe { &(*core::ptr::addr_of!(FDS))[slot] };
        let files = table();
        entries.iter().filter_map(|d| d.description)
            .any(|id| files[id].pipe.is_some_and(|end|
                end.slot == self.0.slot && end.writer != self.0.writer))
    }
}

pub fn read_pipe(fd: i32, addr: u64, len: u64) -> Option<Result<u64, i32>> {
    let end = table()[index_of(fd)?].pipe?;
    Some(pipe::read(end, addr, len))
}

pub fn write_pipe(fd: i32, addr: u64, len: u64) -> Option<Result<u64, i32>> {
    let end = table()[index_of(fd)?].pipe?;
    Some(pipe::write(end, addr, len))
}

pub fn pipe_metadata(fd: i32) -> Option<(u64, i64)> {
    let end = table()[index_of(fd)?].pipe?;
    Some(pipe::metadata(end))
}

pub(crate) fn is_pipe(fd: i32) -> bool {
    index_of(fd).is_some_and(|id| table()[id].pipe.is_some())
}

/// The content length of the object behind `fd`.
///
/// A directory answers `EISDIR`: its `st_size` is not a content size
/// (`type_report/stat_mode.directory_size`), and a caller that wants its content
/// enumerates it.
pub fn size(fd: i32) -> Result<u64, i32> {
    let obj = object(fd).ok_or(errno::EBADF)?;
    match obj.kind {
        Kind::Dir => Err(errno::EISDIR),
        Kind::File | Kind::Link | Kind::Char => Ok(tree::content_size(obj.loc)),
    }
}

/// Read at an absolute offset without moving the descriptor's position.
pub fn read_at(fd: i32, off: u64, out: &mut [u8]) -> Result<usize, i32> {
    let obj = object(fd).ok_or(errno::EBADF)?;
    #[cfg(feature="experimental-tmpfs")]
    if matches!(obj.loc,Loc::TmpFile(_)) && status_flags(fd)?&spec::O_ACCMODE==spec::O_WRONLY {
        return Err(errno::EBADF);
    }
    if obj.kind == Kind::Dir {
        return Err(errno::EISDIR);
    }
    tree::read_content(obj.loc, off, out)
}

/// Read at the descriptor's position and advance it.
///
/// A directory is refused with `EISDIR` and the enumeration position is left
/// alone: a mistaken read must report itself and cost the caller no entry
/// (`descriptor_contract/directory_descriptor.read_on_a_directory`).
pub fn read(fd: i32, out: &mut [u8]) -> Result<usize, i32> {
    if udp_endpoint(fd).is_some() || tcp_endpoint(fd) { return Err(errno::EOPNOTSUPP); }
    let i = index_of(fd).ok_or(errno::EBADF)?;
    let obj = table()[i].obj;
    #[cfg(feature="experimental-tmpfs")]
    if matches!(obj.loc,Loc::TmpFile(_)) && table()[i].status&spec::O_ACCMODE==spec::O_WRONLY {
        return Err(errno::EBADF);
    }
    if obj.kind == Kind::Dir {
        return Err(errno::EISDIR);
    }
    let pos = table()[i].pos;
    let n = tree::read_content(obj.loc, pos, out)?;
    table()[i].pos = pos + n as u64;
    Ok(n)
}

#[cfg(feature="experimental-tmpfs")]
pub(super) fn tmp_write(fd:i32,buf:u64,count:u64)->Option<Result<u64,i32>>{
    let at=index_of(fd)?;
    let ofd=table()[at];
    let Loc::TmpFile(id)=ofd.obj.loc else{return None};
    if ofd.status&spec::O_ACCMODE==spec::O_RDONLY {return Some(Err(errno::EBADF));}
    if count==0 {return Some(Ok(0));}
    let pos=if ofd.status&crate::abi::constants::open_flags::O_APPEND as u32!=0 {
        tmpfs::len(id)
    } else { ofd.pos };
    Some(tmpfs::write_user(id,pos,buf,count).map(|end|{table()[at].pos=end;count}))
}

/// Move the descriptor's position (`seek_whence`).
///
/// A directory has one meaningful position: offset 0 with `SEEK_SET` restarts its
/// enumeration, which is how a program enumerates one directory twice through one
/// descriptor (`descriptor_contract/directory_descriptor.rewind`).
pub fn seek(fd: i32, offset: i64, whence: i32) -> Result<u64, i32> {
    if udp_endpoint(fd).is_some() || tcp_endpoint(fd) { return Err(errno::ESPIPE); }
    let i = index_of(fd).ok_or(errno::EBADF)?;
    let obj = table()[i].obj;
    if obj.kind == Kind::Dir {
        if offset == 0 && whence == spec::SEEK_SET {
            table()[i].index = 0;
            return Ok(0);
        }
        return Err(errno::EINVAL);
    }
    let len = tree::content_size(obj.loc) as i64;
    let base = match whence {
        w if w == spec::SEEK_SET => 0,
        w if w == spec::SEEK_CUR => table()[i].pos as i64,
        w if w == spec::SEEK_END => len,
        _ => return Err(errno::EINVAL),
    };
    let next = base.saturating_add(offset);
    if next < 0 {
        return Err(errno::EINVAL);
    }
    table()[i].pos = next as u64;
    Ok(next as u64)
}

/// The next entry of the directory behind `fd`, without moving the position.
///
/// The enumeration of one descriptor is its own (`descriptor_contract/
/// directory_descriptor.must_not`), so two descriptors of one directory walk
/// independently.
pub fn peek_entry(fd: i32) -> Result<Option<tree::Entry>, i32> {
    if udp_endpoint(fd).is_some() || tcp_endpoint(fd) { return Err(errno::ENOTDIR); }
    let i = index_of(fd).ok_or(errno::EBADF)?;
    let obj = table()[i].obj;
    if obj.kind != Kind::Dir {
        return Err(errno::ENOTDIR);
    }
    Ok(tree::entry_at(obj.loc, table()[i].index))
}

/// Move the enumeration position of `fd` past the entry [`peek_entry`] returned.
pub fn advance(fd: i32) -> Result<(), i32> {
    let i = index_of(fd).ok_or(errno::EBADF)?;
    table()[i].index += 1;
    Ok(())
}

/// The next entry of the directory behind `fd`, or `None` at the end.
pub fn next_entry(fd: i32) -> Result<Option<tree::Entry>, i32> {
    let entry = peek_entry(fd)?;
    if entry.is_some() {
        advance(fd)?;
    }
    Ok(entry)
}

/// Resolve `path` from `base` and return the object it denotes.
///
/// `follow_last` is false for the two calls that must not resolve the last
/// component (`lstat`, `readlink`); every other call resolves every component
/// (`path_grammar.symbolic_links`).
pub fn resolve_at(base: Loc, path: &[u8], follow_last: bool) -> Result<Obj, i32> {
    if path.is_empty() {
        // The empty string names nothing and is not the current directory.
        return Err(errno::ENOENT);
    }
    if path.len() >= spec::PATH_MAX {
        return Err(errno::ENAMETOOLONG);
    }
    if !tree::is_dir(base) {
        return Err(errno::ENOTDIR);
    }
    // A path whose last byte is a separator names a directory
    // (`path_grammar.components.trailing_slash`).
    let must_be_dir = *path.last().unwrap() == b'/';
    let obj = walk(base, path, follow_last, 0)?;
    if must_be_dir && obj.kind != Kind::Dir {
        return Err(errno::ENOTDIR);
    }
    Ok(obj)
}

/// Resolve `path` from the current directory.
pub fn resolve(path: &[u8], follow_last: bool) -> Result<Obj, i32> {
    resolve_at(cwd(), path, follow_last)
}

/// The components of one path, in order.
fn walk(base: Loc, path: &[u8], follow_last: bool, depth: u32) -> Result<Obj, i32> {
    let mut cur = if path[0] == b'/' { tree::ROOT } else { base };
    let mut i = 0usize;
    loop {
        // A run of separators separates two components exactly as one does; a
        // leading run is the root marker, a trailing one is the rule above.
        while i < path.len() && path[i] == b'/' {
            i += 1;
        }
        if i >= path.len() {
            break;
        }
        let start = i;
        while i < path.len() && path[i] != b'/' {
            i += 1;
        }
        let component = &path[start..i];
        if component.len() > spec::NAME_MAX {
            return Err(errno::ENAMETOOLONG);
        }
        let last = !path[i..].iter().any(|b| *b != b'/');
        if component == b"." {
            // `.` names the directory the walk has reached.
            if !tree::is_dir(cur) {
                return Err(errno::ENOTDIR);
            }
            continue;
        }
        if component == b".." {
            if !tree::is_dir(cur) {
                return Err(errno::ENOTDIR);
            }
            cur = tree::parent(cur);
            continue;
        }
        let found = tree::lookup(cur, component);
        let obj = match found {
            tree::Found::Obj(obj) => obj,
            // The name is a capability name and the facility is absent: the name
            // is known and the answer is not "this directory has no such name".
            tree::Found::Facility => return Err(errno::ENOTSUP),
            tree::Found::Missing => return Err(errno::ENOENT),
        };
        if obj.kind == Kind::Link && (follow_last || !last) {
            if depth >= LINK_DEPTH {
                return Err(errno::ELOOP);
            }
            // A backend that cannot report a link is a tree that contains none,
            // so this branch is only taken for a link this backend placed.
            let target = tree::data(obj.loc).unwrap_or(&[]);
            if target.is_empty() {
                return Err(errno::ENOENT);
            }
            // An absolute target restarts at the root of the mount table, a
            // relative one at the directory the link sits in.
            let from = if target[0] == b'/' { tree::ROOT } else { cur };
            let resolved = resolve_at_depth(from, target, depth + 1)?;
            if !last && resolved.kind != Kind::Dir {
                return Err(errno::ENOTDIR);
            }
            cur = resolved.loc;
            continue;
        }
        if !last && obj.kind != Kind::Dir {
            return Err(errno::ENOTDIR);
        }
        cur = obj.loc;
    }
    Ok(Obj::at(cur))
}

/// [`resolve_at`] at a link depth, for a link's target.
fn resolve_at_depth(base: Loc, path: &[u8], depth: u32) -> Result<Obj, i32> {
    if path.is_empty() {
        return Err(errno::ENOENT);
    }
    if path.len() >= spec::PATH_MAX {
        return Err(errno::ENAMETOOLONG);
    }
    if !tree::is_dir(base) {
        return Err(errno::ENOTDIR);
    }
    let must_be_dir = *path.last().unwrap() == b'/';
    let obj = walk(base, path, true, depth)?;
    if must_be_dir && obj.kind != Kind::Dir {
        return Err(errno::ENOTDIR);
    }
    Ok(obj)
}

/// The nodes the first backend places, sorted by path.
///
/// A transcript can then state what this system serves without a second table of
/// the same paths (`backend_contract/staging_tree.origin`).
pub fn placed() -> &'static [spec::PlacedNode] {
    spec::PLACED
}

/// The bytes of the regular file `path` reaches, resolving every component.
///
/// This is the lookup the image loader uses: a directory answers `None`, because
/// a loader asks for content and a directory has none.
pub fn lookup(path: &str) -> Option<&'static [u8]> {
    let obj = resolve(path.as_bytes(), true).ok()?;
    if obj.kind == Kind::Dir {
        return None;
    }
    tree::data(obj.loc)
}

fn poll_fd(fd: i32, events: u16) -> Result<u16, i32> {
    if fd < 0 { return Ok(0); }
    let Some(index) = index_of(fd) else { return Ok(0x20); }; // POLLNVAL
    let open = table()[index];
    if let Some(end) = open.pipe { return Ok(pipe::poll(end, events)); }
    if open.tcp { return crate::drivers::virtio_net::tcp::poll(events); }
    if open.console { return Err(errno::ENOTSUP); }
    if open.obj.kind == Kind::Char {
        if !is_tty(fd) && !is_console_endpoint(fd) { return Ok(events & 0x45); }
        return Err(errno::ENOTSUP);
    }
    if object(fd).is_some() { return Ok(events & 0x45); }
    Err(errno::ENOTSUP) // Live socket/device without a readiness provider.
}
