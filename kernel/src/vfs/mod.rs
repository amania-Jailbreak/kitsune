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

pub mod ops;
pub mod selftest;
pub mod tree;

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
pub const MAX_FDS: usize = 16;
/// The number of symbolic links one resolution may follow before it answers
/// `ELOOP` (`path_grammar.symbolic_links.depth`, this specification's default).
pub const LINK_DEPTH: u32 = 32;

/// One open object.
#[derive(Clone, Copy)]
pub struct Open {
    open: bool,
    obj: Obj,
    /// The byte offset of a regular file.
    pos: u64,
    /// The enumeration position of a directory: the ordinal of the next entry
    /// (`descriptor_contract/directory_descriptor.enumeration_position`).
    index: u32,
}

const CLOSED: Open = Open {
    open: false,
    obj: Obj {
        kind: Kind::File,
        loc: Loc::Dir {
            lodestar: 0,
            depth: 0,
        },
    },
    pos: 0,
    index: 0,
};

static mut FILES: [Open; MAX_FDS] = [CLOSED; MAX_FDS];
static mut CWD: Obj = Obj {
    kind: Kind::Dir,
    loc: tree::ROOT,
};

/// The descriptor table.
///
/// The kernel is single-core and the syscall path runs with interrupts masked,
/// so a plain static is the whole of the protection this table needs.
#[inline]
fn table() -> &'static mut [Open; MAX_FDS] {
    // SAFETY: single-core kernel; every access is from the syscall path with
    // interrupts masked, and no other context touches this table.
    unsafe { &mut *core::ptr::addr_of_mut!(FILES) }
}

/// The current directory (`path_grammar.current_directory`).
pub fn cwd() -> Loc {
    // SAFETY: as `table`; this is a single word-sized copy of a `Copy` value.
    unsafe { (*core::ptr::addr_of!(CWD)).loc }
}

/// Set the current directory. The caller has checked that it is a directory.
pub fn set_cwd(loc: Loc) {
    // SAFETY: as `table`.
    unsafe {
        *core::ptr::addr_of_mut!(CWD) = Obj::at(loc);
    }
}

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

/// The descriptor number of a slot.
#[inline]
fn number_of(i: usize) -> i32 {
    FIRST_FD + i as i32
}

/// True when `fd` is an open object of this layer.
pub fn is_open(fd: i32) -> bool {
    index_of(fd).is_some()
}

/// The object behind `fd`.
pub fn object(fd: i32) -> Option<Obj> {
    index_of(fd).map(|i| table()[i].obj)
}

/// Take a descriptor for `obj`.
pub fn open_obj(obj: Obj) -> Result<i32, i32> {
    let files = table();
    for (i, slot) in files.iter_mut().enumerate() {
        if !slot.open {
            *slot = Open {
                open: true,
                obj,
                pos: 0,
                index: 0,
            };
            return Ok(number_of(i));
        }
    }
    Err(errno::EMFILE)
}

/// Release a descriptor.
///
/// `close_once`: a number that is not open answers `EBADF`, so closing the same
/// descriptor twice fails the second time and changes nothing.
pub fn close(fd: i32) -> Result<(), i32> {
    match index_of(fd) {
        Some(i) => {
            table()[i] = CLOSED;
            Ok(())
        }
        None => Err(errno::EBADF),
    }
}

/// Release every descriptor: the end of a process
/// (`descriptor_contract/directory_descriptor.lifetime.ends`).
pub fn close_all() -> usize {
    let files = table();
    let mut n = 0;
    for slot in files.iter_mut() {
        if slot.open {
            *slot = CLOSED;
            n += 1;
        }
    }
    // SAFETY: as `table`.
    unsafe {
        *core::ptr::addr_of_mut!(CWD) = Obj {
            kind: Kind::Dir,
            loc: tree::ROOT,
        };
    }
    n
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
        Kind::File | Kind::Link => Ok(tree::data(obj.loc).map(|d| d.len() as u64).unwrap_or(0)),
    }
}

/// Read at an absolute offset without moving the descriptor's position.
pub fn read_at(fd: i32, off: u64, out: &mut [u8]) -> Result<usize, i32> {
    let obj = object(fd).ok_or(errno::EBADF)?;
    if obj.kind == Kind::Dir {
        return Err(errno::EISDIR);
    }
    let data = tree::data(obj.loc).unwrap_or(&[]);
    if off >= data.len() as u64 {
        return Ok(0);
    }
    let start = off as usize;
    let n = core::cmp::min(out.len(), data.len() - start);
    out[..n].copy_from_slice(&data[start..start + n]);
    Ok(n)
}

/// Read at the descriptor's position and advance it.
///
/// A directory is refused with `EISDIR` and the enumeration position is left
/// alone: a mistaken read must report itself and cost the caller no entry
/// (`descriptor_contract/directory_descriptor.read_on_a_directory`).
pub fn read(fd: i32, out: &mut [u8]) -> Result<usize, i32> {
    let i = index_of(fd).ok_or(errno::EBADF)?;
    let obj = table()[i].obj;
    if obj.kind == Kind::Dir {
        return Err(errno::EISDIR);
    }
    let data = tree::data(obj.loc).unwrap_or(&[]);
    let pos = table()[i].pos;
    if pos >= data.len() as u64 {
        return Ok(0);
    }
    let start = pos as usize;
    let n = core::cmp::min(out.len(), data.len() - start);
    out[..n].copy_from_slice(&data[start..start + n]);
    table()[i].pos = pos + n as u64;
    Ok(n)
}

/// Move the descriptor's position (`seek_whence`).
///
/// A directory has one meaningful position: offset 0 with `SEEK_SET` restarts its
/// enumeration, which is how a program enumerates one directory twice through one
/// descriptor (`descriptor_contract/directory_descriptor.rewind`).
pub fn seek(fd: i32, offset: i64, whence: i32) -> Result<u64, i32> {
    let i = index_of(fd).ok_or(errno::EBADF)?;
    let obj = table()[i].obj;
    if obj.kind == Kind::Dir {
        if offset == 0 && whence == spec::SEEK_SET {
            table()[i].index = 0;
            return Ok(0);
        }
        return Err(errno::EINVAL);
    }
    let len = tree::data(obj.loc).map(|d| d.len() as u64).unwrap_or(0) as i64;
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
