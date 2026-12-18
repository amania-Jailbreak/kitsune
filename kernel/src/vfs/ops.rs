//! The calls of the filesystem layer, and the refusal each of them answers.
//!
//! Every handler here decides its answer in one order — the order of
//! `refusal_order/decision_order`, which exists because a program reads one error
//! value and cannot be told two things at once:
//!
//! ```text
//! 1. the arguments are usable                 14 EFAULT, 22 EINVAL
//! 2. the descriptor is open                    9 EBADF
//! 3. the name resolves                         2 ENOENT, 20 ENOTDIR, 62 ELOOP, 63 ENAMETOOLONG
//! 4. the object's kind permits the operation  21 EISDIR, 19 ENODEV
//! 5. the mount permits a change               30 EROFS
//! 6. the system has the facility needed       45 ENOTSUP
//! ```
//!
//! The steps are answered by different modules — step 1 by this file, step 3 by
//! [`crate::vfs::resolve_at`], steps 4 to 6 here — and each handler applies them
//! in that order and no other. The two consequences a check reads first are:
//! a write open of a name that does not exist answers 2 and not 30, and a read of
//! a directory answers 21 and not 30.
//!
//! The refusal table of the read-only backend is *generated* from
//! `backend_contract/staging_tree.changes.table` (`spec::REFUSALS`), and
//! [`install`] registers a handler for every call of it that this layer does not
//! answer with a handler of its own shape and that no other layer answers. A call
//! cannot therefore answer something the table does not state, a record that adds
//! a row adds a handler at the next build, and no call number has two
//! implementations: `write` (4) is the one row of the table this layer does not
//! bind, because `syscall::bsd` answers it for the console and reaches this layer
//! through [`write_file`].
//!
//! Licence: MIT OR Apache-2.0.

use crate::abi::errno;
use crate::abi::structs::{Stat64, Timespec};
use crate::mm::desc::PAGE_SIZE;
use crate::mm::vm::{self, Placement, PROT_ALL, PROT_WRITE};
use crate::mm::vma::VmaKind;
use crate::mm::{paging, uaccess};
use crate::syscall::{
    bound_count, install_table, overlaps, repetitions, Binding, BsdHandler, SyscallResult,
};
use crate::vfs::{self, spec, tree, Kind, Loc, Obj};

use crate::abi::constants::mmap_flags::{MAP_FIXED, MAP_SHARED};

/// The size of a path argument, its terminator included (`constant/name_limit`).
const PATH_BUF: usize = spec::PATH_MAX;

/// The fixed part of one enumeration record, up to the name.
///
/// `enumeration_contract/directory_entries.record_layout` leaves the field order
/// and the padding to the platform's own interface; this is that interface's
/// layout, and the fields it must carry are the record's:
///
/// ```text
/// 0   d_ino      8   the identity of the entry's object
/// 8   d_seekoff  8   unused here, written as 0
/// 16  d_reclen   2   the length of this record, a multiple of 8
/// 18  d_namlen   2   the length of the name in bytes, at most 255
/// 20  d_type     1   the type of `constant/entry_type`
/// 21  d_name         the bytes of the name, then a zero, then padding
/// ```
const DIRENT_FIXED: usize = 21;
/// One record is at most this long, so a caller can hold one in a page.
const DIRENT_MAX: usize = 512;

/// The alignment of a mapped file's offset is the 16 KiB granule of
/// `arm64_mmu_exceptions.jsonl/tt_geometry`, and this kernel's page is 4 KiB: the
/// two are four pages apart. A page of a mapping is filled from a page of the
/// object, which only holds while this relation does.
const _: () = assert!(spec::MMAP_OFFSET_ALIGN == (PAGE_SIZE as u64) * 4);
/// A record always holds its fixed fields and room for a name.
const _: () = assert!(DIRENT_FIXED + spec::NAME_MAX / 8 <= DIRENT_MAX);

// ---------------------------------------------------------------------------
// Step 1: the arguments, and the names they carry
// ---------------------------------------------------------------------------

/// Copy the zero-terminated path at `addr` into `buf` and return its length.
///
/// `path_grammar.limits.terminator`: "a string with no zero byte within the limit
/// the system accepts has exceeded the limit and answers 63", so a missing
/// terminator is `ENAMETOOLONG` and not `EFAULT`. A buffer the caller cannot read
/// is `EFAULT` (`decision_order` step 1).
fn path_from_user(addr: u64, buf: &mut [u8; PATH_BUF]) -> Result<usize, i32> {
    if addr == 0 {
        return Err(errno::EFAULT);
    }
    for n in 0..buf.len() {
        if !uaccess::validate_user_buffer(addr + n as u64, 1) {
            return Err(errno::EFAULT);
        }
        // SAFETY: the byte was just validated as readable by the caller.
        let b = unsafe { core::ptr::read_volatile((addr + n as u64) as *const u8) };
        if b == 0 {
            return Ok(n);
        }
        buf[n] = b;
    }
    Err(errno::ENAMETOOLONG)
}

/// True when the access mode of `flags` asks for a change
/// (`constant/open_access_mode`).
fn wants_write(flags: i32) -> bool {
    let mode = (flags as u32) & spec::O_ACCMODE;
    mode == spec::O_WRONLY || mode == spec::O_RDWR
}

/// True when the mount at `index` is read-only (`mount_model/volume_table`).
fn mount_is_read_only(index: u8) -> bool {
    spec::MOUNTS
        .get(index as usize)
        .map(|m| m.read_only == "1")
        .unwrap_or(true)
}

// ---------------------------------------------------------------------------
// The type report (`type_report/stat_mode`)
// ---------------------------------------------------------------------------

/// File ownership and discretionary mode exposed by the root backend.
/// Never treat host ownership or set-ID bits as guest privileges.
#[derive(Clone, Copy)]
struct OwnerMode { uid: u32, gid: u32, bits: u16 }

fn owner_mode(obj: Obj) -> OwnerMode {
    #[cfg(feature="experimental-tmpfs")]
    match obj.loc {
        Loc::TmpRoot => return OwnerMode{uid:0,gid:0,bits:super::tmpfs::ROOT_MODE},
        Loc::TmpFile(id)|Loc::TmpLink(id)|Loc::TmpDir(id) => {
            let (uid,gid,bits)=super::tmpfs::owner_mode(id).expect("live tmpfs object");
            return OwnerMode{uid,gid,bits};
        }
        _=>{}
    }
    let bits = match obj.kind {
        Kind::Dir => 0o755,
        Kind::File => match obj.loc {
            Loc::Placed(index) => spec::PLACED.get(index as usize)
                .and_then(|node| crate::exec::payload::entry(node.path))
                .map_or(0o444, |file| file.permissions),
            _ => 0o444,
        },
        Kind::Char => 0o666,
        Kind::Link => 0o777,
    };
    OwnerMode { uid: 0, gid: 0, bits }
}

pub(super) fn may_access(obj: Obj, mode: u32, real: bool) -> bool {
    let c = crate::syscall::credentials::current();
    let uid = if real { c.user.real } else { c.user.effective };
    let gid = if real { c.group.real } else { c.group.effective };
    let OwnerMode { uid: owner, gid: group, bits } = owner_mode(obj);
    let bits = u32::from(bits);
    // A privileged caller still cannot execute a non-executable regular file.
    if uid == 0 { return mode & 1 == 0 || obj.kind != Kind::File || bits & 0o111 != 0; }
    let class = if uid == owner { bits >> 6 } else if gid == group { bits >> 3 } else { bits };
    mode & !class == 0
}

pub(crate) fn check_exec(obj: Obj) -> Result<(), i32> {
    if obj.kind == Kind::File && may_access(obj, 1, false) { Ok(()) } else { Err(errno::EACCES) }
}

#[derive(Clone,Copy)]
struct StatTimes { atime:Timespec,mtime:Timespec,ctime:Timespec,birth:Timespec }
const UNKNOWN_TIMES:StatTimes={
    let zero=Timespec{tv_sec:0,tv_nsec:0};
    StatTimes{atime:zero,mtime:zero,ctime:zero,birth:zero}
};
fn stat_times(_obj:Obj)->Result<StatTimes,i32>{
    #[cfg(feature="experimental-tmpfs")]
    {
        let times=match _obj.loc {
            Loc::TmpRoot=>super::tmpfs::mount_times()?,
            Loc::TmpFile(id)|Loc::TmpLink(id)|Loc::TmpDir(id)=>super::tmpfs::times(id)?,
            _=>return Ok(UNKNOWN_TIMES),
        };
        return Ok(StatTimes{atime:times.atime,mtime:times.mtime,ctime:times.ctime,birth:times.birth});
    }
    #[cfg(not(feature="experimental-tmpfs"))]
    Ok(UNKNOWN_TIMES)
}

/// Write the `stat64` of `obj` to `addr`.
fn publish(addr: u64, obj: Obj) -> SyscallResult {
    let size = if obj.kind == Kind::Dir { PAGE_SIZE as i64 } else { tree::content_size(obj.loc) as i64 };
    let dev = if matches!(obj.loc, Loc::DiskRoot | Loc::DiskFile(_)) { 2 } else { 1 };
    #[cfg(feature="experimental-tmpfs")]
    let dev = if matches!(obj.loc,Loc::TmpRoot|Loc::TmpFile(_)|Loc::TmpLink(_)|Loc::TmpDir(_)) { 4 } else { dev };
    let rdev = if tree::is_tty(obj.loc) { 2 } else if obj.kind == Kind::Char { 1 } else { 0 };
    let times=match stat_times(obj){Ok(times)=>times,Err(error)=>return SyscallResult::err(error)};
    let blocks = (size + 511) / 512;
    #[cfg(feature="experimental-tmpfs")]
    let blocks = if let Loc::TmpFile(id)=obj.loc { super::tmpfs::allocated(id) } else { blocks };
    publish_stat(addr, dev, obj.kind.file_type(), owner_mode(obj), tree::nlink(obj.loc),
                 tree::identity(obj.loc), rdev, size, blocks, times)
}

fn publish_stat(addr: u64, dev: u32, kind: u16, metadata: OwnerMode, links: u16, ino: u64, rdev: u32,
                size: i64, blocks:i64, times:StatTimes) -> SyscallResult {
    if addr == 0 {
        return SyscallResult::err(errno::EFAULT);
    }
    if !uaccess::range_has(addr, core::mem::size_of::<Stat64>() as u64, uaccess::Access::ReadWrite) {
        return SyscallResult::err(errno::EFAULT);
    }
    let st = Stat64 {
        st_dev: dev,
        st_mode: kind | metadata.bits,
        st_nlink: links,
        st_ino: ino,
        st_uid: metadata.uid,
        st_gid: metadata.gid,
        st_rdev: rdev,
        _pad0: 0,
        // A system without a creation time leaves the field zero rather than
        // inventing one, and this backend reports no time at all.
        st_atimespec: times.atime,
        st_mtimespec: times.mtime,
        st_ctimespec: times.ctime,
        st_birthtimespec: times.birth,
        st_size: size,
        st_blocks: blocks,
        st_blksize: PAGE_SIZE as u32,
        st_flags: 0,
        st_gen: 0,
        st_lspare: 0,
        st_qspare: [0; 2],
    };
    let bytes = unsafe {
        core::slice::from_raw_parts(
            &st as *const Stat64 as *const u8,
            core::mem::size_of::<Stat64>(),
        )
    };
    // SAFETY: the destination was validated as a writable buffer of that size.
    match unsafe { vm::write_user(addr, bytes) } {
        Some(_) => SyscallResult::ok(0),
        None => SyscallResult::err(errno::EFAULT),
    }
}

// ---------------------------------------------------------------------------
// open, openat, close
// ---------------------------------------------------------------------------

/// The answer of a change on an object that exists.
///
/// `backend_contract/staging_tree.changes.decision`: the backend *models* the
/// request and refuses it because the tree is read-only, so the answer is 30 and
/// never 45. A mount that declared itself writable would still have no writable
/// backend behind it, and a change nothing can perform answers 45 — never a
/// success it did not carry out.
fn refuses_change() -> SyscallResult {
    if mount_is_read_only(0) {
        SyscallResult::err(errno::EROFS)
    } else {
        SyscallResult::err(errno::ENOTSUP)
    }
}

/// Open `path` with its name resolved from `base`.
///
/// The order is the decision order: the name resolves first (2, 20, 62, 63), then
/// the object's kind (21 EISDIR for a directory opened for writing), then the
/// mount (30 for a write open of a file of a read-only tree).
#[cfg(feature="experimental-tmpfs")]
fn tmp_open(obj:Obj,flags:i32,created:bool)->SyscallResult{
    use crate::abi::constants::open_flags::*;
    // tmpfs cannot supply a controlling terminal; O_NOCTTY is always honored.
    let allowed=O_ACCMODE|O_NONBLOCK|O_APPEND|O_NOFOLLOW|O_CREAT|O_TRUNC|O_EXCL|O_DIRECTORY|O_CLOEXEC|O_NOCTTY;
    if flags&!allowed!=0 || flags&O_ACCMODE==O_ACCMODE || (flags&O_EXCL!=0&&flags&O_CREAT==0) {
        return SyscallResult::err(errno::EINVAL);
    }
    if !created && flags&(O_CREAT|O_EXCL)==O_CREAT|O_EXCL { return SyscallResult::err(errno::EEXIST); }
    let access=flags&O_ACCMODE;
    if obj.kind==Kind::Dir && (access!=O_RDONLY||flags&O_TRUNC!=0) {
        return SyscallResult::err(errno::EISDIR);
    }
    if flags&O_DIRECTORY!=0 && obj.kind!=Kind::Dir { return SyscallResult::err(errno::ENOTDIR); }
    if flags&O_TRUNC!=0 && access==O_RDONLY { return SyscallResult::err(errno::EINVAL); }
    let need=match access { O_WRONLY=>2, O_RDWR=>6, _=>4 };
    if !created && !may_access(obj,need,false) { return SyscallResult::err(errno::EACCES); }
    // Reserve the descriptor before truncating an existing object.
    let fd=match vfs::open_with_flags(obj,(access|flags&(O_APPEND|O_NONBLOCK)) as u32,u32::from(flags&O_CLOEXEC!=0)) {
        Ok(fd)=>fd,
        Err(error)=>return SyscallResult::err(error),
    };
    if let Loc::TmpFile(id)=obj.loc {
        if flags&O_TRUNC!=0 {
            if let Err(error)=super::tmpfs::resize(id,0) {
                let _=vfs::close(fd);
                return SyscallResult::err(error);
            }
        }
    }
    SyscallResult::ok(fd as u64)
}

#[cfg(feature="experimental-tmpfs")]
fn parent_and_name(base:Loc,path:&[u8])->Result<(Loc,&[u8]),i32>{
    if path.is_empty(){return Err(errno::ENOENT);}
    if path.last()==Some(&b'/'){return Err(errno::ENOTDIR);}
    let pair=match path.iter().rposition(|&b|b==b'/'){
        Some(at)=>{
            let parent=vfs::resolve_at(base,&path[..at.max(1)],true)?;
            if parent.kind!=Kind::Dir {return Err(errno::ENOTDIR);}
            (parent.loc,&path[at+1..])
        }
        None=>(base,path),
    };
    if pair.1.len()>spec::NAME_MAX{return Err(errno::ENAMETOOLONG);}
    Ok(pair)
}

#[cfg(feature="experimental-tmpfs")]
fn try_tmp_create(path:&[u8],base:Loc,flags:i32,mode:u16)->Option<SyscallResult>{
    use crate::abi::constants::open_flags::*;
    if flags&O_CREAT==0||path.last()==Some(&b'/') {return None;}
    let (parent,name)=vfs::tmp_create_leaf(base,path).ok()?;
    if !matches!(parent,Loc::TmpRoot|Loc::TmpDir(_)) {return None;}
    if let Err(err)=tmp_parent_write(parent){return Some(SyscallResult::err(err));}
    if flags&O_DIRECTORY!=0 {return Some(SyscallResult::err(errno::ENOTDIR));}
    let c=crate::syscall::credentials::current();
    let mode=mode&0o777&!*super::umask_slot();
    let id=match super::tmpfs::create(parent,name.as_bytes(),c.user.effective,c.group.effective,mode){
        Ok(id)=>id,
        Err(error)=>return Some(SyscallResult::err(error)),
    };
    let result=tmp_open(Obj::at(Loc::TmpFile(id)),flags,true);
    if result.error {
        // No other process can observe this interim entry before the trap returns.
        super::tmpfs::discard_create(id);
    }
    Some(result)
}

fn open_path_mode(path: &[u8], base: Loc, flags: i32, mode:u16) -> SyscallResult {
    let _=mode;
    let wrote = wants_write(flags);
    #[cfg(feature="experimental-tmpfs")]
    {
        use crate::abi::constants::open_flags::{O_CREAT,O_EXCL,O_NOFOLLOW};
        let exclusive=flags&(O_CREAT|O_EXCL)==O_CREAT|O_EXCL;
        if (exclusive||flags&O_NOFOLLOW!=0)
            &&vfs::resolve_at(base,path,false).is_ok_and(|obj|tree::is_tmp_link(obj.loc)){
            return SyscallResult::err(if exclusive{errno::EEXIST}else{errno::ELOOP});
        }
    }
    let obj = match vfs::resolve_at(base, path, true) {
        Ok(obj) => obj,
        Err(e) => {
            #[cfg(feature="experimental-tmpfs")]
            if e==errno::ENOENT {
                if let Some(result)=try_tmp_create(path,base,flags,mode) { return result; }
            }
            return SyscallResult::err(e);
        }
    };
    #[cfg(feature="experimental-tmpfs")]
    if matches!(obj.loc,Loc::TmpRoot|Loc::TmpFile(_)|Loc::TmpDir(_)) { return tmp_open(obj,flags,false); }
    use crate::abi::constants::open_flags::{O_CLOEXEC, O_DIRECTORY};
    if flags & O_DIRECTORY != 0 && obj.kind != Kind::Dir {
        return SyscallResult::err(errno::ENOTDIR);
    }
    let access = flags as u32 & spec::O_ACCMODE;
    let need = if access == spec::O_WRONLY { 2 } else if access == spec::O_RDWR { 6 } else { 4 };
    if !(wrote && obj.kind == Kind::Dir) && !may_access(obj, need, false) {
        return SyscallResult::err(errno::EACCES);
    }
    if obj.kind == Kind::Char {
        if tree::is_tty(obj.loc) && !crate::drivers::uart::console_present() {
            return SyscallResult::err(errno::ENXIO);
        }
        const NONBLOCK: u32 = 0x4;
        const NOCTTY: u32 = 0x0002_0000;
        const CLOEXEC: u32 = 0x0100_0000;
        let flags = flags as u32;
        if tree::is_tty(obj.loc) && flags & NONBLOCK != 0 {
            return SyscallResult::err(errno::ENOTSUP);
        }
        // O_CREAT without O_EXCL opens an existing node; it does not
        // create or mutate a name on this read-only tree. All supported
        // non-tty character objects are the built-in null source/sink,
        // where O_TRUNC changes no stored data.
        const CREAT: u32 = 0x0200;
        const TRUNC: u32 = 0x0400;
        const EXCL: u32 = 0x0800;
        let mode = flags & spec::O_ACCMODE;
        let allowed = spec::O_ACCMODE | NONBLOCK | NOCTTY | CLOEXEC | CREAT | EXCL
            | if tree::is_tty(obj.loc) { 0 } else { TRUNC };
        if mode == spec::O_ACCMODE || flags & !allowed != 0 || (flags & EXCL != 0 && flags & CREAT == 0) {
            return SyscallResult::err(errno::EINVAL);
        }
        if flags & (CREAT | EXCL) == (CREAT | EXCL) {
            return SyscallResult::err(errno::EEXIST);
        }
        return fd_result(vfs::open_with_flags(obj, mode | (flags & NONBLOCK),
                                               u32::from(flags & CLOEXEC != 0)).map(|n| n as u64));
    }
    if wrote && obj.kind == Kind::Dir {
        return SyscallResult::err(errno::EISDIR);
    }
    if wrote {
        // Every mount of this table is read-only, and so is the reserved
        // surface: a write open of an object that exists is a change.
        return refuses_change();
    }
    fd_result(vfs::open_with_flags(obj, spec::O_RDONLY, u32::from(flags & O_CLOEXEC != 0))
        .map(|fd| fd as u64))
}

pub(super) fn open_path(path:&[u8],base:Loc,flags:i32)->SyscallResult{
    open_path_mode(path,base,flags,0)
}

/// Query the same directory tree, read-only policy and permission bits as
/// open/stat, but select the permission class using real IDs.
fn access_path(dirfd: i32, address: u64, mode: u32, flags: i32) -> SyscallResult {
    const AT_EACCESS: i32 = 0x10;
    const AT_FDCWD: i32 = -2;
    if mode & !7 != 0 || flags & !(AT_EACCESS | AT_SYMLINK_NOFOLLOW) != 0 {
        return SyscallResult::err(errno::EINVAL);
    }
    let mut buf = [0u8; PATH_BUF];
    let n = match path_from_user(address, &mut buf) {
        Ok(n) => n,
        Err(error) => return SyscallResult::err(error),
    };
    let base = if dirfd == AT_FDCWD || buf[..n].starts_with(b"/") {
        vfs::cwd()
    } else {
        match vfs::object(dirfd) {
            Some(obj) if obj.kind == Kind::Dir => obj.loc,
            Some(_) => return SyscallResult::err(errno::ENOTDIR),
            None => return SyscallResult::err(errno::EBADF),
        }
    };
    let obj = match vfs::resolve_at_ids(base, &buf[..n], flags & AT_SYMLINK_NOFOLLOW == 0, flags & AT_EACCESS == 0) {
        Ok(obj) => obj,
        Err(error) => return SyscallResult::err(error),
    };
    #[cfg(feature="experimental-tmpfs")]
    let writable=matches!(obj.loc,Loc::TmpRoot|Loc::TmpFile(_)|Loc::TmpDir(_));
    #[cfg(not(feature="experimental-tmpfs"))]
    let writable=false;
    if mode & 2 != 0 && obj.kind != Kind::Char && !writable {
        return refuses_change();
    }
    if !may_access(obj, mode, flags & AT_EACCESS == 0) {
        return SyscallResult::err(errno::EACCES);
    }
    if mode != 0 && tree::is_tty(obj.loc) && !crate::drivers::uart::console_present() {
        return SyscallResult::err(errno::ENXIO);
    }
    SyscallResult::ok(0)
}

fn h_access(args: &[u64; 8]) -> SyscallResult {
    access_path(-2, args[0], args[1] as u32, 0)
}

fn h_faccessat(args: &[u64; 8]) -> SyscallResult {
    access_path(args[0] as i32, args[1], args[2] as u32, args[3] as i32)
}

fn h_open(args: &[u64; 8]) -> SyscallResult {
    let mut buf = [0u8; PATH_BUF];
    let n = match path_from_user(args[0], &mut buf) {
        Ok(n) => n,
        Err(e) => return SyscallResult::err(e),
    };
    let res = open_path_mode(&buf[..n], vfs::cwd(), args[1] as i32,args[2] as u16);
    trace_open("open", &buf[..n], args[1] as i32, res);
    res
}

fn h_openat(args: &[u64; 8]) -> SyscallResult {
    let mut buf = [0u8; PATH_BUF];
    let n = match path_from_user(args[1], &mut buf) {
        Ok(n) => n,
        Err(e) => return SyscallResult::err(e),
    };
    // The first argument must be a descriptor open on a directory. An absolute
    // path is resolved from the root and the descriptor is not consulted, but a
    // number that is not open still names nothing to resolve into
    // (decision order step 2 before step 3).
    let fd = args[0] as i32;
    #[cfg(feature="experimental-tmpfs")]
    if fd == -2 || buf[..n].starts_with(b"/") {
        let base = if buf[..n].starts_with(b"/") {tree::ROOT} else { vfs::cwd() };
        let res=open_path_mode(&buf[..n],base,args[2] as i32,args[3] as u16);
        trace_open("openat", &buf[..n], args[2] as i32, res);
        return res;
    }
    let dir = match vfs::object(fd) {
        Some(obj) => obj,
        None => return SyscallResult::err(errno::EBADF),
    };
    if dir.kind != Kind::Dir {
        return SyscallResult::err(errno::ENOTDIR);
    }
    let res = open_path_mode(&buf[..n], dir.loc, args[2] as i32,args[3] as u16);
    trace_open("openat", &buf[..n], args[2] as i32, res);
    res
}

/// A one-line trace of an open, so a boot transcript names the file a loader
/// asked for and the answer it received.
fn trace_open(what: &str, path: &[u8], flags: i32, res: SyscallResult) {
    if res.error {
        crate::println!(
            "[vfs] {}(\"{}\", flags={:#x}) -> errno {}",
            what,
            Trace(path),
            flags,
            res.value as i32
        );
    } else {
        crate::println!(
            "[vfs] {}(\"{}\", flags={:#x}) -> fd {}",
            what,
            Trace(path),
            flags,
            res.value as i32
        );
    }
}

/// Rendering a path for the trace of an open.
///
/// A name is a byte string and no encoding is assumed
/// (`path_grammar.components.name_bytes`), so a byte that is not printable text
/// is written as its hexadecimal value instead of being dropped or replaced.
struct Trace<'a>(&'a [u8]);

impl core::fmt::Display for Trace<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for &b in self.0 {
            if (0x20..0x7f).contains(&b) && b != b'\\' {
                f.write_str(core::str::from_utf8(&[b]).unwrap_or("?"))?;
            } else {
                f.write_str("\\x")?;
                f.write_str(HEX[(b >> 4) as usize])?;
                f.write_str(HEX[(b & 0xf) as usize])?;
            }
        }
        Ok(())
    }
}

/// The hexadecimal digits, one character each.
static HEX: [&str; 16] = [
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f",
];

fn h_close(args: &[u64; 8]) -> SyscallResult {
    match vfs::close(args[0] as i32) {
        Ok(()) => SyscallResult::ok(0),
        Err(e) => SyscallResult::err(e),
    }
}

/// `fcntl(fd, cmd, arg)`: the console descriptor flags, and the descriptors of
/// this layer, which carry no flag word of their own.
fn h_fcntl(args: &[u64; 8]) -> SyscallResult {
    let fd = args[0] as i32;
    let cmd = args[1] as i32;
    // Public Darwin F_GETPATH: the caller supplies PATH_MAX writable bytes.
    // This uses the descriptor's resolved object, not the input alias or PWD.
    if cmd == 50 {
        if vfs::is_pipe(fd) { return SyscallResult::err(errno::ENOTSUP); }
        let mut path = [0u8; PATH_BUF];
        if vfs::is_tty(fd) {
            path[..8].copy_from_slice(b"/dev/tty");
        } else {
            if vfs::is_console_endpoint(fd) {
                return SyscallResult::err(errno::ENOTSUP);
            }
            let Some(obj) = vfs::object(fd) else {
                return SyscallResult::err(errno::EBADF);
            };
            if tree::is_tty(obj.loc) {
                return SyscallResult::err(errno::ENOTSUP);
            }
            if matches!(obj.loc, Loc::Dir { depth: 0, .. }) {
                path[0] = b'/';
            } else if !tree::path_of(obj.loc, &mut path).is_some_and(|len| len > 0) {
                return SyscallResult::err(errno::ENOENT);
            }
        }
        if !uaccess::range_has(args[2], PATH_BUF as u64, uaccess::Access::ReadWrite)
            || unsafe { vm::write_user(args[2], &path) } != Some(PATH_BUF)
        {
            return SyscallResult::err(errno::EFAULT);
        }
        return SyscallResult::ok(0);
    }
    fd_result(match cmd {
        0 => vfs::duplicate(fd, args[2] as i32).map(|n| n as u64),
        1 => vfs::descriptor_flags(fd).map(u64::from),
        2 => vfs::set_descriptor_flags(fd, args[2] as u32).map(|()| 0),
        3 => vfs::status_flags(fd).map(u64::from),
        4 => vfs::set_pollable_status(fd, args[2]).map(|()| 0),
        _ => match vfs::descriptor_flags(fd) {
            Ok(_) => Err(errno::ENOTSUP),
            Err(e) => Err(e),
        },
    })
}

fn fd_result(result: Result<u64, i32>) -> SyscallResult {
    match result { Ok(v) => SyscallResult::ok(v), Err(e) => SyscallResult::err(e) }
}

fn h_pipe(_args: &[u64; 8]) -> SyscallResult {
    // Internal transport only. The actual ARM64 trap splits the two words.
    fd_result(vfs::create_pipe().map(|(read, write)| read as u64 | ((write as u64) << 32)))
}

fn h_dup(args: &[u64; 8]) -> SyscallResult {
    fd_result(vfs::duplicate(args[0] as i32, 0).map(|n| n as u64))
}

fn h_dup2(args: &[u64; 8]) -> SyscallResult {
    fd_result(vfs::duplicate_to(args[0] as i32, args[1] as i32).map(|n| n as u64))
}

// ---------------------------------------------------------------------------
// read, pread, write, lseek
// ---------------------------------------------------------------------------

/// `read(fd, buf, nbyte)` on an object of this layer.
///
/// A directory is refused with `EISDIR` and the enumeration position is left
/// alone; a regular file is read at the descriptor's position, which advances.
pub fn read_file(fd: i32, buf: u64, nbyte: u64) -> SyscallResult {
    #[cfg(feature="experimental-tmpfs")]
    if vfs::object(fd).is_some_and(|o|matches!(o.loc,Loc::TmpFile(_))) {
        if vfs::status_flags(fd).is_ok_and(|s|s&spec::O_ACCMODE==spec::O_WRONLY) {
            return SyscallResult::err(errno::EBADF);
        }
        if !uaccess::range_has(buf,nbyte,uaccess::Access::ReadWrite) {
            return SyscallResult::err(errno::EFAULT);
        }
    }
    if let Some(result) = vfs::read_pipe(fd, buf, nbyte) { return fd_result(result); }
    if vfs::object(fd).is_some_and(|o| o.kind == Kind::Char) {
        if vfs::object(fd).is_some_and(|o| tree::is_tty(o.loc)) {
            // BSD's real console dispatch must consume tty reads and writes.
            return SyscallResult::err(errno::ENOTSUP);
        }
        if vfs::status_flags(fd).unwrap() & spec::O_ACCMODE == spec::O_WRONLY {
            return SyscallResult::err(errno::EBADF);
        }
        // EOF transfers no bytes and does not touch or validate the destination.
        return SyscallResult::ok(0);
    }
    if nbyte == 0 {
        return SyscallResult::ok(0);
    }
    if buf == 0 || !uaccess::validate_user_buffer(buf, nbyte) {
        return SyscallResult::err(errno::EFAULT);
    }
    let mut tmp = [0u8; 256];
    let mut done = 0u64;
    while done < nbyte {
        let want = core::cmp::min(tmp.len() as u64, nbyte - done) as usize;
        match vfs::read(fd, &mut tmp[..want]) {
            Ok(0) => break,
            Ok(n) => {
                // SAFETY: the destination was validated for the whole length.
                if unsafe { vm::write_user(buf + done, &tmp[..n]) }.is_none() {
                    return SyscallResult::err(errno::EFAULT);
                }
                done += n as u64;
            }
            Err(e) => {
                if done == 0 {
                    return SyscallResult::err(e);
                }
                break;
            }
        }
    }
    SyscallResult::ok(done)
}

fn h_pread(args: &[u64; 8]) -> SyscallResult {
    let fd = args[0] as i32;
    let buf = args[1];
    let nbyte = args[2];
    let off = args[3];
    #[cfg(feature="experimental-tmpfs")]
    if vfs::object(fd).is_some_and(|o|matches!(o.loc,Loc::TmpFile(_))) {
        if vfs::status_flags(fd).is_ok_and(|s|s&spec::O_ACCMODE==spec::O_WRONLY) {
            return SyscallResult::err(errno::EBADF);
        }
        if (off as i64)<0 {return SyscallResult::err(errno::EINVAL);}
        if !uaccess::range_has(buf,nbyte,uaccess::Access::ReadWrite) {
            return SyscallResult::err(errno::EFAULT);
        }
    }
    if vfs::is_pipe(fd) { return SyscallResult::err(errno::ESPIPE); }
    if !vfs::is_open(fd) {
        return SyscallResult::err(errno::EBADF);
    }
    if vfs::object(fd).is_some_and(|o| o.kind == Kind::Char) {
        return SyscallResult::err(if vfs::status_flags(fd).unwrap() & spec::O_ACCMODE == spec::O_WRONLY {
            errno::EBADF
        } else {
            errno::ESPIPE
        });
    }
    if nbyte == 0 {
        return SyscallResult::ok(0);
    }
    if buf == 0 || !uaccess::validate_user_buffer(buf, nbyte) {
        return SyscallResult::err(errno::EFAULT);
    }
    let mut tmp = [0u8; 256];
    let mut done = 0u64;
    while done < nbyte {
        let want = core::cmp::min(tmp.len() as u64, nbyte - done) as usize;
        match vfs::read_at(fd, off + done, &mut tmp[..want]) {
            Ok(0) => break,
            Ok(n) => {
                // SAFETY: the destination was validated for the whole length.
                if unsafe { vm::write_user(buf + done, &tmp[..n]) }.is_none() {
                    return SyscallResult::err(errno::EFAULT);
                }
                done += n as u64;
            }
            Err(e) => {
                if done == 0 {
                    return SyscallResult::err(e);
                }
                break;
            }
        }
    }
    SyscallResult::ok(done)
}

/// `write(fd, buf, nbyte)` on an object of this layer: a change, and the tree is
/// read-only.
///
/// The arguments are decided first (step 1), then the descriptor (step 2), then
/// the mount (step 5) — a write to a descriptor that is not open answers 9 and a
/// write to a file of this tree answers 30.
///
/// This is the store's route of call 4 and not a handler of that call: the call's
/// one handler is `syscall::bsd::h_write`, which answers the three standard
/// descriptors itself (`one_binding_per_call`) and sends every other number here.
/// The descriptor step is therefore reached in practice: every number above the
/// third that this table does not hold arrives here and answers 9.
pub fn write_file(fd: i32, buf: u64, nbyte: u64) -> SyscallResult {
    if let Some(result) = vfs::write_pipe(fd, buf, nbyte) { return fd_result(result); }
    #[cfg(feature="experimental-tmpfs")]
    if let Some(result)=vfs::tmp_write(fd,buf,nbyte) { return fd_result(result); }
    if nbyte > crate::abi::contract::write_entry::MAX_LENGTH {
        return SyscallResult::err(errno::EINVAL);
    }
    if vfs::object(fd).is_some_and(|o| o.kind == Kind::Char) {
        if vfs::object(fd).is_some_and(|o| tree::is_tty(o.loc)) {
            // BSD's real console dispatch must consume tty reads and writes.
            return SyscallResult::err(errno::ENOTSUP);
        }
        if vfs::status_flags(fd).unwrap() & spec::O_ACCMODE == spec::O_RDONLY {
            return SyscallResult::err(errno::EBADF);
        }
        if !uaccess::range_has(buf, nbyte, uaccess::Access::Read) {
            return SyscallResult::err(errno::EFAULT);
        }
        return SyscallResult::ok(nbyte);
    }
    if nbyte != 0 && (buf == 0 || !uaccess::validate_user_buffer(buf, nbyte)) {
        return SyscallResult::err(errno::EFAULT);
    }
    if !vfs::is_open(fd) {
        return SyscallResult::err(errno::EBADF);
    }
    refuses_change()
}

fn h_lseek(args: &[u64; 8]) -> SyscallResult {
    if vfs::is_pipe(args[0] as i32) { return SyscallResult::err(errno::ESPIPE); }
    if vfs::object(args[0] as i32).is_some_and(|o| o.kind == Kind::Char) {
        return SyscallResult::err(errno::ESPIPE);
    }
    match vfs::seek(args[0] as i32, args[1] as i64, args[2] as i32) {
        Ok(pos) => SyscallResult::ok(pos),
        Err(e) => SyscallResult::err(e),
    }
}

// ---------------------------------------------------------------------------
// enumeration (`enumeration_contract/directory_entries`)
// ---------------------------------------------------------------------------

/// The length of the record that carries `namlen` bytes of name.
fn record_length(namlen: usize) -> usize {
    (DIRENT_FIXED + namlen + 1 + 7) & !7
}

/// `getdirentries(fd, buf, count, basep)`.
///
/// One record per entry, `.` and `..` included, a returned value of 0 at the end
/// and never for a short buffer, and a partial fill that stops before the record
/// that does not fit.
fn h_getdirentries(args: &[u64; 8]) -> SyscallResult {
    let fd = args[0] as i32;
    let buf = args[1];
    let count = args[2];
    let basep = args[3];
    // Step 1: a length that cannot be meant, and a destination the caller cannot
    // write.
    if count == 0 {
        return SyscallResult::err(errno::EINVAL);
    }
    if buf == 0 || !uaccess::validate_user_buffer(buf, count) {
        return SyscallResult::err(errno::EFAULT);
    }
    if basep != 0 && !uaccess::validate_user_buffer(basep, 8) {
        return SyscallResult::err(errno::EFAULT);
    }
    // Step 2 and the object's kind: a descriptor that is not open answers 9, and
    // one open on something that is not a directory answers 20 — an empty list is
    // not one of the two.
    match vfs::object(fd) {
        Some(obj) => {
            if obj.kind != Kind::Dir {
                return SyscallResult::err(errno::ENOTDIR);
            }
        }
        None => return SyscallResult::err(errno::EBADF),
    }

    let mut record = [0u8; DIRENT_MAX];
    let mut written = 0u64;
    loop {
        let entry = match vfs::peek_entry(fd) {
            Ok(Some(entry)) => entry,
            Ok(None) => break,
            Err(e) => {
                if written == 0 {
                    return SyscallResult::err(e);
                }
                break;
            }
        };
        let namlen = entry.name.len();
        let reclen = record_length(namlen);
        if written + reclen as u64 > count {
            // `buffer_rules.short_buffer`: a buffer that does not hold the first
            // record is `EINVAL` and nothing is written; one that holds some
            // records is filled with those, and never with a partial record.
            if written == 0 {
                return SyscallResult::err(errno::EINVAL);
            }
            break;
        }
        record[..8].copy_from_slice(&entry.ino.to_le_bytes());
        record[8..16].copy_from_slice(&0u64.to_le_bytes());
        record[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
        record[18..20].copy_from_slice(&(namlen as u16).to_le_bytes());
        record[20] = entry.obj.kind.entry_type();
        record[DIRENT_FIXED..DIRENT_FIXED + namlen].copy_from_slice(entry.name.as_bytes());
        for b in record[DIRENT_FIXED + namlen..reclen].iter_mut() {
            *b = 0;
        }
        // SAFETY: the destination was validated for `count` bytes and `reclen`
        // records fit in what is left of it.
        if unsafe { vm::write_user(buf + written, &record[..reclen]) }.is_none() {
            return SyscallResult::err(errno::EFAULT);
        }
        written += reclen as u64;
        if let Err(e) = vfs::advance(fd) {
            return SyscallResult::err(e);
        }
    }
    if basep != 0 {
        // The position cell of the call: the offset this pass reached, which for
        // a directory of this layer is counted in entries and not reported.
        // SAFETY: validated above as a writable 8-byte cell.
        unsafe {
            let _ = vm::write_user_u64(basep, 0);
        }
    }
    SyscallResult::ok(written)
}

// ---------------------------------------------------------------------------
// the type report by name and by descriptor
// ---------------------------------------------------------------------------

fn stat_path(addr: u64, buf_addr: u64, follow_last: bool) -> SyscallResult {
    let mut buf = [0u8; PATH_BUF];
    let n = match path_from_user(addr, &mut buf) {
        Ok(n) => n,
        Err(e) => return SyscallResult::err(e),
    };
    match vfs::resolve(&buf[..n], follow_last) {
        Ok(obj) => publish(buf_addr, obj),
        Err(e) => {
            crate::println!(
                "[vfs] stat(\"{}\") -> errno {}",
                Trace(&buf[..n]),
                e
            );
            SyscallResult::err(e)
        }
    }
}

fn h_stat(args: &[u64; 8]) -> SyscallResult {
    stat_path(args[0], args[1], true)
}

fn h_lstat(args: &[u64; 8]) -> SyscallResult {
    stat_path(args[0], args[1], false)
}

fn h_fstat(args: &[u64; 8]) -> SyscallResult {
    if let Some((ino, queued)) = vfs::pipe_metadata(args[0] as i32) {
        return publish_stat(args[1], 3, spec::S_IFIFO, OwnerMode { uid: 0, gid: 0, bits: 0o600 }, 0, ino, 0, queued, (queued+511)/512, UNKNOWN_TIMES);
    }
    match vfs::object(args[0] as i32) {
        Some(obj) => publish(args[1], obj),
        None => SyscallResult::err(errno::EBADF),
    }
}

/// `fstatat(fd, path, ub, flag)`: the descriptor form of the type report.
///
/// An empty path names the descriptor's own object, and a relative path is
/// resolved from that descriptor when it is one this layer holds open; any other
/// number means the current directory (`descriptor_contract/directory_descriptor.
/// relative_open.sentinel`, whose value this file does not fix).
fn h_fstatat(args: &[u64; 8]) -> SyscallResult {
    let fd = args[0] as i32;
    let mut buf = [0u8; PATH_BUF];
    let n = match path_from_user(args[1], &mut buf) {
        Ok(n) => n,
        Err(e) => return SyscallResult::err(e),
    };
    if n == 0 {
        return h_fstat(&[args[0], args[2], 0, 0, 0, 0, 0, 0]);
    }
    // `AT_SYMLINK_NOFOLLOW` is the one flag bit of this call this layer reads: it
    // is what makes the call the name form of `lstat`.
    let follow = (args[3] as i32) & AT_SYMLINK_NOFOLLOW == 0;
    let base = match vfs::object(fd) {
        Some(obj) if obj.kind == Kind::Dir => obj.loc,
        _ => vfs::cwd(),
    };
    match vfs::resolve_at(base, &buf[..n], follow) {
        Ok(obj) => publish(args[2], obj),
        Err(e) => SyscallResult::err(e),
    }
}

/// `AT_SYMLINK_NOFOLLOW` of the platform's `fstatat`.
const AT_SYMLINK_NOFOLLOW: i32 = 0x0020;

// ---------------------------------------------------------------------------
// the current directory (`path_grammar.current_directory`)
// ---------------------------------------------------------------------------

fn h_chdir(args: &[u64; 8]) -> SyscallResult {
    let mut buf = [0u8; PATH_BUF];
    let n = match path_from_user(args[0], &mut buf) {
        Ok(n) => n,
        Err(e) => return SyscallResult::err(e),
    };
    match vfs::resolve(&buf[..n], true) {
        Ok(obj) if obj.kind == Kind::Dir => {
            #[cfg(feature="experimental-tmpfs")]
            if matches!(obj.loc,Loc::TmpDir(_)) && !may_access(obj,1,false){return SyscallResult::err(errno::EACCES);}
            vfs::set_cwd(obj.loc);
            SyscallResult::ok(0)
        }
        Ok(_) => SyscallResult::err(errno::ENOTDIR),
        Err(e) => SyscallResult::err(e),
    }
}

fn h_fchdir(args: &[u64; 8]) -> SyscallResult {
    match vfs::object(args[0] as i32) {
        Some(obj) if obj.kind == Kind::Dir => {
            #[cfg(feature="experimental-tmpfs")]
            if matches!(obj.loc,Loc::TmpDir(_)){
                if !super::tmpfs::linked_dir(obj.loc){return SyscallResult::err(errno::ENOENT);}
                if !may_access(obj,1,false){return SyscallResult::err(errno::EACCES);}
            }
            vfs::set_cwd(obj.loc);
            SyscallResult::ok(0)
        }
        Some(_) => SyscallResult::err(errno::ENOTDIR),
        None => SyscallResult::err(errno::EBADF),
    }
}

// ---------------------------------------------------------------------------
// the link's own bytes (`path_grammar.symbolic_links.not_resolved`)
// ---------------------------------------------------------------------------

fn readlink_at(base:Loc,fd:Option<i32>,addr:u64,out:u64,count:u64)->SyscallResult{
    let mut buf=[0u8;PATH_BUF];
    let n=match path_from_user(addr,&mut buf){Ok(n)=>n,Err(e)=>return SyscallResult::err(e)};
    #[cfg(feature="experimental-tmpfs")]
    let base=match fd{
        Some(fd)=>match guest_at_base(fd,&buf[..n]){
            Ok(base)=>base,Err(error)=>return SyscallResult::err(error),
        },
        None=>base,
    };
    let _=fd;
    if count==0 || (!cfg!(feature="experimental-tmpfs") && out==0) {
        return SyscallResult::ok(0);
    }
    let obj=match vfs::resolve_at(base,&buf[..n],false){
        Ok(obj)=>obj,Err(error)=>return SyscallResult::err(error),
    };
    if obj.kind!=Kind::Link{return SyscallResult::err(errno::EINVAL);}
    tree::with_link_target(obj.loc,|target|{
        let n=core::cmp::min(target.len() as u64,count) as usize;
        if !uaccess::range_has(out,n as u64,uaccess::Access::ReadWrite){
            return SyscallResult::err(errno::EFAULT);
        }
        match unsafe{vm::write_user(out,&target[..n])}{
            Some(n)=>SyscallResult::ok(n as u64),
            None=>SyscallResult::err(errno::EFAULT),
        }
    }).unwrap_or_else(||SyscallResult::err(errno::ENOENT))
}

fn h_readlink(args:&[u64;8])->SyscallResult{
    readlink_at(vfs::cwd(),None,args[0],args[1],args[2])
}

fn h_readlinkat(args:&[u64;8])->SyscallResult{
    let fd=args[0] as i32;
    let base=vfs::object(fd).filter(|o|o.kind==Kind::Dir).map_or_else(vfs::cwd,|o|o.loc);
    readlink_at(base,Some(fd),args[1],args[2],args[3])
}

#[cfg(feature="experimental-tmpfs")]
fn guest_at_base(fd:i32,path:&[u8])->Result<Loc,i32>{
    if path.is_empty(){return Err(errno::ENOENT);}
    if path[0]==b'/'{return Ok(tree::ROOT);}
    if fd == -2 {return Ok(vfs::cwd());}
    let dir=vfs::object(fd).ok_or(errno::EBADF)?;
    if dir.kind!=Kind::Dir{return Err(errno::ENOTDIR);}
    Ok(dir.loc)
}

#[cfg(feature="experimental-tmpfs")]
fn make_symlink(target:u64,fd:i32,name:u64)->SyscallResult{
    let mut body=[0;PATH_BUF];
    let mut dest=[0;PATH_BUF];
    let len=match path_from_user(target,&mut body){Ok(n)=>n,Err(e)=>return SyscallResult::err(e)};
    let n=match path_from_user(name,&mut dest){Ok(n)=>n,Err(e)=>return SyscallResult::err(e)};
    let base=match guest_at_base(fd,&dest[..n]){Ok(b)=>b,Err(e)=>return SyscallResult::err(e)};
    let (parent,leaf)=match parent_and_name(base,&dest[..n]){
        Ok(pair)=>pair,Err(error)=>return SyscallResult::err(error),
    };
    if let Err(err)=tmp_parent_write(parent){return SyscallResult::err(err);}
    let cred=crate::syscall::credentials::current();
    fd_result(super::tmpfs::symlink(parent,leaf,&body[..len],cred.user.effective,cred.group.effective).map(|_|0))
}

fn h_symlink(_args:&[u64;8])->SyscallResult{
    #[cfg(feature="experimental-tmpfs")]
    {return make_symlink(_args[0],-2,_args[1]);}
    #[cfg(not(feature="experimental-tmpfs"))]
    refuses_change()
}

#[cfg(feature="experimental-tmpfs")]
fn h_symlinkat(args:&[u64;8])->SyscallResult{
    make_symlink(args[0],args[1] as i32,args[2])
}

// ---------------------------------------------------------------------------
// the attribute namespace (`attribute_namespace/generic_attributes`)
// ---------------------------------------------------------------------------

/// The read-only backend holds no attribute at all: a read of any name answers
/// `ENOATTR`, and a listing answers 0 with nothing written — an empty list is a
/// fact and not an error.
fn reads_attribute(args: &[u64; 8], by_descriptor: bool) -> SyscallResult {
    let (path_addr, size_addr) = if by_descriptor {
        (None, args[3])
    } else {
        (Some(args[0]), args[3])
    };
    let base = if by_descriptor {
        match vfs::object(args[0] as i32) {
            Some(obj) => obj.loc,
            None => return SyscallResult::err(errno::EBADF),
        }
    } else {
        vfs::cwd()
    };
    if let Some(addr) = path_addr {
        let mut buf = [0u8; PATH_BUF];
        let n = match path_from_user(addr, &mut buf) {
            Ok(n) => n,
            Err(e) => return SyscallResult::err(e),
        };
        match vfs::resolve_at(base, &buf[..n], true) {
            Ok(_) => {}
            Err(e) => return SyscallResult::err(e),
        }
    } else if !vfs::is_open(args[0] as i32) {
        return SyscallResult::err(errno::EBADF);
    }
    // The namespace exists and holds nothing: the answer of a name is
    // `ENOATTR` and never `ENOENT`, which would send a caller to another path.
    let _ = size_addr;
    SyscallResult::err(errno::ENOATTR)
}

/// The listing of an empty namespace: 0, nothing written — including for a
/// request that only asks for the length.
fn lists_attributes(args: &[u64; 8], by_descriptor: bool) -> SyscallResult {
    if by_descriptor {
        if !vfs::is_open(args[0] as i32) {
            return SyscallResult::err(errno::EBADF);
        }
        return SyscallResult::ok(0);
    }
    let mut buf = [0u8; PATH_BUF];
    let n = match path_from_user(args[0], &mut buf) {
        Ok(n) => n,
        Err(e) => return SyscallResult::err(e),
    };
    match vfs::resolve(&buf[..n], true) {
        Ok(_) => SyscallResult::ok(0),
        Err(e) => SyscallResult::err(e),
    }
}

/// `getxattr(path, name, value, size, position, options)` (234).
fn h_getxattr(args: &[u64; 8]) -> SyscallResult {
    reads_attribute(args, false)
}

/// `fgetxattr(fd, name, value, size, position, options)` (235).
fn h_fgetxattr(args: &[u64; 8]) -> SyscallResult {
    reads_attribute(args, true)
}

/// `listxattr(path, namebuf, bufsize, options)` (240).
fn h_listxattr(args: &[u64; 8]) -> SyscallResult {
    lists_attributes(args, false)
}

/// `flistxattr(fd, namebuf, bufsize, options)` (241).
fn h_flistxattr(args: &[u64; 8]) -> SyscallResult {
    lists_attributes(args, true)
}

// ---------------------------------------------------------------------------
// a mapped file (`mmap_contract/read_only_backing`)
// ---------------------------------------------------------------------------

/// `mmap(addr, len, prot, flags, fd, pos)` of a file's bytes.
///
/// The offset must be a multiple of the alignment the record states
/// (`spec::MMAP_OFFSET_ALIGN`), and it is refused rather than rounded down. A
/// mapping of a directory is `ENODEV`, and a writable shared mapping of a
/// descriptor open read-only is `EACCES`.
pub fn map_file(args: &[u64; 8]) -> SyscallResult {
    let addr = args[0];
    let len = args[1];
    let prot = args[2] as i32;
    let flags = args[3] as i32;
    let fd = args[4] as i32;
    let pos = args[5];
    // Step 1: the arguments.
    if len == 0 || prot & !PROT_ALL != 0 {
        return SyscallResult::err(errno::EINVAL);
    }
    if pos % spec::MMAP_OFFSET_ALIGN != 0 {
        return SyscallResult::err(errno::EINVAL);
    }
    // Step 2 and step 4.
    let obj = match vfs::object(fd) {
        Some(obj) => obj,
        None => return SyscallResult::err(errno::EBADF),
    };
    if obj.kind == Kind::Dir {
        return SyscallResult::err(errno::ENODEV);
    }
    if prot & PROT_WRITE != 0 && flags & MAP_SHARED != 0 {
        return SyscallResult::err(errno::EACCES);
    }
    // Do not advertise a synthetic zero-page mapping for unreadable backing.
    if matches!(obj.loc, Loc::DiskFile(_)) {
        return SyscallResult::err(errno::ENOTSUP);
    }
    let data = tree::data(obj.loc).unwrap_or(&[]);
    if pos >= data.len() as u64 {
        // Nothing of the object is in the mapping: every page of it is outside
        // the file, so the mapping is placed and every access to it faults.
        // SAFETY: the placement is a fresh range of the caller's address space
        // and the content is a kernel slice; nothing of the caller's is touched
        // before the placement succeeds.
        return match unsafe { map_place(addr, len, prot, flags, &[]) } {
            Ok(base) => SyscallResult::ok(base),
            Err(e) => SyscallResult::err(e),
        };
    }
    // SAFETY: as above; the content is the object's bytes from the offset the
    // call names.
    match unsafe { map_place(addr, len, prot, flags, &data[pos as usize..]) } {
        Ok(base) => SyscallResult::ok(base),
        Err(e) => SyscallResult::err(e),
    }
}

/// Place the pages of a mapping and fill the ones the object covers.
///
/// A page that starts at or beyond the object's length is not mapped at all, so
/// an access to it is a translation fault and not a read of zeros
/// (`mmap_contract/read_only_backing.content.past_the_end`). The bytes between
/// the object's last byte and the end of its final page are inside a mapped page
/// and therefore read as zero. A file granule spans multiple hardware pages;
/// retain all of those pages through the end of the file granule, not just the
/// hardware page that holds the last byte. Past that granule, the current fault
/// path still reports a translation fault rather than the required bus signal.
unsafe fn map_place(addr: u64, len: u64, prot: i32, flags: i32, content: &[u8]) -> Result<u64, i32> {
    let placement = if flags & MAP_FIXED != 0 {
        Placement::Fixed {
            base: addr,
            replace: true,
        }
    } else {
        Placement::Anywhere { hint: addr }
    };
    // A mapped file's base is aligned to the record's page size, so that the
    // offset and the base agree on one granule.
    let align = spec::MMAP_OFFSET_ALIGN - 1;
    let mapped_len = len.checked_add(align).ok_or(errno::EINVAL)? & !align;
    let base = match vm::map_region(placement, mapped_len, prot, align, VmaKind::Anon, "mmap.file") {
        Ok(base) => base,
        Err(e) => return Err(e.errno),
    };
    // The bytes are copied through the page tables, so a read-only mapping needs
    // no writable window of its own. Only what the mapping covers is copied: the
    // rest of the object is reachable through a longer request, not through this
    // one.
    let to_copy = core::cmp::min(content.len(), mapped_len as usize);
    let mut copied = 0usize;
    while copied < to_copy {
        let n = core::cmp::min(PAGE_SIZE, to_copy - copied);
        // SAFETY: the page was just mapped by this function, and the write goes
        // to the frame behind it, not to a caller-controlled address.
        if unsafe { vm::write_user(base + copied as u64, &content[copied..copied + n]) }.is_none() {
            // SAFETY: discard only the fresh mapping owned by this operation.
            let _ = unsafe { vm::unmap(base, mapped_len) };
            return Err(errno::EFAULT);
        }
        copied += n;
    }
    // The pages that lie entirely outside the object are not part of it: an
    // access to one of them is a translation fault, never a read of zeros.
    let backed_len = (to_copy as u64 + align) & !align;
    let mut va = base + backed_len;
    while va < base + mapped_len {
        // SAFETY: the address is inside the range this function placed, and the
        // frame behind it belongs to that placement.
        unsafe {
            paging::unmap_user_page_and_free(va);
        }
        va += PAGE_SIZE as u64;
    }
    Ok(base)
}

// ---------------------------------------------------------------------------
// the refusals of the read-only backend
// ---------------------------------------------------------------------------

/// A change of a name or a content that the caller named: the name resolves
/// first, then the mount refuses.
fn refuse_path(addr: u64) -> SyscallResult {
    let mut buf = [0u8; PATH_BUF];
    let n = match path_from_user(addr, &mut buf) {
        Ok(n) => n,
        Err(e) => return SyscallResult::err(e),
    };
    match vfs::resolve(&buf[..n], true) {
        Ok(_) => refuses_change(),
        Err(e) => SyscallResult::err(e),
    }
}

/// A change through a descriptor: the descriptor must be open, then the mount
/// refuses.
fn refuse_fd(fd: i32) -> SyscallResult {
    if !vfs::is_open(fd) {
        return SyscallResult::err(errno::EBADF);
    }
    refuses_change()
}

/// A change that creates a name: nothing resolves, and the mount refuses.
#[cfg(feature="experimental-tmpfs")]
fn tmp_path(addr:u64,follow:bool)->Result<Obj,i32>{
    let mut path=[0;PATH_BUF];
    let len=path_from_user(addr,&mut path)?;
    vfs::resolve(&path[..len],follow)
}

#[cfg(feature="experimental-tmpfs")]
fn tmp_unlink(obj:Obj)->Option<SyscallResult>{
    let id=match obj.loc{
        Loc::TmpRoot=>return Some(SyscallResult::err(errno::EBUSY)),
        Loc::TmpDir(_)=>return Some(SyscallResult::err(errno::EISDIR)),
        Loc::TmpFile(id)|Loc::TmpLink(id)=>id,
        _=>return None,
    };
    if let Err(err)=tmp_can_remove(obj){return Some(SyscallResult::err(err));}
    Some(fd_result(super::tmpfs::unlink(id).map(|_|0)))
}
fn h_unlink(args:&[u64;8])->SyscallResult{
    #[cfg(feature="experimental-tmpfs")]
    {
        let obj=match tmp_path(args[0],false){Ok(obj)=>obj,Err(e)=>return SyscallResult::err(e)};
        if let Some(result)=tmp_unlink(obj){return result;}
    }
    refuse_path(args[0])
}
#[cfg(feature="experimental-tmpfs")]
fn h_unlinkat(args:&[u64;8])->SyscallResult{
    if !matches!(args[2],0|0x80){return SyscallResult::err(errno::ENOTSUP);}
    let mut buf=[0;PATH_BUF];
    let n=match path_from_user(args[1],&mut buf){Ok(n)=>n,Err(e)=>return SyscallResult::err(e)};
    let base=match guest_at_base(args[0] as i32,&buf[..n]){Ok(b)=>b,Err(e)=>return SyscallResult::err(e)};
    if args[2]==0x80{return tmp_rmdir(base,&buf[..n]);}
    match vfs::resolve_at(base,&buf[..n],false){
        Ok(obj)=>tmp_unlink(obj).unwrap_or_else(refuses_change),
        Err(error)=>SyscallResult::err(error),
    }
}

#[cfg(feature="experimental-tmpfs")]
fn tmp_parent_write(parent:Loc)->Result<(),i32>{
    if !matches!(parent,Loc::TmpRoot|Loc::TmpDir(_)){return Err(errno::EROFS);}
    if !super::tmpfs::linked_dir(parent){return Err(errno::ENOENT);}
    if !may_access(Obj::at(parent),3,false){return Err(errno::EACCES);}
    Ok(())
}

#[cfg(feature="experimental-tmpfs")]
fn tmp_can_remove(obj:Obj)->Result<(),i32>{
    let parent=tree::parent(obj.loc);
    tmp_parent_write(parent)?;
    let parent=owner_mode(Obj::at(parent));
    let euid=crate::syscall::credentials::current().user.effective;
    if parent.bits&0o1000!=0 && euid!=0 && euid!=parent.uid && euid!=owner_mode(obj).uid {
        return Err(errno::EPERM);
    }
    Ok(())
}

#[cfg(feature="experimental-tmpfs")]
fn tmp_rmdir(base:Loc,path:&[u8])->SyscallResult{
    let path=&path[..path.iter().rposition(|b|*b!=b'/').map_or(1,|i|i+1).min(path.len())];
    let (_parent,leaf)=match parent_and_name(base,path){
        Ok(pair)=>pair,Err(err)=>return SyscallResult::err(err)
    };
    if matches!(leaf,b"."|b".."){return SyscallResult::err(errno::EINVAL);}
    let obj=match vfs::resolve_at(base,path,false){Ok(obj)=>obj,Err(err)=>return SyscallResult::err(err)};
    match obj.loc{
        Loc::TmpRoot=>SyscallResult::err(errno::EBUSY),
        Loc::TmpDir(id)=>{
            if let Err(err)=tmp_can_remove(obj){return SyscallResult::err(err);}
            if vfs::any_cwd_is(obj.loc){return SyscallResult::err(errno::EBUSY);}
            fd_result(super::tmpfs::rmdir(id).map(|_|0))
        }
        _ if obj.kind!=Kind::Dir=>SyscallResult::err(errno::ENOTDIR),
        _=>refuses_change(),
    }
}

fn h_rmdir(args: &[u64; 8]) -> SyscallResult {
    #[cfg(feature="experimental-tmpfs")]
    {
        let mut path=[0;PATH_BUF];
        let n=match path_from_user(args[0],&mut path){Ok(n)=>n,Err(err)=>return SyscallResult::err(err)};
        return tmp_rmdir(vfs::cwd(),&path[..n]);
    }
    #[cfg(not(feature="experimental-tmpfs"))]
    refuse_path(args[0])
}

#[cfg(feature="experimental-tmpfs")]
fn tmp_chmod(obj:Obj,mode:u64)->Option<SyscallResult>{
    let id=match obj.loc{
        Loc::TmpRoot=>return Some(SyscallResult::err(errno::EPERM)), // sticky mount root is protected
        Loc::TmpFile(id)|Loc::TmpDir(id)=>id,
        _=>return None,
    };
    let euid=crate::syscall::credentials::current().user.effective;
    if euid!=0&&euid!=owner_mode(obj).uid {return Some(SyscallResult::err(errno::EPERM));}
    if mode&0o6000!=0 {return Some(SyscallResult::err(errno::ENOTSUP));}
    Some(fd_result(super::tmpfs::mode(id,mode as u16&0o1777).map(|_|0)))
}

fn h_chmod(args: &[u64; 8]) -> SyscallResult {
    #[cfg(feature="experimental-tmpfs")]
    match tmp_path(args[0],true){
        Ok(obj)=>if let Some(result)=tmp_chmod(obj,args[1]){return result;},
        Err(error)=>return SyscallResult::err(error),
    }
    refuse_path(args[0])
}

fn h_chown(args: &[u64; 8]) -> SyscallResult {
    refuse_path(args[0])
}

#[cfg(feature="experimental-tmpfs")]
fn requested_times(addr:u64)->Result<Option<(Timespec,Timespec)>,i32>{
    if addr==0 {return Ok(None);}
    let mut bytes=[0u8;32];
    if !uaccess::range_has(addr,32,uaccess::Access::Read)
        || unsafe{uaccess::copy_from_user(addr,&mut bytes)}!=Some(32){
        return Err(errno::EFAULT);
    }
    fn parse(data:&[u8])->Result<Timespec,i32>{
        let sec=i64::from_le_bytes(data[..8].try_into().unwrap());
        let micros=i32::from_le_bytes(data[8..12].try_into().unwrap());
        if !(0..1_000_000).contains(&micros){return Err(errno::EINVAL);}
        Ok(Timespec{tv_sec:sec,tv_nsec:i64::from(micros)*1000})
    }
    Ok(Some((parse(&bytes[..16])?,parse(&bytes[16..])?)))
}

#[cfg(feature="experimental-tmpfs")]
fn tmp_utimes(obj:Obj,addr:u64)->Option<SyscallResult>{
    let id=match obj.loc{
        Loc::TmpRoot=>return Some(SyscallResult::err(errno::EPERM)),
        Loc::TmpFile(id)|Loc::TmpDir(id)=>id,
        _=>return None,
    };
    let euid=crate::syscall::credentials::current().user.effective;
    if euid!=0&&euid!=owner_mode(obj).uid {
        if addr!=0 {return Some(SyscallResult::err(errno::EPERM));}
        if !may_access(obj,2,false){return Some(SyscallResult::err(errno::EACCES));}
    }
    let times=match requested_times(addr){Ok(times)=>times,Err(error)=>return Some(SyscallResult::err(error))};
    Some(fd_result(super::tmpfs::utimes(id,times).map(|_|0)))
}

fn h_utimes(args: &[u64; 8]) -> SyscallResult {
    #[cfg(feature="experimental-tmpfs")]
    match tmp_path(args[0],true){
        Ok(obj)=>if let Some(result)=tmp_utimes(obj,args[1]){return result;},
        Err(error)=>return SyscallResult::err(error),
    }
    refuse_path(args[0])
}

#[cfg(feature="experimental-tmpfs")]
fn tmp_truncate(id:u8,len:u64)->SyscallResult{
    if (len as i64)<0 {return SyscallResult::err(errno::EINVAL);}
    fd_result(super::tmpfs::resize(id,len).map(|_|0))
}

fn h_truncate(args: &[u64; 8]) -> SyscallResult {
    #[cfg(feature="experimental-tmpfs")]
    {
        let obj=match tmp_path(args[0],true){Ok(obj)=>obj,Err(e)=>return SyscallResult::err(e)};
        match obj.loc {
            Loc::TmpRoot|Loc::TmpDir(_)=>return SyscallResult::err(errno::EISDIR),
            Loc::TmpFile(id)=>{
                if !may_access(obj,2,false) {return SyscallResult::err(errno::EACCES);}
                return tmp_truncate(id,args[1]);
            }
            _=>{}
        }
    }
    refuse_path(args[0])
}

fn h_setxattr(args: &[u64; 8]) -> SyscallResult {
    refuse_path(args[0])
}

fn h_removexattr(args: &[u64; 8]) -> SyscallResult {
    refuse_path(args[0])
}

fn h_rename(args: &[u64; 8]) -> SyscallResult {
    #[cfg(feature="experimental-tmpfs")]
    {
        let source=match tmp_path(args[0],false){Ok(obj)=>obj,Err(error)=>return SyscallResult::err(error)};
        if source.loc==Loc::TmpRoot {return SyscallResult::err(errno::EBUSY);}
        if let Loc::TmpFile(id)|Loc::TmpLink(id)|Loc::TmpDir(id)=source.loc {
            let mut target=[0;PATH_BUF];
            let size=match path_from_user(args[1],&mut target){
                Ok(size)=>size,
                Err(error)=>return SyscallResult::err(error),
            };
            let (parent,name)=match parent_and_name(vfs::cwd(),&target[..size]){
                Ok(pair)=>pair,
                Err(error)=>return SyscallResult::err(error),
            };
            if !matches!(parent,Loc::TmpRoot|Loc::TmpDir(_)) {return SyscallResult::err(errno::EXDEV);}
            if let Err(err)=tmp_parent_write(parent){return SyscallResult::err(err);}
            if let Err(err)=tmp_can_remove(source){return SyscallResult::err(err);}
            return fd_result(super::tmpfs::rename(id,parent,name).map(|_|0));
        }
    }
    refuse_path(args[0])
}

fn h_fchmod(args: &[u64; 8]) -> SyscallResult {
    #[cfg(feature="experimental-tmpfs")]
    if let Some(obj)=vfs::object(args[0] as i32) {
        if let Some(result)=tmp_chmod(obj,args[1]){return result;}
    }
    refuse_fd(args[0] as i32)
}

fn h_futimes(args: &[u64; 8]) -> SyscallResult {
    #[cfg(feature="experimental-tmpfs")]
    if let Some(obj)=vfs::object(args[0] as i32) {
        if let Some(result)=tmp_utimes(obj,args[1]){return result;}
    }
    refuse_fd(args[0] as i32)
}

fn h_ftruncate(args: &[u64; 8]) -> SyscallResult {
    #[cfg(feature="experimental-tmpfs")]
    if let Some(obj)=vfs::object(args[0] as i32) {
        match obj.loc {
            Loc::TmpRoot|Loc::TmpDir(_)=>return SyscallResult::err(errno::EISDIR),
            Loc::TmpFile(id)=>{
                if vfs::status_flags(args[0] as i32).is_ok_and(|s|s&spec::O_ACCMODE==spec::O_RDONLY) {
                    return SyscallResult::err(errno::EINVAL);
                }
                return tmp_truncate(id,args[1]);
            }
            _=>{}
        }
    }
    refuse_fd(args[0] as i32)
}

#[cfg(feature="experimental-tmpfs")]
fn h_umask(args:&[u64;8])->SyscallResult{
    let old=core::mem::replace(super::umask_slot(),args[0] as u16&0o777);
    SyscallResult::ok(u64::from(old))
}

fn h_fsetxattr(args: &[u64; 8]) -> SyscallResult {
    refuse_fd(args[0] as i32)
}

fn h_fremovexattr(args: &[u64; 8]) -> SyscallResult {
    refuse_fd(args[0] as i32)
}

/// `mkdir`, `link` and `symlink` create a name, so no name of the request must
/// exist for the mount to refuse it.
#[cfg(feature="experimental-tmpfs")]
fn tmp_mkdir(fd:i32,addr:u64,mode:u64)->SyscallResult{
    let mut path=[0;PATH_BUF];
    let n=match path_from_user(addr,&mut path){Ok(n)=>n,Err(err)=>return SyscallResult::err(err)};
    let base=match guest_at_base(fd,&path[..n]){Ok(base)=>base,Err(err)=>return SyscallResult::err(err)};
    let end=path[..n].iter().rposition(|b|*b!=b'/').map_or(1,|i|i+1);
    if &path[..end]==b"/"{return SyscallResult::err(errno::EEXIST);}
    let (parent,leaf)=match parent_and_name(base,&path[..end]){
        Ok(pair)=>pair,Err(err)=>return SyscallResult::err(err)
    };
    if matches!(leaf,b"."|b".."){return SyscallResult::err(errno::EEXIST);}
    if let Err(err)=tmp_parent_write(parent){return SyscallResult::err(err);}
    let cred=crate::syscall::credentials::current();
    let mode=mode as u16&0o1777&!*super::umask_slot();
    fd_result(super::tmpfs::mkdir(parent,leaf,cred.user.effective,cred.group.effective,mode).map(|_|0))
}

fn h_mkdir(_args:&[u64;8])->SyscallResult{
    #[cfg(feature="experimental-tmpfs")]
    {return tmp_mkdir(-2,_args[0],_args[1]);}
    #[cfg(not(feature="experimental-tmpfs"))]
    refuses_change()
}

#[cfg(feature="experimental-tmpfs")]
fn h_mkdirat(args:&[u64;8])->SyscallResult{
    tmp_mkdir(args[0] as i32,args[1],args[2])
}

fn h_creates(_args: &[u64; 8]) -> SyscallResult {
    refuses_change()
}

/// A flush of an object that was not changed answers 0 and does nothing.
fn h_flush(_args: &[u64; 8]) -> SyscallResult {
    SyscallResult::ok(0)
}

/// A flush through a descriptor: the descriptor must be open, and a read-only
/// object has nothing to write back.
fn h_fsync(args: &[u64; 8]) -> SyscallResult {
    let fd = args[0] as i32;
    if vfs::is_console_endpoint(fd) {
        // The console descriptors have nothing to flush either.
        return SyscallResult::ok(0);
    }
    if !vfs::is_open(fd) {
        return SyscallResult::err(errno::EBADF);
    }
    SyscallResult::ok(0)
}

// ---------------------------------------------------------------------------
// registration
// ---------------------------------------------------------------------------

/// The calls whose answer this layer decides by the shape of the request, one
/// row per call number.
///
/// A call is bound once: [`install`] binds these rows and the rows of the
/// refusal table that this table and [`ANSWERED_ELSEWHERE`] do not name, and
/// never both. The assertions below refuse the two mistakes that put two
/// implementations behind one number — the same number twice here, and a number
/// that `syscall::bsd` binds, which is where `read` (3) and `write` (4) belong
/// because the console route of both is that module's.
pub(crate) const CALLS: &[Binding] = &[
    Binding { number: 5, handler: h_open },
    Binding { number: 398, handler: h_open },
    Binding { number: 463, handler: h_openat },
    Binding { number: 466, handler: h_faccessat },
    Binding { number: 6, handler: h_close },
    Binding { number: 399, handler: h_close },
    Binding { number: 42, handler: h_pipe },
    Binding { number: 41, handler: h_dup },
    Binding { number: 90, handler: h_dup2 },
    Binding { number: 92, handler: h_fcntl },
    Binding { number: 230, handler: h_poll },
    Binding { number: 406, handler: h_fcntl },
    Binding { number: 153, handler: h_pread },
    Binding { number: 414, handler: h_pread },
    Binding { number: 196, handler: h_getdirentries },
    Binding { number: 199, handler: h_lseek },
    Binding { number: 188, handler: h_stat },
    Binding { number: 338, handler: h_stat },
    Binding { number: 190, handler: h_lstat },
    #[cfg(feature="experimental-tmpfs")]
    Binding { number: 340, handler: h_lstat },
    Binding { number: 33, handler: h_access },
    Binding { number: 189, handler: h_fstat },
    Binding { number: 339, handler: h_fstat },
    Binding { number: 469, handler: h_fstatat },
    Binding { number: 470, handler: h_fstatat },
    Binding { number: 12, handler: h_chdir },
    Binding { number: 13, handler: h_fchdir },
    Binding { number: 58, handler: h_readlink },
    Binding { number: 473, handler: h_readlinkat },
    Binding { number: 234, handler: h_getxattr },
    Binding { number: 235, handler: h_fgetxattr },
    Binding { number: 240, handler: h_listxattr },
    Binding { number: 241, handler: h_flistxattr },
    Binding { number: 236, handler: h_setxattr },
    Binding { number: 237, handler: h_fsetxattr },
    Binding { number: 238, handler: h_removexattr },
    Binding { number: 239, handler: h_fremovexattr },
    Binding { number: 10, handler: h_unlink },
    #[cfg(feature="experimental-tmpfs")]
    Binding { number: 60, handler: h_umask },
    Binding { number: 137, handler: h_rmdir },
    Binding { number: 128, handler: h_rename },
    Binding { number: 136, handler: h_mkdir },
    #[cfg(feature="experimental-tmpfs")]
    Binding { number: 475, handler: h_mkdirat },
    Binding { number: 57, handler: h_symlink },
    #[cfg(feature="experimental-tmpfs")]
    Binding { number: 472, handler: h_unlinkat },
    #[cfg(feature="experimental-tmpfs")]
    Binding { number: 474, handler: h_symlinkat },
    Binding { number: 9, handler: h_creates },
    Binding { number: 15, handler: h_chmod },
    Binding { number: 16, handler: h_chown },
    Binding { number: 124, handler: h_fchmod },
    Binding { number: 138, handler: h_utimes },
    Binding { number: 139, handler: h_futimes },
    Binding { number: 200, handler: h_truncate },
    Binding { number: 201, handler: h_ftruncate },
    // A flush of one descriptor asks whether the descriptor is open, which the
    // table's answer of 0 does not.
    Binding { number: 95, handler: h_fsync },
];

/// The calls `spec::REFUSALS` lists that this layer does not bind, each with the
/// table that does.
///
/// `write` (4) is the one such call. `syscall::bsd::h_write` answers it for the
/// console and asks this layer for a descriptor of its own table, so the call has
/// one implementation with two routes. Binding it here as well replaced that
/// implementation, and since descriptors 1 and 2 are not in this layer's table
/// the writes that describe a failure were answered 9 and never reached the
/// console: the call that a program's only report goes through was the one call
/// the two modules both answered.
const ANSWERED_ELSEWHERE: &[(u32, &[Binding])] = &[(
    crate::abi::contract::write_entry::NUMBER as u32,
    crate::syscall::bsd::CALLS,
)];

/// True when a call of the refusal table has a handler of its own shape, or is
/// answered by another layer: such a row is answered by the owner and never
/// bound a second time by the walk in [`install`].
const fn claimed(number: u32) -> bool {
    if bound_count(CALLS, number) != 0 {
        return true;
    }
    let mut i = 0;
    while i < ANSWERED_ELSEWHERE.len() {
        if ANSWERED_ELSEWHERE[i].0 == number {
            return true;
        }
        i += 1;
    }
    false
}

/// True when `number` is a call of `backend_contract/staging_tree.changes.table`.
const fn is_refused(number: u32) -> bool {
    let mut i = 0;
    while i < spec::REFUSAL_NUMBERS.len() {
        if spec::REFUSAL_NUMBERS[i] == number {
            return true;
        }
        i += 1;
    }
    false
}

/// One implementation per call number in this layer.
const _: () = assert!(
    repetitions(CALLS) == 0,
    "vfs::ops binds the same call number twice: one number, one implementation"
);

/// ...and no number of this layer is one that `syscall::bsd` binds.
///
/// This is the check the console path of `write` needed. Call 4 was bound by both
/// modules, and because this layer is installed last its handler answered every
/// write — including the writes that are how a program reports anything.
const _: () = assert!(
    overlaps(CALLS, crate::syscall::bsd::CALLS) == 0,
    "vfs::ops and syscall::bsd bind the same call number: the console route and the \
     filesystem route are two branches of one handler, not two handlers"
);

/// A call declared as answered elsewhere is a row of the refusal table, is bound
/// exactly once by the table named with it, and is not bound here.
const _: () = {
    let mut i = 0;
    while i < ANSWERED_ELSEWHERE.len() {
        let number = ANSWERED_ELSEWHERE[i].0;
        let elsewhere = ANSWERED_ELSEWHERE[i].1;
        assert!(
            is_refused(number),
            "vfs::ops: a call declared answered elsewhere is not a row of the refusal table"
        );
        assert!(
            bound_count(elsewhere, number) == 1,
            "vfs::ops: the table named for a call answered elsewhere does not bind it once"
        );
        assert!(
            bound_count(CALLS, number) == 0,
            "vfs::ops: a call declared answered elsewhere is also bound by this layer's table"
        );
        i += 1;
    }
};

/// Every call of the refusal table that this layer binds by its row is a call no
/// other layer answers.
///
/// The walk in [`install`] binds the rows this layer does not name. A row whose
/// number `syscall::bsd` already binds would be the second implementation of a
/// number, so it is refused when the image is built and not replaced when the
/// system boots.
const _: () = {
    let mut i = 0;
    while i < spec::REFUSAL_NUMBERS.len() {
        let number = spec::REFUSAL_NUMBERS[i];
        if !claimed(number) {
            assert!(
                bound_count(crate::syscall::bsd::CALLS, number) == 0,
                "vfs::ops: a row of the refusal table is a call syscall::bsd binds; \
                 name it in ANSWERED_ELSEWHERE instead of letting the walk bind it"
            );
        }
        i += 1;
    }
};

/// Bind one call of this layer, refusing to replace a handler another layer put
/// there.
///
/// This layer is installed last, so a number that is already bound belongs to a
/// module that ran earlier. Replacing it is how `write` lost its console route;
/// a collision is therefore reported and the earlier answer is left standing,
/// which is the direction that keeps a report possible.
fn bind(number: u32, handler: BsdHandler) {
    if crate::syscall::has_bsd(number) {
        crate::println!(
            "[vfs] refusing to bind call {}: the layer that answered it first keeps it",
            number
        );
        return;
    }
    install_table(&[Binding { number, handler }]);
}

/// Register every call of this layer.
///
/// The refusal table is walked, not repeated: a call of
/// `backend_contract/staging_tree.changes.table` that this layer does not name
/// gets [`h_flush`] when its answer is 0 and the refusal of its shape when it is
/// `EROFS`. A call the table does not list is not registered here, and the
/// dispatcher answers it `ENOSYS` — a statement about the call number, not about
/// a facility (`degradation_rule/facility_absent.the_answers`).
pub fn install() {
    // Walking the table means a row the record adds is answered at the next
    // build. A row that names a call this layer's table binds, or a call another
    // layer binds, is skipped: that call has one implementation and the walk is
    // not it.
    for row in spec::REFUSALS {
        if claimed(row.number) {
            continue;
        }
        let answer = if row.answer == 0 { h_flush } else { h_creates };
        bind(row.number, answer);
    }
    for row in CALLS {
        bind(row.number, row.handler);
    }

    // The step count of the decision order this layer answers with is the
    // record's own: the build emits it, and a build-time check refuses an answer
    // that is not an error value of the table.
    const _: () = assert!(spec::DECISION_STEPS == 6);
}

/// Darwin LP64 pollfd is { i32 fd, i16 events, i16 revents }.
fn h_poll(args: &[u64; 8]) -> SyscallResult {
    let user = args[0];
    let count = args[1] as u32 as usize;
    let timeout = args[2] as i32;
    const LIMIT: usize = 128;
    if count > LIMIT || timeout < -1 { return SyscallResult::err(errno::EINVAL); }
    let mut input = [0u8; 8 * LIMIT];
    let bytes = count * 8;
    if bytes != 0 && (!uaccess::range_has(user, bytes as u64, uaccess::Access::ReadWrite)
        || unsafe { vm::read_user(user, &mut input[..bytes]) } != Some(bytes)) {
        return SyscallResult::err(errno::EFAULT);
    }
    let clock=crate::arch::cpu::cntpct_el0();
    let ready=match poll_scan(&mut input[..bytes]){
        Ok(n)=>n,Err(e)=>return SyscallResult::err(e),
    };
    let ready=if ready==0&&timeout!=0{
        match poll_timed(&mut input[..bytes],timeout,clock){
            Ok(n)=>n,Err(e)=>return SyscallResult::err(e),
        }
    }else{ready};
    for (i, slot) in input[..bytes].chunks_exact(8).enumerate() {
        if unsafe { vm::write_user(user + (i * 8 + 6) as u64, &slot[6..8]) }.is_none() {
            return SyscallResult::err(errno::EFAULT);
        }
    }
    SyscallResult::ok(ready)
}

fn poll_scan(input:&mut[u8])->Result<u64,i32>{
    let mut ready=0;
    for slot in input.chunks_exact_mut(8){
        let fd=i32::from_le_bytes(slot[..4].try_into().unwrap());
        let events=u16::from_le_bytes([slot[4],slot[5]]);
        let revents=vfs::poll_fd(fd,events)?;
        slot[6..8].copy_from_slice(&revents.to_le_bytes());
        ready+=u64::from(revents!=0);
    }
    Ok(ready)
}

/// A narrow wait with real timer sleeps, not a spin. Virtio-net has no RX IRQ
/// in this profile, so a 2 ms comparator slice drives its validated RX pump.
/// Pipes can coexist, but no other guest execution may run during this wait.
fn poll_timed(input:&mut[u8],timeout:i32,start:u64)->Result<u64,i32>{
    use crate::{arch::cpu,drivers::virt_irq,syscall::child};
    const MAX_MS:i32=1000;
    if !(1..=MAX_MS).contains(&timeout)||!child::timed_poll_owner()||!virt_irq::available(){
        return Err(errno::ENOTSUP)
    }
    let mut tcp=false;
    for slot in input.chunks_exact(8){
        let fd=i32::from_le_bytes(slot[..4].try_into().unwrap());
        if fd<0{continue}
        if vfs::tcp_endpoint(fd){tcp=true;}
        else if !vfs::is_pipe(fd){return Err(errno::ENOTSUP)}
    }
    if !tcp{return Err(errno::ENOTSUP)}
    let frequency=cpu::read_cntfrq_el0();
    if frequency==0{return Err(errno::ENOTSUP)}
    let ticks=|ms:u64|u64::try_from((u128::from(frequency)*u128::from(ms)).div_ceil(1000)).map_err(|_|errno::EINVAL);
    let end=start.checked_add(ticks(timeout as u64)?).ok_or(errno::EINVAL)?;
    let quantum=ticks(2)?;
    loop{
        if child::timed_poll_interrupted(){return Err(errno::EINTR)}
        let now=cpu::cntpct_el0();
        if now>=end{return Ok(0)}
        if !virt_irq::wait_until(now.saturating_add(quantum).min(end)){return Err(errno::ENOTSUP)}
        if child::timed_poll_interrupted(){return Err(errno::EINTR)}
        let ready=poll_scan(input)?;
        if ready!=0{return Ok(ready)}
    }
}
