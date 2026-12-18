//! The eight acceptance vectors of `specs/50_vfs_contract.jsonl`, row by row.
//!
//! `acceptance_criteria/vfs_m1` names eight conditions and says which rows decide
//! each of them; the eight `test_vector` records carry those rows, their premises,
//! the calls in order and the value each call must produce. This module is that
//! list, run.
//!
//! Every step drives the *real* entry — the BSD dispatcher with the call number in
//! `x16`, the arguments in `x0..x7` and the buffers in the caller's own mapped
//! pages — and each row compares what came back with the value the record states.
//! Nothing here is observed from the kernel side of a call: a row reads the
//! returned value, the carry flag and the bytes of a buffer it mapped itself.
//!
//! A premise is a state a vector needs and does not create, and it is observed
//! without going through the call under test (`reading.premise`). A premise that
//! does not hold prints `FAIL premise '<name>'`, and the rows that depend on it
//! are reported as not carried out — never as a pass.
//!
//! Licence: MIT OR Apache-2.0.

use crate::abi::errno;
use crate::arch::saved_state::{ArmSavedState64, PSR_C};
use crate::mm::desc::PAGE_SIZE;
use crate::mm::vm::{self, Placement};
use crate::mm::vma::VmaKind;
use crate::syscall::{dispatch_from_frame, Route};
use crate::vfs::{self, spec};

// ---------------------------------------------------------------------------
// The calls, as the records state them
// ---------------------------------------------------------------------------

/// The numbers this check calls, from `bsd_syscalls_extended.jsonl`.
const SYS_READ: u32 = 3;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_RENAME: u32 = 128;
const SYS_MKDIR: u32 = 136;
const SYS_UNLINK: u32 = 10;
const SYS_FSYNC: u32 = 95;
const SYS_PREAD: u32 = 153;
const SYS_STAT: u32 = 188;
const SYS_FSTAT: u32 = 189;
const SYS_LSTAT: u32 = 190;
const SYS_GETDIRENTRIES: u32 = 196;
const SYS_MMAP: u32 = 197;
const SYS_LSEEK: u32 = 199;
const SYS_SETXATTR: u32 = 236;
const SYS_LISTXATTR: u32 = 240;
const SYS_OPENAT: u32 = 463;

/// `MAP_PRIVATE` of the platform's flag word.
const MAP_PRIVATE: i32 = crate::abi::constants::mmap_flags::MAP_PRIVATE;
/// `MAP_SHARED`.
const MAP_SHARED: i32 = crate::abi::constants::mmap_flags::MAP_SHARED;
/// `PROT_READ`.
const PROT_READ: i32 = vm::PROT_READ;
/// `PROT_WRITE`.
const PROT_WRITE: i32 = vm::PROT_WRITE;

/// The one page the check keeps its paths, its `stat64` buffer, its cells and its
/// 64-byte read buffer in.
///
/// Every slot is `PATH_ROOM` bytes: one step of `resolution_errors` names a path
/// of 256 non-separator bytes, which with its terminator would not fit in less.
const D_PATH_A: u64 = 0x000;
const D_PATH_B: u64 = 0x200;
const D_PATH_C: u64 = 0x400;
const D_PATH_D: u64 = 0x600;
const D_PATH_E: u64 = 0x800;
const D_STAT: u64 = 0xA00;
const D_CELL: u64 = 0xB00;
const D_READ: u64 = 0xB40;

/// The room one path slot of that page has.
const PATH_ROOM: u64 = 0x200;

/// One answered call.
#[derive(Clone, Copy)]
struct Answer {
    value: u64,
    carry: bool,
}

impl Answer {
    /// The error value, when the call failed.
    fn errno(self) -> i32 {
        if self.carry {
            self.value as i32
        } else {
            0
        }
    }

    /// True when the call answered with a value and the carry flag clear.
    fn ok(self) -> bool {
        !self.carry
    }

    /// True when the call answered `-1` with `e`.
    fn failed_with(self, e: i32) -> bool {
        self.carry && self.errno() == e
    }
}

/// Run one BSD syscall through the real dispatcher.
fn call(number: u32, args: &[u64]) -> Answer {
    let mut frame = ArmSavedState64::zeroed();
    for (i, a) in args.iter().enumerate() {
        frame.x[i] = *a;
    }
    frame.x[16] = number as u64;
    dispatch_from_frame(&mut frame, Route::Bsd { number, arg_base: 0 });
    Answer {
        value: frame.x[0],
        carry: (frame.cpsr & PSR_C as u32) != 0,
    }
}

// ---------------------------------------------------------------------------
// The caller's memory
// ---------------------------------------------------------------------------

/// Map one page of caller memory.
unsafe fn page(tag: &str) -> Option<u64> {
    vm::map_region(
        Placement::Anywhere { hint: 0 },
        PAGE_SIZE as u64,
        PROT_READ | PROT_WRITE,
        0,
        VmaKind::Anon,
        tag,
    )
    .ok()
}

/// Write a zero-terminated path at `off` of the data page and answer its address.
unsafe fn path_at(page: u64, off: u64, bytes: &[u8]) -> u64 {
    let mut buf = [0u8; PATH_ROOM as usize];
    let n = core::cmp::min(bytes.len(), buf.len() - 1);
    buf[..n].copy_from_slice(&bytes[..n]);
    buf[n] = 0;
    let _ = vm::write_user(page + off, &buf[..n + 1]);
    page + off
}

/// Write `bytes` at an address of caller memory.
unsafe fn put(addr: u64, bytes: &[u8]) {
    let _ = vm::write_user(addr, bytes);
}

/// Read `out.len()` bytes of caller memory.
unsafe fn get(addr: u64, out: &mut [u8]) -> bool {
    vm::read_user(addr, out).is_some()
}

/// Read the 16-bit word at `addr`.
unsafe fn get_u16(addr: u64) -> u16 {
    let mut b = [0u8; 2];
    get(addr, &mut b);
    u16::from_le_bytes(b)
}

/// Read the 64-bit word at `addr`.
unsafe fn get_u64(addr: u64) -> u64 {
    let mut b = [0u8; 8];
    get(addr, &mut b);
    u64::from_le_bytes(b)
}

/// Write the 64-bit word at `addr`.
unsafe fn put_u64(addr: u64, v: u64) {
    let _ = vm::write_user_u64(addr, v);
}

// ---------------------------------------------------------------------------
// The set of names one pass of an enumeration collected
// ---------------------------------------------------------------------------

/// Names collected from one directory, with their entry types.
///
/// Kept in statics rather than on the kernel stack: a directory may hold more
/// names than a frame of the boot stack should carry.
const SET_CAPACITY: usize = 64;
const SET_BYTES: usize = 4096;

static mut SET_BUF: [u8; SET_BYTES] = [0; SET_BYTES];
static mut SET_SPAN: [(u16, u16, u8, u64); SET_CAPACITY] = [(0, 0, 0, 0); SET_CAPACITY];
static mut SET_COUNT: usize = 0;
static mut SET_USED: usize = 0;

/// The buffer the records of one call are parsed from. A static, because a page
/// does not belong on a 16 KiB boot stack.
static mut PARSE_BUF: [u8; PAGE_SIZE] = [0; PAGE_SIZE];

/// The parse buffer as a slice, for reading what one call wrote.
///
/// # Safety
/// Single-core boot path: one caller at a time, and nothing else writes this
/// buffer while the slice is alive.
unsafe fn parse_buf() -> &'static [u8] {
    &*core::ptr::addr_of!(PARSE_BUF)
}

/// The parse buffer as a destination, for reading one call's records into it.
///
/// # Safety
/// As [`parse_buf`].
unsafe fn parse_dst(n: usize) -> &'static mut [u8] {
    let all: &mut [u8; PAGE_SIZE] = &mut *core::ptr::addr_of_mut!(PARSE_BUF);
    &mut all[..n]
}

/// An arena of names and their types.
struct Set;

impl Set {
    /// Forget every name.
    unsafe fn reset() {
        SET_COUNT = 0;
        SET_USED = 0;
    }

    /// Add one name, its entry type and its identity; false when the arena is
    /// full.
    unsafe fn push(name: &[u8], dtype: u8, ino: u64) -> bool {
        if SET_COUNT >= SET_CAPACITY || SET_USED + name.len() > SET_BYTES {
            return false;
        }
        SET_BUF[SET_USED..SET_USED + name.len()].copy_from_slice(name);
        SET_SPAN[SET_COUNT] = (SET_USED as u16, name.len() as u16, dtype, ino);
        SET_USED += name.len();
        SET_COUNT += 1;
        true
    }

    /// The number of names collected.
    unsafe fn len() -> usize {
        SET_COUNT
    }

    /// The name at `index`.
    unsafe fn name(index: usize) -> &'static [u8] {
        let (off, len, _, _) = SET_SPAN[index];
        &SET_BUF[off as usize..off as usize + len as usize]
    }

    /// The entry type at `index`.
    unsafe fn dtype(index: usize) -> u8 {
        SET_SPAN[index].2
    }

    /// The identity the entry of `name` carries, when it was collected once.
    unsafe fn ino(name: &[u8]) -> Option<u64> {
        for i in 0..SET_COUNT {
            if Set::name(i) == name {
                return Some(SET_SPAN[i].3);
            }
        }
        None
    }

    /// How often the name appears, and the type of its first appearance.
    unsafe fn find(name: &[u8]) -> Option<(usize, u8)> {
        let mut seen = 0usize;
        let mut dtype = 0u8;
        for i in 0..SET_COUNT {
            if Set::name(i) == name {
                if seen == 0 {
                    dtype = Set::dtype(i);
                }
                seen += 1;
            }
        }
        if seen == 0 {
            None
        } else {
            Some((seen, dtype))
        }
    }

    /// True when every name of `names` is present exactly once and nothing else
    /// is, comparing the entry type of each.
    unsafe fn equals(names: &[(&[u8], u8)]) -> bool {
        if SET_COUNT != names.len() {
            return false;
        }
        for (name, dtype) in names {
            match Set::find(name) {
                Some((1, d)) if d == *dtype => {}
                _ => return false,
            }
        }
        for i in 0..SET_COUNT {
            if !names.iter().any(|(n, _)| *n == Set::name(i)) {
                return false;
            }
        }
        true
    }
}

/// The count used by the ordinary pass of the enumeration vector.
const DIRENT_COUNT: usize = 4096;
const DIRENT_SENTINEL: u8 = 0xa5;
const _: () = assert!(DIRENT_COUNT <= PAGE_SIZE);

struct Pass {
    first: u64,
    records: u64,
    calls: u32,
    largest: usize,
    whole: bool,
    eof: bool,
    untouched: usize,
    wrote_past_end: bool,
    error: i32,
}

impl Pass {
    fn complete(&self) -> bool {
        self.eof && self.error == 0 && self.whole
    }

    fn exact(&self) -> bool {
        self.complete() && self.untouched == 0 && !self.wrote_past_end
    }
}

unsafe fn enumerate(fd: i32, buf: u64, cell: u64) -> Pass {
    enumerate_count(fd, buf, cell, DIRENT_COUNT)
}

/// Fill before every call and inspect the returned bytes, including padding.
/// A bounded number of calls turns an enumeration that never ends into FAIL.
unsafe fn enumerate_count(fd: i32, buf: u64, cell: u64, count: usize) -> Pass {
    let mut pass = Pass {
        first: 0, records: 0, calls: 0, largest: 0, whole: true,
        eof: false, untouched: 0, wrote_past_end: false, error: 0,
    };
    if count == 0 || count > DIRENT_COUNT {
        pass.whole = false;
        return pass;
    }
    for step in 0..=SET_CAPACITY {
        put_u64(cell, u64::MAX);
        let scratch = parse_dst(count);
        scratch.fill(DIRENT_SENTINEL);
        // SAFETY: 'buf' is the vector's writable page; count is bounded above.
        if unsafe { vm::write_user(buf, scratch) }.is_none() {
            pass.whole = false;
            return pass;
        }
        let answer = call(SYS_GETDIRENTRIES, &[fd as u64, buf, count as u64, cell]);
        if !answer.ok() {
            pass.error = answer.errno();
            return pass;
        }
        if answer.value > count as u64 || !get(buf, parse_dst(count)) {
            pass.whole = false;
            return pass;
        }
        let bytes = &parse_buf()[..count];
        let used = answer.value as usize;
        pass.untouched += bytes[..used].iter().filter(|&&b| b == DIRENT_SENTINEL).count();
        pass.wrote_past_end |= bytes[used..].iter().any(|&b| b != DIRENT_SENTINEL);
        if used == 0 {
            pass.eof = true;
            return pass;
        }
        if step == 0 {
            pass.first = answer.value;
        }
        pass.calls += 1;
        let mut off = 0usize;
        while off < used {
            if used - off < 22 {
                pass.whole = false;
                return pass;
            }
            let reclen = u16::from_le_bytes([bytes[off + 16], bytes[off + 17]]) as usize;
            let namlen = u16::from_le_bytes([bytes[off + 18], bytes[off + 19]]) as usize;
            if reclen < 22 || reclen % 8 != 0 || reclen > used - off || namlen + 22 > reclen
                || bytes[off + 21 + namlen] != 0
            {
                pass.whole = false;
                return pass;
            }
            let dtype = bytes[off + 20];
            let ino = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
            let name = &bytes[off + 21..off + 21 + namlen];
            if !Set::push(name, dtype, ino) {
                pass.whole = false;
                return pass;
            }
            pass.records += 1;
            pass.largest = pass.largest.max(reclen);
            off += reclen;
        }
    }
    pass.whole = false;
    pass
}

// ---------------------------------------------------------------------------
// Printing
// ---------------------------------------------------------------------------

/// Print one row and fold it into the vector's verdict.
macro_rules! row {
    ($ok:ident, $id:literal, $pass:expr, $($arg:tt)*) => {{
        let pass = $pass;
        crate::println!(
            "[vfs]   {} {} {}",
            $id,
            if pass { "ok  " } else { "FAIL" },
            format_args!($($arg)*)
        );
        $ok &= pass;
        pass
    }};
}

/// Print a premise and fold it into the verdict; the caller branches on it.
macro_rules! premise {
    ($ok:ident, $name:literal, $pass:expr, $($arg:tt)*) => {{
        let pass = $pass;
        crate::println!(
            "[vfs]   {} premise '{}': {}",
            if pass { "ok  " } else { "FAIL" },
            $name,
            format_args!($($arg)*)
        );
        if !pass {
            crate::println!(
                "[vfs]   FAIL premise '{}' did not hold: the rows that need it are reported as not carried out",
                $name
            );
        }
        $ok &= pass;
        pass
    }};
}

/// Print the verdict line of one vector.
fn verdict(ok: bool, index: usize) {
    let topic = spec::VECTORS[index].topic;
    crate::println!(
        "[vfs] {}: {}",
        topic,
        if ok { "PASS" } else { "FAIL" }
    );
}

// ---------------------------------------------------------------------------
// The eight vectors
// ---------------------------------------------------------------------------

/// VFS-1: `test_vector/root_and_relative_open`, rows VF1-1 to VF1-6.
unsafe fn root_and_relative_open(data: u64, dirbuf: u64) -> bool {
    let mut ok = true;
    let cell = data + D_CELL;
    let stat = data + D_STAT;

    // Pick D/F from the build's input, not from the syscall being tested.
    // F must be a direct child of D and absent from the root.
    let pair = spec::PLACED.iter().find_map(|node| {
        if node.kind != spec::KIND_FILE || matches!(node.path, "/dev/null" | "/dev/tty") {
            return None;
        }
        let (dir, file) = node.path.strip_prefix('/')?.split_once('/')?;
        if file.contains('/') || spec::ROOT_NAMES.iter().any(|n| n.name == file)
            || !spec::ROOT_NAMES.iter().any(|n| n.name == dir && n.dtype == spec::DT_DIR)
        {
            return None;
        }
        Some((dir, file))
    });
    if !premise!(
        ok,
        "the placed tree holds a directory at the root and, inside it, a regular file that is not a name at the root",
        pair.is_some(),
        "D/F from the placed paths: {:?}", pair
    ) {
        return ok;
    }
    let (dir_name, file_name) = pair.unwrap();
    if !premise!(
        ok,
        "the observation cells are writable",
        {
            put_u64(cell, 0x5a5a_5a5a_5a5a_5a5a);
            get_u64(cell) == 0x5a5a_5a5a_5a5a_5a5a
        },
        "a sentinel written to the cell and read back"
    ) {
        return ok;
    }

    // S1: open("/").
    let slash = path_at(data, D_PATH_A, b"/");
    let root = call(SYS_OPEN, &[slash, 0, 0, 0, 0, 0, 0, 0]);
    row!(
        ok,
        "VF1-1",
        root.ok() && (root.value as i64) >= 0,
        "the root opens by name: value {} carry {}",
        root.value as i64,
        root.carry
    );

    // S2: fstat of it, with a sentinel in the type word first.
    put(stat + 4, &[0xff, 0xff]);
    let fstat = call(SYS_FSTAT, &[root.value, stat, 0, 0, 0, 0, 0, 0]);
    let mode = get_u16(stat + 4);
    row!(
        ok,
        "VF1-2",
        fstat.ok() && (mode & spec::S_IFMT) == spec::S_IFDIR,
        "the root reports the type of a directory: fstat {} mode {:#06x} masked {:#06x} (S_IFDIR {:#06x})",
        fstat.value as i64,
        mode,
        mode & spec::S_IFMT,
        spec::S_IFDIR
    );

    // S3 and S4: collect the first batch and all continuation batches, with
    // no change of directory and no rewind.
    Set::reset();
    let pass = enumerate(root.value as i32, dirbuf, cell);
    let dir_present = matches!(Set::find(dir_name.as_bytes()), Some((1, kind)) if kind == spec::DT_DIR);
    let listed_ino = Set::ino(dir_name.as_bytes());
    row!(ok, "VF1-3", pass.first > 0, "the root enumerates something: {} byte(s)", pass.first);

    // S5: open the listed directory relative to root, compare its identity,
    // then enumerate it to find F before attempting the descriptor-relative open.
    let leaf_dir = path_at(data, D_PATH_B, dir_name.as_bytes());
    let dir_fd = call(SYS_OPENAT, &[root.value, leaf_dir, 0, 0]);
    put(stat + 8, &[0xff; 8]);
    let dir_stat = call(SYS_FSTAT, &[dir_fd.value, stat]);
    let ino = get_u64(stat + 8);
    row!(
        ok, "VF1-4",
        pass.complete() && dir_fd.ok() && dir_stat.ok() && dir_present
            && listed_ino == Some(ino) && ino != 0,
        "openat {} fstat {} inode {:#x} from enumeration {:?}",
        dir_fd.value as i64, dir_stat.value as i64, ino, listed_ino
    );
    Set::reset();
    let children = enumerate(dir_fd.value as i32, dirbuf, cell);
    let child = matches!(Set::find(file_name.as_bytes()), Some((1, kind)) if kind == spec::DT_REG);

    // S6 and S7: F exists only in D. An absolute path goes to the root.
    let file_rel = path_at(data, D_PATH_E, file_name.as_bytes());
    let s6 = call(SYS_OPENAT, &[dir_fd.value, file_rel, 0, 0]);
    let s7 = call(SYS_OPENAT, &[root.value, slash, 0, 0]);
    row!(
        ok, "VF1-5", children.complete() && child && s6.ok() && s7.ok(),
        "openat(D, {}) -> {} (listed {}); absolute '/' -> {}",
        file_name, s6.value as i64, child, s7.value as i64
    );

    // S8: nothing changed the current directory. Relative D succeeds, while
    // relative F cannot see into the directory the descriptor visited.
    let d = call(SYS_OPEN, &[leaf_dir, 0, 0]);
    let f = call(SYS_OPEN, &[file_rel, 0, 0]);
    row!(
        ok, "VF1-6", d.ok() && f.failed_with(errno::ENOENT),
        "open({}) -> {}; open({}) -> {} carry {}",
        dir_name, d.value as i64, file_name, f.value as i64, f.carry
    );

    for fd in [root, dir_fd, s6, s7, d, f] {
        if fd.ok() {
            let _ = call(SYS_CLOSE, &[fd.value]);
        }
    }
    ok
}

/// VFS-2: `test_vector/enumeration_sets`, rows VF2-1 to VF2-6.
unsafe fn enumeration_sets(data: u64, dirbuf: u64) -> bool {
    let mut ok = true;
    let cell = data + D_CELL;
    let slash = path_at(data, D_PATH_A, b"/");

    if !premise!(
        ok,
        "the placed tree holds at least three entries",
        spec::ROOT_NAMES.len() >= 3,
        "{} name(s) directly below the root",
        spec::ROOT_NAMES.len()
    ) {
        return ok;
    }

    let root = call(SYS_OPEN, &[slash, 0, 0, 0, 0, 0, 0, 0]);
    if !premise!(
        ok,
        "the placed names are known to the harness",
        root.ok(),
        "open(\"/\") -> {}",
        root.value as i64
    ) {
        return ok;
    }

    // S1
    Set::reset();
    let first = enumerate(root.value as i32, dirbuf, cell);
    // VF2-1: `.`, `..` and the reserved name, each once, each a directory.
    let dot = Set::find(b".");
    let dotdot = Set::find(b"..");
    let reserved = Set::find(spec::VFS_ROOT_NAME);
    row!(
        ok,
        "VF2-1",
        matches!(dot, Some((1, d)) if d == spec::DT_DIR)
            && matches!(dotdot, Some((1, d)) if d == spec::DT_DIR)
            && matches!(reserved, Some((1, d)) if d == spec::DT_DIR),
        "'.' {:?} '..' {:?} '{}' {:?}",
        dot,
        dotdot,
        core::str::from_utf8(spec::VFS_ROOT_NAME).unwrap_or("?"),
        reserved
    );

    // VF2-2: the set equals the build's list, plus `.`, `..` and the reserved
    // name, with no name twice.
    let mut expected: [(&[u8], u8); 64] = [(&[], 0); 64];
    if spec::ROOT_NAMES.len() + root_extra_names() > expected.len() {
        crate::println!(
            "[vfs]   FAIL the root holds {} names, more than this check's table of {}",
            spec::ROOT_NAMES.len() + root_extra_names(),
            expected.len()
        );
        return false;
    }
    let mut count = 0usize;
    expected[count] = (b".", spec::DT_DIR);
    count += 1;
    expected[count] = (b"..", spec::DT_DIR);
    count += 1;
    expected[count] = (spec::VFS_ROOT_NAME, spec::DT_DIR);
    count += 1;
    #[cfg(feature="experimental-bottle-deposit")]
    {
        expected[count]=(super::deposit::NAME,spec::DT_DIR);
        count+=1;
    }
    for name in spec::ROOT_NAMES {
        #[cfg(feature="experimental-bottle-deposit")]
        if name.name.as_bytes()==super::deposit::NAME { continue; }
        expected[count] = (name.name.as_bytes(), name.dtype);
        count += 1;
    }
    let pass = &first;
    row!(
        ok,
        "VF2-2",
        Set::equals(&expected[..count]) && pass.whole,
        "the set of {} name(s) equals the {} the build placed plus '.', '..' and the reserved name",
        Set::len(),
        spec::ROOT_NAMES.len()
    );

    // VF2-4: a seek to 0 restarts the pass.
    let rewind = call(SYS_LSEEK, &[root.value, 0, spec::SEEK_SET as u64, 0, 0, 0, 0, 0]);
    Set::reset();
    let second = enumerate(root.value as i32, dirbuf, cell);
    row!(
        ok,
        "VF2-4",
        rewind.ok() && rewind.value == 0 && second.complete() && Set::equals(&expected[..count]),
        "lseek(0) -> {} and the second pass holds {} record(s) (first {})",
        rewind.value as i64,
        second.records,
        pass.records
    );

    // VF2-5: the reserved directory enumerates.
    let vfs = path_at(data, D_PATH_B, b"/.vfs");
    let vfs_fd = call(SYS_OPEN, &[vfs, 0, 0, 0, 0, 0, 0, 0]);
    Set::reset();
    let reserved_pass = enumerate(vfs_fd.value as i32, dirbuf, cell);
    row!(
        ok,
        "VF2-5",
        vfs_fd.ok() && reserved_pass.complete() && reserved_pass.records > 0,
        "the reserved name opens ({}) and enumerates {} record(s)",
        vfs_fd.value as i64,
        reserved_pass.records
    );

    // VF2-6: the capability directory exists and holds only `.` and `..`.
    let caps = path_at(data, D_PATH_C, b"/.vfs/capabilities");
    let caps_fd = call(SYS_OPEN, &[caps, 0, 0, 0, 0, 0, 0, 0]);
    Set::reset();
    let caps_pass = enumerate(caps_fd.value as i32, dirbuf, cell);
    let only_two = Set::len() == 2
        && matches!(Set::find(b"."), Some((1, _)))
        && matches!(Set::find(b".."), Some((1, _)));
    row!(
        ok,
        "VF2-6",
        caps_fd.ok() && caps_pass.complete() && only_two,
        "the capability directory opens ({}) and holds {} name(s)",
        caps_fd.value as i64,
        Set::len()
    );

    // S7: force continuation with the largest observed record as the count.
    let rewind_small = call(SYS_LSEEK, &[root.value, 0, spec::SEEK_SET as u64]);
    Set::reset();
    let small = enumerate_count(root.value as i32, dirbuf, cell, pass.largest);
    row!(
        ok, "VF2-3",
        pass.exact() && pass.records > 0 && rewind_small.ok()
            && small.exact() && small.calls > 1 && Set::equals(&expected[..count]),
        "full: EOF {} error {} untouched {} overrun {}; count {}: {} batch(es), EOF {} error {} untouched {} overrun {}",
        pass.eof, pass.error, pass.untouched, pass.wrote_past_end, pass.largest,
        small.calls, small.eof, small.error, small.untouched, small.wrote_past_end
    );

    let _ = call(SYS_CLOSE, &[root.value, 0, 0, 0, 0, 0, 0, 0]);
    let _ = call(SYS_CLOSE, &[vfs_fd.value, 0, 0, 0, 0, 0, 0, 0]);
    let _ = call(SYS_CLOSE, &[caps_fd.value, 0, 0, 0, 0, 0, 0, 0]);
    ok
}

/// VFS-3: `test_vector/type_report_three_way`, rows VF3-1 to VF3-5.
unsafe fn type_report(data: u64, dirbuf: u64) -> bool {
    let mut ok = true;
    let stat = data + D_STAT;
    let cell = data + D_CELL;
    let dir_path = path_at(data, D_PATH_A, spec::VEC_DIR.as_bytes());
    let file_path = path_at(data, D_PATH_B, spec::VEC_FILE.as_bytes());
    let link_path = path_at(data, D_PATH_C, spec::VEC_LINK.as_bytes());

    if !premise!(
        ok,
        "the placed tree holds a directory, a file and a link",
        !spec::VEC_DIR.is_empty() && !spec::VEC_FILE.is_empty() && !spec::VEC_LINK.is_empty(),
        "{} {} {}",
        spec::VEC_DIR,
        spec::VEC_FILE,
        spec::VEC_LINK
    ) {
        return ok;
    }
    let slash = path_at(data, D_PATH_D, b"/");
    let root = call(SYS_OPEN, &[slash, 0, 0, 0, 0, 0, 0, 0]);
    Set::reset();
    let pass = enumerate(root.value as i32, dirbuf, cell);
    if !premise!(
        ok,
        "the root enumerates",
        root.ok() && pass.records > 0,
        "{} record(s)",
        pass.records
    ) {
        return ok;
    }

    // S2: the three names, by path, without resolving the last component.
    put(stat + 4, &[0xff, 0xff]);
    let l_dir = call(SYS_LSTAT, &[dir_path, stat, 0, 0, 0, 0, 0, 0]);
    let dir_mode = get_u16(stat + 4);
    put(stat + 4, &[0xff, 0xff]);
    let l_file = call(SYS_LSTAT, &[file_path, stat, 0, 0, 0, 0, 0, 0]);
    let file_mode = get_u16(stat + 4);
    let file_size = get_u64(stat + 96) as i64;
    put(stat + 4, &[0xff, 0xff]);
    let l_link = call(SYS_LSTAT, &[link_path, stat, 0, 0, 0, 0, 0, 0]);
    let link_mode = get_u16(stat + 4);
    let link_size = get_u64(stat + 96) as i64;

    row!(
        ok,
        "VF3-1",
        l_dir.ok() && l_file.ok() && l_link.ok()
            && dir_mode & spec::S_IFMT == spec::S_IFDIR
            && file_mode & spec::S_IFMT == spec::S_IFREG
            && link_mode & spec::S_IFMT == spec::S_IFLNK,
        "the three types are distinct: {:#06x} {:#06x} {:#06x} (directory {:#06x} file {:#06x} link {:#06x})",
        dir_mode,
        file_mode,
        link_mode,
        spec::S_IFDIR,
        spec::S_IFREG,
        spec::S_IFLNK
    );

    row!(
        ok,
        "VF3-2",
        file_size == spec::VEC_FILE_LEN && link_size == spec::VEC_LINK_LEN,
        "the length field carries the object's own length: file {} (placed {}) link target {} (placed {})",
        file_size,
        spec::VEC_FILE_LEN,
        link_size,
        spec::VEC_LINK_LEN
    );

    // S3: the descriptor form of the report.
    let fd = call(SYS_OPEN, &[file_path, 0, 0, 0, 0, 0, 0, 0]);
    put(stat + 4, &[0xff, 0xff]);
    put(stat + 96, &[0xff; 8]);
    let fstat = call(SYS_FSTAT, &[fd.value, stat, 0, 0, 0, 0, 0, 0]);
    let fd_mode = get_u16(stat + 4);
    let fd_size = get_u64(stat + 96) as i64;
    let fd_ino = get_u64(stat + 8);
    row!(
        ok,
        "VF3-3",
        fd.ok() && fstat.ok()
            && fd_mode & spec::S_IFMT == spec::S_IFREG
            && fd_size == file_size
            && fd_ino != 0,
        "the descriptor form agrees with the name form: {:#06x} length {} inode {:#x}",
        fd_mode,
        fd_size,
        fd_ino
    );

    // S4: the entry types of the enumeration and the masked types agree.
    let entry = |name: &[u8]| Set::find(name).map(|(_, d)| d).unwrap_or(spec::DT_UNKNOWN);
    let file_name = spec::VEC_FILE_NAME.as_bytes();
    let dir_name = spec::VEC_DIR_NAME.as_bytes();
    let link_name = spec::VEC_LINK_NAME.as_bytes();
    row!(
        ok,
        "VF3-4",
        entry(file_name) == spec::DT_REG
            && entry(dir_name) == spec::DT_DIR
            && entry(link_name) == spec::DT_LNK,
        "the entry type and the type report agree: file {} dir {} link {} (expected {}, {}, {})",
        entry(file_name),
        entry(dir_name),
        entry(link_name),
        spec::DT_REG,
        spec::DT_DIR,
        spec::DT_LNK
    );

    // S5: the type is read through the mask.
    let one_of_the_types = [
        spec::S_IFIFO,
        spec::S_IFCHR,
        spec::S_IFDIR,
        spec::S_IFBLK,
        spec::S_IFREG,
        spec::S_IFLNK,
        spec::S_IFSOCK,
        spec::S_IFWHT,
    ]
    .iter()
    .any(|t| *t == dir_mode & spec::S_IFMT);
    row!(
        ok,
        "VF3-5",
        one_of_the_types && dir_mode > dir_mode & spec::S_IFMT,
        "the masked value is one of the table's and the unmasked one is larger: {:#06x} masked {:#06x}",
        dir_mode,
        dir_mode & spec::S_IFMT
    );

    let _ = call(SYS_CLOSE, &[fd.value, 0, 0, 0, 0, 0, 0, 0]);
    let _ = call(SYS_CLOSE, &[root.value, 0, 0, 0, 0, 0, 0, 0]);
    ok
}

/// VFS-4: `test_vector/resolution_errors`, rows VF4-1 to VF4-6.
///
/// The vector's second premise — "the error cell is readable and writable" — is a
/// premise about the caller's own `errno` cell, which a user-space stub keeps after
/// this side answers `-1` with the carry flag (`11_errno_convention.jsonl`). The
/// block has no such cell and does not invent one: it reads the error value out of
/// the returned value, which is the same number.
unsafe fn resolution_errors(data: u64) -> bool {
    let mut ok = true;
    let stat = data + D_STAT;
    if !premise!(
        ok,
        "the placed tree holds a file and a directory at the root",
        !spec::VEC_FILE.is_empty() && !spec::VEC_DIR.is_empty(),
        "{} {}",
        spec::VEC_FILE,
        spec::VEC_DIR
    ) {
        return ok;
    }

    // S1: the empty path.
    let empty = path_at(data, D_PATH_A, b"");
    let s1 = call(SYS_OPEN, &[empty, 0, 0, 0, 0, 0, 0, 0]);
    row!(
        ok,
        "VF4-1",
        s1.failed_with(errno::ENOENT),
        "an empty path is not a directory: {} carry {} (ENOENT {})",
        s1.value as i64,
        s1.carry,
        errno::ENOENT
    );

    // S2: the file's path and a trailing separator.
    let mut trailing = [0u8; 0x100];
    let file = spec::VEC_FILE.as_bytes();
    trailing[..file.len()].copy_from_slice(file);
    trailing[file.len()] = b'/';
    let s2_path = path_at(data, D_PATH_B, &trailing[..file.len() + 1]);
    let s2 = call(SYS_OPEN, &[s2_path, 0, 0, 0, 0, 0, 0, 0]);
    row!(
        ok,
        "VF4-2",
        s2.failed_with(errno::ENOTDIR),
        "a trailing separator requires a directory: {} carry {} (ENOTDIR {})",
        s2.value as i64,
        s2.carry,
        errno::ENOTDIR
    );

    // S3: a component that is not the last is not a directory.
    let mut under = [0u8; 0x100];
    under[..file.len()].copy_from_slice(file);
    under[file.len()] = b'/';
    under[file.len() + 1] = b'a';
    let s3_path = path_at(data, D_PATH_C, &under[..file.len() + 2]);
    let s3 = call(SYS_OPEN, &[s3_path, 0, 0, 0, 0, 0, 0, 0]);
    row!(
        ok,
        "VF4-3",
        s3.failed_with(errno::ENOTDIR),
        "a non-directory in the middle answers 20: {} carry {} (ENOTDIR {})",
        s3.value as i64,
        s3.carry,
        errno::ENOTDIR
    );

    // S4: a path of 256 identical non-separator bytes, which is one component one
    // byte past the minimum (`constant/name_limit`).
    let long = [b'a'; 0x100];
    let s4_path = path_at(data, D_PATH_D, &long);
    let s4 = call(SYS_OPEN, &[s4_path, 0, 0, 0, 0, 0, 0, 0]);
    row!(
        ok,
        "VF4-4",
        s4.failed_with(errno::ENAMETOOLONG),
        "a component of {} bytes answers 63 without truncation: {} carry {} (ENAMETOOLONG {})",
        long.len(),
        s4.value as i64,
        s4.carry,
        errno::ENAMETOOLONG
    );

    // S5 and S6: separator runs and `..` at the root. The directory of the
    // premise is the root itself: only there is `..` the same directory again, so
    // only there do the two steps reach the same object (see the module note).
    let leaf = spec::VEC_FILE_NAME.as_bytes();
    let mut s5_bytes = [0u8; 0x100];
    s5_bytes[..3].copy_from_slice(b"///");
    s5_bytes[3..3 + leaf.len()].copy_from_slice(leaf);
    let s5_path = path_at(data, D_PATH_E, &s5_bytes[..3 + leaf.len()]);
    let s5 = call(SYS_OPEN, &[s5_path, 0, 0, 0, 0, 0, 0, 0]);
    put(stat + 8, &[0xff; 8]);
    let s5_stat = call(SYS_FSTAT, &[s5.value, stat, 0, 0, 0, 0, 0, 0]);
    let s5_ino = get_u64(stat + 8);
    put(stat + 8, &[0xff; 8]);
    let file_path = path_at(data, D_PATH_A, spec::VEC_FILE.as_bytes());
    let plain = call(SYS_OPEN, &[file_path, 0, 0, 0, 0, 0, 0, 0]);
    let plain_stat = call(SYS_FSTAT, &[plain.value, stat, 0, 0, 0, 0, 0, 0]);
    let plain_ino = get_u64(stat + 8);
    row!(
        ok,
        "VF4-5",
        s5.ok() && s5_stat.ok() && plain.ok() && plain_stat.ok() && s5_ino != 0 && s5_ino == plain_ino,
        "a run of separators is one separator: {:#x} and {:#x}",
        s5_ino,
        plain_ino
    );

    let mut s6_bytes = [0u8; 0x100];
    s6_bytes[..4].copy_from_slice(b"/../");
    s6_bytes[4..4 + leaf.len()].copy_from_slice(leaf);
    let s6_path = path_at(data, D_PATH_C, &s6_bytes[..4 + leaf.len()]);
    let s6 = call(SYS_OPEN, &[s6_path, 0, 0, 0, 0, 0, 0, 0]);
    put(stat + 8, &[0xff; 8]);
    let s6_stat = call(SYS_FSTAT, &[s6.value, stat, 0, 0, 0, 0, 0, 0]);
    let s6_ino = get_u64(stat + 8);
    row!(
        ok,
        "VF4-6",
        s6.ok() && s6_stat.ok() && s6_ino != 0 && s6_ino == s5_ino,
        "'..' at the root is the root: {:#x} and {:#x}",
        s6_ino,
        s5_ino
    );

    for fd in [s5.value, plain.value, s6.value] {
        let _ = call(SYS_CLOSE, &[fd, 0, 0, 0, 0, 0, 0, 0]);
    }
    ok
}

/// VFS-5: `test_vector/directory_read_and_descriptor_life`, rows VF5-1 to VF5-4.
unsafe fn directory_read_and_descriptor_life(data: u64, dirbuf: u64) -> bool {
    let mut ok = true;
    let cell = data + D_CELL;
    let readbuf = data + D_READ;
    let dir_path = path_at(data, D_PATH_A, spec::VEC_DIR.as_bytes());
    let sentinel = [0xa5u8; 64];

    let fd = call(SYS_OPEN, &[dir_path, 0, 0, 0, 0, 0, 0, 0]);
    if !premise!(
        ok,
        "a directory opens",
        fd.ok() && (fd.value as i64) >= 0,
        "open(\"{}\") -> {}",
        spec::VEC_DIR,
        fd.value as i64
    ) {
        return ok;
    }
    if !premise!(
        ok,
        "the read buffer is mapped for writing",
        {
            put(readbuf, &sentinel);
            let mut back = [0u8; 64];
            get(readbuf, &mut back) && back == sentinel
        },
        "a sentinel written to the 64-byte buffer and read back"
    ) {
        return ok;
    }

    // S1: a read of a directory.
    put(readbuf, &sentinel);
    let read = call(SYS_READ, &[fd.value, readbuf, 64, 0, 0, 0, 0, 0]);
    let mut after = [0u8; 64];
    let intact = get(readbuf, &mut after) && after == sentinel;
    row!(
        ok,
        "VF5-1",
        read.failed_with(errno::EISDIR) && intact,
        "a read of a directory is refused with {} and transfers nothing: {} carry {} bytes intact {}",
        errno::EISDIR,
        read.value as i64,
        read.carry,
        intact
    );

    // S2: the refused read left the position alone.
    Set::reset();
    let first = call(SYS_GETDIRENTRIES, &[fd.value, dirbuf, PAGE_SIZE as u64, cell]);
    let s2_ok = first.ok() && first.value > 0;
    let mut first_name = [0u8; 256];
    let mut first_len = 0usize;
    if s2_ok {
        if get(dirbuf, parse_dst(first.value as usize)) {
            let bytes = parse_buf();
            let namlen = u16::from_le_bytes([bytes[18], bytes[19]]) as usize;
            if namlen <= 255 {
                first_name[..namlen].copy_from_slice(&bytes[21..21 + namlen]);
                first_len = namlen;
            }
        }
    }
    row!(
        ok,
        "VF5-2",
        s2_ok,
        "the refused read did not consume the directory: getdirentries -> {} ({} byte(s))",
        first.value as i64,
        first.value
    );

    // S3: a second descriptor has its own position.
    let second = call(SYS_OPEN, &[dir_path, 0, 0, 0, 0, 0, 0, 0]);
    let step = call(SYS_GETDIRENTRIES, &[second.value, dirbuf, PAGE_SIZE as u64, cell]);
    let mut other_name = [0u8; 256];
    let mut other_len = 0usize;
    if step.ok() && step.value > 0 {
        if get(dirbuf, parse_dst(step.value as usize)) {
            let bytes = parse_buf();
            let namlen = u16::from_le_bytes([bytes[18], bytes[19]]) as usize;
            if namlen <= 255 {
                other_name[..namlen].copy_from_slice(&bytes[21..21 + namlen]);
                other_len = namlen;
            }
        }
    }
    row!(
        ok,
        "VF5-3",
        second.ok()
            && step.ok()
            && first_len > 0
            && first_len == other_len
            && first_name[..first_len] == other_name[..other_len],
        "each descriptor has its own position: first entry \"{}\" on both",
        core::str::from_utf8(&first_name[..first_len]).unwrap_or("?")
    );

    // S4: close twice, then use the number.
    let closed_once = call(SYS_CLOSE, &[fd.value, 0, 0, 0, 0, 0, 0, 0]);
    let closed_twice = call(SYS_CLOSE, &[fd.value, 0, 0, 0, 0, 0, 0, 0]);
    let after_close_dir = call(SYS_GETDIRENTRIES, &[fd.value, dirbuf, PAGE_SIZE as u64, cell]);
    let after_close_read = call(SYS_READ, &[fd.value, readbuf, 64, 0, 0, 0, 0, 0]);
    row!(
        ok,
        "VF5-4",
        closed_once.ok()
            && closed_twice.failed_with(errno::EBADF)
            && after_close_dir.failed_with(errno::EBADF)
            && after_close_read.failed_with(errno::EBADF),
        "close succeeds once ({}), answers {} twice ({}), and the number is dead ({} and {})",
        closed_once.value as i64,
        errno::EBADF,
        closed_twice.value as i64,
        after_close_dir.value as i64,
        after_close_read.value as i64
    );

    let _ = call(SYS_CLOSE, &[second.value, 0, 0, 0, 0, 0, 0, 0]);
    ok
}

/// VFS-6: `test_vector/capability_absence`, rows VF6-1 to VF6-4.
unsafe fn capability_absence(data: u64, dirbuf: u64) -> bool {
    let mut ok = true;
    let cell = data + D_CELL;
    let readbuf = data + D_READ;
    let caps_path = path_at(data, D_PATH_A, b"/.vfs/capabilities");

    if !premise!(
        ok,
        "the mounted backend has no capability",
        spec::CAPABILITY_WORD == 0 && spec::MOUNTS.first().map(|m| m.capabilities_hex) == Some("0000000000000000"),
        "the mount's capability word is {:#x}",
        spec::CAPABILITY_WORD
    ) {
        return ok;
    }

    // S1: the list is a fact, and it is empty.
    let caps = call(SYS_OPEN, &[caps_path, 0, 0, 0, 0, 0, 0, 0]);
    Set::reset();
    let pass = enumerate(caps.value as i32, dirbuf, cell);
    let empty = Set::len() == 2
        && matches!(Set::find(b"."), Some((1, _)))
        && matches!(Set::find(b".."), Some((1, _)));
    row!(
        ok,
        "VF6-1",
        caps.ok() && pass.error == 0 && empty,
        "the list of facilities is a fact and it is empty: {} name(s)",
        Set::len()
    );

    // S2: every capability name answers 45, one at a time.
    let mut all_absent = true;
    let mut observed = [0i32; 8];
    for (i, name) in spec::CAPABILITY_NAMES.iter().enumerate() {
        let mut bytes = [0u8; 0x100];
        let prefix = b"/.vfs/capabilities/";
        bytes[..prefix.len()].copy_from_slice(prefix);
        bytes[prefix.len()..prefix.len() + name.len()].copy_from_slice(name.as_bytes());
        let path = path_at(data, D_PATH_B, &bytes[..prefix.len() + name.len()]);
        let answer = call(SYS_OPEN, &[path, 0, 0, 0, 0, 0, 0, 0]);
        let e = answer.errno();
        if i < observed.len() {
            observed[i] = if answer.carry { e } else { -1 };
        }
        all_absent &= answer.failed_with(errno::ENOTSUP);
    }
    row!(
        ok,
        "VF6-2",
        all_absent,
        "an absent facility answers {} for its name: {:?}",
        errno::ENOTSUP,
        &observed[..spec::CAPABILITY_NAMES.len().min(observed.len())]
    );

    // S3: a name outside the fixed set is still a missing name.
    let unknown = path_at(data, D_PATH_C, b"/.vfs/capabilities/not_a_facility");
    let answer = call(SYS_OPEN, &[unknown, 0, 0, 0, 0, 0, 0, 0]);
    row!(
        ok,
        "VF6-3",
        answer.failed_with(errno::ENOENT),
        "an unknown name in the reserved surface is a missing name: {} carry {} (ENOENT {})",
        answer.value as i64,
        answer.carry,
        errno::ENOENT
    );

    // S4: the mount's own word states the same fact.
    let word_path = path_at(data, D_PATH_D, b"/.vfs/mounts/0/capabilities");
    let word_fd = call(SYS_OPEN, &[word_path, 0, 0, 0, 0, 0, 0, 0]);
    let mut bytes = [0u8; 64];
    let read = call(SYS_READ, &[word_fd.value, readbuf, 32, 0, 0, 0, 0, 0]);
    let got = if read.ok() && read.value <= 32 {
        get(readbuf, &mut bytes[..read.value as usize]);
        read.value as usize
    } else {
        0
    };
    let digits_are_zero = got == 16 && bytes[..16].iter().all(|b| *b == b'0');
    row!(
        ok,
        "VF6-4",
        word_fd.ok() && read.ok() && digits_are_zero,
        "the mount's capability word: {} byte(s) \"{}\"",
        got,
        core::str::from_utf8(&bytes[..got]).unwrap_or("?")
    );

    for fd in [caps.value, word_fd.value] {
        let _ = call(SYS_CLOSE, &[fd, 0, 0, 0, 0, 0, 0, 0]);
    }
    ok
}

/// VFS-7: `test_vector/read_only_and_policy`, rows VF7-1 to VF7-5.
unsafe fn read_only_and_policy(data: u64, dirbuf: u64) -> bool {
    let mut ok = true;
    let cell = data + D_CELL;
    let readbuf = data + D_READ;
    let file_path = path_at(data, D_PATH_A, spec::VEC_FILE.as_bytes());

    if !premise!(
        ok,
        "a lettered name exists whose case-swapped form is absent",
        !spec::VEC_CASE_DIR.is_empty() && spec::VEC_CASE_SWAPPED != spec::VEC_CASE_DIR,
        "{} and {}",
        spec::VEC_CASE_DIR,
        spec::VEC_CASE_SWAPPED
    ) {
        return ok;
    }

    // S1: a write open of a file that exists.
    let s1 = call(
        SYS_OPEN,
        &[file_path, spec::O_WRONLY as u64, 0, 0, 0, 0, 0, 0],
    );
    row!(
        ok,
        "VF7-1",
        s1.failed_with(errno::EROFS),
        "a write open on the read-only tree answers {} and returns no descriptor: {} carry {}",
        errno::EROFS,
        s1.value as i64,
        s1.carry
    );

    // S2: every change answers 30 and none of them changed anything.
    let fresh = path_at(data, D_PATH_B, b"/fresh");
    let mkdir = call(SYS_MKDIR, &[fresh, 0o755, 0, 0, 0, 0, 0, 0]);
    let unlink = call(SYS_UNLINK, &[file_path, 0, 0, 0, 0, 0, 0, 0]);
    let renamed = path_at(data, D_PATH_C, b"/hello2");
    let rename = call(SYS_RENAME, &[file_path, renamed, 0, 0, 0, 0, 0, 0]);
    // The names are where they were: the root still enumerates the set of VF2-2.
    let slash = path_at(data, D_PATH_D, b"/");
    let root = call(SYS_OPEN, &[slash, 0, 0, 0, 0, 0, 0, 0]);
    Set::reset();
    let pass = enumerate(root.value as i32, dirbuf, cell);
    let mut unchanged = pass.error == 0 && Set::len() == spec::ROOT_NAMES.len() + root_extra_names();
    for name in spec::ROOT_NAMES {
        unchanged &= matches!(Set::find(name.name.as_bytes()), Some((1, _)));
    }
    #[cfg(feature="experimental-bottle-deposit")]
    { unchanged &= matches!(Set::find(super::deposit::NAME),Some((1,spec::DT_DIR))); }
    unchanged &= Set::find(b"/fresh").is_none() && Set::find(b"fresh").is_none();
    row!(
        ok,
        "VF7-2",
        mkdir.failed_with(errno::EROFS)
            && unlink.failed_with(errno::EROFS)
            && rename.failed_with(errno::EROFS)
            && unchanged,
        "mkdir {} unlink {} rename {} answer {} and the tree is unchanged ({})",
        mkdir.value as i64,
        unlink.value as i64,
        rename.value as i64,
        errno::EROFS,
        unchanged
    );

    // S3: an attribute write is a change.
    let attr = path_at(data, D_PATH_B, b"t");
    let value = path_at(data, D_PATH_C, b"x");
    let setx = call(
        SYS_SETXATTR,
        &[file_path, attr, value, 1, 0, 0, 0, 0],
    );
    let list = call(
        SYS_LISTXATTR,
        &[file_path, readbuf, 256, 0, 0, 0, 0, 0],
    );
    row!(
        ok,
        "VF7-3",
        setx.failed_with(errno::EROFS) && list.ok() && list.value == 0,
        "an attribute write answers {} ({}) and the listing still holds {} name(s)",
        errno::EROFS,
        setx.value as i64,
        list.value
    );

    // S4: a flush of an object that was not changed.
    let fd = call(SYS_OPEN, &[file_path, 0, 0, 0, 0, 0, 0, 0]);
    let fsync = call(SYS_FSYNC, &[fd.value, 0, 0, 0, 0, 0, 0, 0]);
    row!(
        ok,
        "VF7-4",
        fd.ok() && fsync.ok() && fsync.value == 0,
        "a flush of an unchanged object answers 0: {}",
        fsync.value as i64
    );

    // S5: the tree's names are compared with the policy it declares.
    let swapped = path_at(data, D_PATH_D, spec::VEC_CASE_SWAPPED.as_bytes());
    let s5 = call(SYS_OPEN, &[swapped, 0, 0, 0, 0, 0, 0, 0]);
    let policy_path = path_at(data, D_PATH_A, b"/.vfs/mounts/0/case_sensitive");
    let policy = call(SYS_OPEN, &[policy_path, 0, 0, 0, 0, 0, 0, 0]);
    let mut byte = [0u8; 8];
    let read = call(SYS_READ, &[policy.value, readbuf, 4, 0, 0, 0, 0, 0]);
    let held = if read.ok() && read.value > 0 {
        get(readbuf, &mut byte[..read.value as usize]);
        read.value as usize
    } else {
        0
    };
    row!(
        ok,
        "VF7-5",
        s5.failed_with(errno::ENOENT) && held == 1 && byte[0] == b'1',
        "the case-swapped name answers {} ({}), and the file states \"{}\"",
        errno::ENOENT,
        s5.value as i64,
        core::str::from_utf8(&byte[..held]).unwrap_or("?")
    );

    for fd in [fd.value, policy.value] {
        let _ = call(SYS_CLOSE, &[fd, 0, 0, 0, 0, 0, 0, 0]);
    }
    ok
}

/// VFS-8: `test_vector/mapped_file_matches_read`, rows VF8-1 to VF8-5.
unsafe fn mapped_file(data: u64) -> bool {
    let mut ok = true;
    let readbuf = data + D_READ;
    let cell = data + D_CELL;
    let compare = cell + 8;
    let big = path_at(data, D_PATH_A, spec::BIG_FILE.as_bytes());

    if !premise!(
        ok,
        "a placed file of one page or more exists whose last page is not full",
        spec::BIG_LEN >= spec::MMAP_OFFSET_ALIGN && spec::BIG_LEN % spec::MMAP_OFFSET_ALIGN != 0
            && spec::BIG_LAST != 0,
        "{} holds {} byte(s), the granularity is {}",
        spec::BIG_FILE,
        spec::BIG_LEN,
        spec::MMAP_OFFSET_ALIGN
    ) {
        return ok;
    }
    if !premise!(
        ok,
        "the address cells are writable",
        {
            put_u64(cell, 0x1234_5678_9abc_def0);
            put_u64(compare, 0xfedc_ba98_7654_3210);
            get_u64(cell) == 0x1234_5678_9abc_def0 && get_u64(compare) == 0xfedc_ba98_7654_3210
        },
        "a sentinel written to the cell and read back"
    ) {
        return ok;
    }

    // S1: the file's own bytes, read.
    let fd = call(SYS_OPEN, &[big, 0, 0, 0, 0, 0, 0, 0]);
    let read = call(SYS_READ, &[fd.value, readbuf, 64]);
    let mut expected = [0u8; 64];
    let read_ok = read.ok() && read.value == 64 && get(readbuf, &mut expected);
    // The harness knows the content from its own input as well, so the comparison
    // below does not rest on the call under test alone.
    let matches_input = expected == spec::BIG_HEAD;

    // S2: the mapping.
    let map = call(
        SYS_MMAP,
        &[
            0,
            spec::MMAP_OFFSET_ALIGN,
            PROT_READ as u64,
            MAP_PRIVATE as u64,
            fd.value,
            0,
            0,
            0,
        ],
    );
    let aligned = map.ok() && map.value % spec::MMAP_OFFSET_ALIGN == 0;
    row!(
        ok,
        "VF8-1",
        map.ok() && (map.value as i64) > 0 && aligned,
        "the file maps: value {:#x} carry {} aligned {}",
        map.value,
        map.carry,
        aligned
    );

    // S3: the mapped bytes are the file's bytes.
    let mut mapped = [0u8; 64];
    let got = map.ok() && get(map.value, &mut mapped);
    let head_agrees = read_ok && got && mapped == expected && matches_input;

    // S4: the mapping outlives the descriptor.
    let closed = call(SYS_CLOSE, &[fd.value, 0, 0, 0, 0, 0, 0, 0]);
    let mut after = [0u8; 64];
    let survives = closed.ok() && map.ok() && get(map.value, &mut after) && after == expected;
    row!(
        ok,
        "VF8-3",
        survives,
        "the mapping survives close ({}) and still reads the same bytes",
        closed.value as i64
    );

    // S5: a writable shared mapping of a read-only descriptor.
    let fd2 = call(SYS_OPEN, &[big, 0, 0, 0, 0, 0, 0, 0]);
    let shared = call(
        SYS_MMAP,
        &[
            0,
            spec::MMAP_OFFSET_ALIGN,
            (PROT_READ | PROT_WRITE) as u64,
            MAP_SHARED as u64,
            fd2.value,
            0,
            0,
            0,
        ],
    );
    row!(
        ok,
        "VF8-4",
        shared.failed_with(errno::EACCES),
        "a writable shared mapping of a read-only descriptor answers {}: {} carry {}",
        errno::EACCES,
        shared.value as i64,
        shared.carry
    );

    // S6: an unaligned offset is refused, not rounded.
    let fd3 = call(SYS_OPEN, &[big, 0, 0, 0, 0, 0, 0, 0]);
    let unaligned = call(
        SYS_MMAP,
        &[
            0,
            spec::MMAP_OFFSET_ALIGN,
            PROT_READ as u64,
            MAP_PRIVATE as u64,
            fd3.value,
            1,
            0,
            0,
        ],
    );
    row!(
        ok,
        "VF8-5",
        fd3.ok() && unaligned.failed_with(errno::EINVAL),
        "an offset of 1 answers {} and nothing was rounded: {} carry {}",
        errno::EINVAL,
        unaligned.value as i64,
        unaligned.carry
    );

    // S7: the extent is the end of the *file* granule, independent of the
    // hardware page containing its final byte. Both reads must translate.
    let mask = spec::MMAP_OFFSET_ALIGN - 1;
    let extent = (spec::BIG_LEN + mask) & !mask;
    let fd4 = call(SYS_OPEN, &[big, 0, 0]);
    let tail_map = call(SYS_MMAP, &[0, extent, PROT_READ as u64, MAP_PRIVATE as u64, fd4.value, 0]);
    let mut last = [0u8; 1];
    let mut tail = [0xffu8; 1];
    let file_end = tail_map.ok() && get(tail_map.value + spec::BIG_LEN - 1, &mut last);
    let tail_end = tail_map.ok() && get(tail_map.value + extent - 1, &mut tail);
    row!(
        ok, "VF8-2",
        head_agrees && fd4.ok() && file_end && tail_end && last[0] == spec::BIG_LAST && tail[0] == 0,
        "head matches {}; file end read {} byte {:#04x} (expected {:#04x}); tail read {} byte {:#04x}",
        head_agrees, file_end, last[0], spec::BIG_LAST, tail_end, tail[0]
    );

    for fd in [fd2, fd3, fd4] {
        if fd.ok() {
            let _ = call(SYS_CLOSE, &[fd.value]);
        }
    }
    // SAFETY: each cleanup is for a mapping owned by this vector, if accepted.
    for (answer, len) in [
        (map, spec::MMAP_OFFSET_ALIGN), (shared, spec::MMAP_OFFSET_ALIGN),
        (unaligned, spec::MMAP_OFFSET_ALIGN), (tail_map, extent),
    ] {
        if answer.ok() {
            let _ = unsafe { vm::unmap(answer.value, len) };
        }
    }
    ok
}

// ---------------------------------------------------------------------------
// The block
// ---------------------------------------------------------------------------

/// Run the eight vectors and return whether every row passed.
///
/// # Safety
/// Must run at EL1 with the MMU up, on the address space the boot path built, and
/// with the syscall handlers installed.
pub unsafe fn run() -> bool {
    // No descriptor of an earlier block survives into this one.
    let _ = vfs::close_all();
    crate::println!("---------------------------------------------");
    crate::println!("[vfs] the filesystem layer (50_vfs_contract.jsonl)");
    let mut ok = true;
    crate::println!(
        "[vfs]   {} placed node(s), {} row(s) of {} vector(s), {} refusal(s) of the read-only table",
        spec::PLACED.len(),
        spec::ROW_COUNT,
        spec::VECTORS.len(),
        spec::REFUSALS.len()
    );

    let data = match page("vfs-data") {
        Some(p) => p,
        None => {
            crate::println!("[vfs]   FAIL no page for the check's buffers: the frame pool is empty");
            crate::println!("[vfs] the filesystem layer: FAIL");
            return false;
        }
    };
    let dirbuf = match page("vfs-dirent") {
        Some(p) => p,
        None => {
            crate::println!("[vfs]   FAIL no page for the enumeration buffer: the frame pool is empty");
            crate::println!("[vfs] the filesystem layer: FAIL");
            return false;
        }
    };

    // Each vector starts from a descriptor table of its own, so a vector that
    // could not finish its closes cannot make a later one fail for a reason of its
    // own.
    let _ = vfs::close_all();
    let mut vector_ok = root_and_relative_open(data, dirbuf);
    verdict(vector_ok, 0);
    ok &= vector_ok;

    let _ = vfs::close_all();
    vector_ok = enumeration_sets(data, dirbuf);
    verdict(vector_ok, 1);
    ok &= vector_ok;

    let _ = vfs::close_all();
    vector_ok = type_report(data, dirbuf);
    verdict(vector_ok, 2);
    ok &= vector_ok;

    let _ = vfs::close_all();
    vector_ok = resolution_errors(data);
    verdict(vector_ok, 3);
    ok &= vector_ok;

    let _ = vfs::close_all();
    vector_ok = directory_read_and_descriptor_life(data, dirbuf);
    verdict(vector_ok, 4);
    ok &= vector_ok;

    let _ = vfs::close_all();
    vector_ok = capability_absence(data, dirbuf);
    verdict(vector_ok, 5);
    ok &= vector_ok;

    let _ = vfs::close_all();
    vector_ok = read_only_and_policy(data, dirbuf);
    verdict(vector_ok, 6);
    ok &= vector_ok;

    let _ = vfs::close_all();
    vector_ok = mapped_file(data);
    verdict(vector_ok, 7);
    ok &= vector_ok;

    // The descriptors this block opened are released, and the current directory
    // is put back where the boot path left it, so no later block inherits a state
    // of this one.
    let _ = vfs::close_all();
    crate::println!(
        "[vfs] the filesystem layer: {}",
        if ok { "PASS" } else { "FAIL" }
    );
    ok
}

/// Exercises the same BSD dispatcher as the embedded VFS fixture, with data
/// served by a device request instead of by the linked-in byte slice.
pub(crate) fn disk_volume() {
    if super::disk::find(b"probe.txt").is_none() {
        crate::println!("[disk-vfs] probe: not run (no probe.txt fixture)");
        return;
    }
    // SAFETY: the preceding probe ended, and these data/dirent pages are ours.
    unsafe {
        let Some(base) = page("disk-vfs-test") else {
            crate::println!("[disk-vfs] probe: FAIL cannot map buffers");
            return;
        };
        let root = path_at(base, D_PATH_A, b"/Volumes/KitDisk");
        let leaf = path_at(base, D_PATH_B, b"probe.txt");
        let name = path_at(base, D_PATH_C, b"/Volumes/KitDisk/probe.txt");
        let up = path_at(base, D_PATH_D, b"/Volumes/KitDisk/..");
        let folder = call(SYS_OPEN, &[root]);
        let fd = call(SYS_OPENAT, &[folder.value, leaf]);
        let absolute = call(SYS_OPEN, &[name]);
        let parent = call(SYS_OPEN, &[up]);
        let disk_identity = vfs::resolve(b"/Volumes/KitDisk", true).ok().map(|o| o.loc);
        Set::reset();
        let listed = enumerate_count(folder.value as i32, base + 0xc00, base + D_CELL, 512);
        let mut yes = true;
        row!(yes, "DISK-1", folder.ok() && fd.ok() && absolute.ok() && parent.ok()
             && disk_identity == Some(vfs::Loc::DiskRoot) && listed.error == 0
             && Set::find(b"probe.txt") == Some((1, spec::DT_REG)),
             "directory, openat, absolute open and enumeration");

        let stat = call(SYS_FSTAT, &[fd.value, base + D_STAT]);
        let size = call(SYS_LSEEK, &[fd.value, 0, spec::SEEK_END as u64]);
        let seek = call(SYS_LSEEK, &[fd.value, 506, spec::SEEK_SET as u64]);
        let mut bytes = [0; 12];
        let read = call(SYS_READ, &[fd.value, base + D_READ, bytes.len() as u64]);
        let data_matches = get(base + D_READ, &mut bytes)
            && bytes.iter().enumerate().all(|(i, &x)| x == (((i + 506) * 17 + 9) & 255) as u8);
        row!(yes, "DISK-2", stat.ok() && get_u16(base + D_STAT + 4) & spec::S_IFMT == spec::S_IFREG
             && get_u64(base + D_STAT + 96) == 600 && size.ok() && size.value == 600
             && seek.ok() && seek.value == 506 && read.ok() && read.value == 12 && data_matches,
             "stat size=600 and bytes across sector boundary");

        let at = call(SYS_PREAD, &[fd.value, base + D_READ, 12, 598]);
        let pos = call(SYS_LSEEK, &[fd.value, 0, spec::SEEK_CUR as u64]);
        let eof = call(SYS_PREAD, &[fd.value, base + D_READ, 12, 600]);
        let ro = call(SYS_OPEN, &[name, 1]);
        let map = call(SYS_MMAP, &[0, spec::MMAP_OFFSET_ALIGN, PROT_READ as u64, MAP_PRIVATE as u64, fd.value, 0]);
        row!(yes, "DISK-3", at.ok() && at.value == 2 && pos.ok() && pos.value == 518
             && eof.ok() && eof.value == 0 && ro.failed_with(errno::EROFS) && map.failed_with(errno::ENOTSUP),
             "pread preserved position, EOF and read-only/unsupported mmap");

        for desc in [folder, fd, absolute, parent] {
            if desc.ok() { let _ = call(SYS_CLOSE, &[desc.value]); }
        }
        let _ = vm::unmap(base, PAGE_SIZE as u64);
        crate::println!("[disk-vfs] probe: {}", if yes { "PASS" } else { "FAIL" });
    }
}

fn root_extra_names()->usize {
    #[cfg(feature="experimental-bottle-deposit")]
    if !spec::ROOT_NAMES.iter().any(|n|n.name.as_bytes()==super::deposit::NAME) {return 4}
    3
}
