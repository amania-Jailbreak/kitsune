//! The tree the first backend presents, and the surface the system owns above it.
//!
//! Two sources of objects, and one namespace:
//!
//! * the **first backend** (`backend_contract/staging_tree`), a read-only tree
//!   this build places. Its directories are not entries of a table: they are
//!   derived from the paths of the nodes that were placed, so a directory exists
//!   exactly then, and only then, when something below it does. A directory is
//!   therefore named by one of its own descendants (`Loc::Dir { lodestar, depth
//!   }`), which keeps a directory identifiable without storing a path per
//!   descriptor.
//! * the **reserved surface** (`constant/reserved_names`), which lives in the
//!   namespace of the root of the mount table and is answered before any backend
//!   is asked, so a placed entry with those bytes is shadowed and never visible.
//!
//! Everything here is a pure function of `vfs::spec` and the location, so a
//! caller needs no lock, no cache and no allocation. The identity of an object
//! (`type_report/stat_mode.identity`) is a hash of its canonical path and is
//! therefore stable across the two names of one object only when those names are
//! the same path — which is why the resolution canonicalises before it asks.
//!
//! Licence: MIT OR Apache-2.0.

use crate::vfs::{disk, spec};

/// The kind of an object.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// A directory.
    Dir,
    /// A regular file.
    File,
    /// A built-in character device.
    Char,
    /// A symbolic link, reported by `lstat` and by an enumeration entry.
    Link,
}

impl Kind {
    /// The type byte of an enumeration record (`constant/entry_type`).
    pub const fn entry_type(self) -> u8 {
        match self {
            Kind::Dir => spec::DT_DIR,
            Kind::File => spec::DT_REG,
            Kind::Char => spec::DT_CHR,
            Kind::Link => spec::DT_LNK,
        }
    }

    /// The type value of `st_mode`, already masked by `S_IFMT`
    /// (`constant/file_type`).
    pub const fn file_type(self) -> u16 {
        match self {
            Kind::Dir => spec::S_IFDIR,
            Kind::File => spec::S_IFREG,
            Kind::Char => spec::S_IFCHR,
            Kind::Link => spec::S_IFLNK,
        }
    }
}

/// A node of the reserved surface (`constant/reserved_names`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Res {
    /// The reserved name itself: `/.vfs`.
    Root,
    /// `/.vfs/capabilities`.
    Caps,
    /// `/.vfs/capabilities/<name>`: a regular file when the facility exists and
    /// the answer 45 when it does not.
    Cap(u8),
    /// `/.vfs/mounts`.
    Mounts,
    /// `/.vfs/mounts/<index>`.
    Mount(u8),
    /// `/.vfs/mounts/<index>/<field>`, an index into
    /// [`spec::MOUNT_SURFACE_FILES`].
    Field(u8, u8),
}

/// Where an object sits in the one namespace.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Loc {
    /// A directory of the first backend: the first `depth` components of
    /// `spec::PLACED[lodestar].path`. `depth == 0` is the mount table's root.
    Dir { lodestar: u16, depth: u16 },
    /// A placed node: a regular file, or a symbolic link whose data is its
    /// target.
    Placed(u16),
    /// Root's /Volumes overlay and its mounted test disk.
    Volumes,
    DiskRoot,
    DiskFile(u8),
    #[cfg(feature="experimental-tmpfs")]
    TmpRoot,
    #[cfg(feature="experimental-tmpfs")]
    TmpPrefix,
    #[cfg(feature="experimental-tmpfs")]
    TmpFile(u8),
    #[cfg(feature="experimental-tmpfs")]
    TmpDir(u8),
    #[cfg(feature="experimental-tmpfs")]
    TmpLink(u8),
    /// A node of the reserved surface.
    Reserved(Res),
}

/// The root directory of the mount table (`mount_model/volume_table.table.root`).
pub const ROOT: Loc = Loc::Dir {
    lodestar: 0,
    depth: 0,
};

/// One object: its kind and where it sits.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Obj {
    pub kind: Kind,
    pub loc: Loc,
}

impl Obj {
    /// The object at `loc`, with the kind that location carries.
    pub fn at(loc: Loc) -> Obj {
        Obj {
            kind: kind_of(loc),
            loc,
        }
    }
}

/// A name: bytes, length-counted, never zero-terminated
/// (`name_resolution/path_grammar.components.name_bytes`).
#[derive(Clone, Copy)]
pub struct Name {
    buf: [u8; spec::NAME_MAX + 1],
    len: u16,
}

impl Name {
    /// An empty name.
    pub const fn new() -> Self {
        Self {
            buf: [0; spec::NAME_MAX + 1],
            len: 0,
        }
    }

    /// The bytes of the name.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }

    /// The length of the name in bytes.
    pub fn len(&self) -> usize {
        self.len as usize
    }

    /// True when nothing was written.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Replace the name with `bytes`; false when it is longer than a component
    /// may be (`constant/name_limit`).
    pub fn set(&mut self, bytes: &[u8]) -> bool {
        if bytes.len() > spec::NAME_MAX {
            return false;
        }
        self.buf[..bytes.len()].copy_from_slice(bytes);
        self.len = bytes.len() as u16;
        true
    }

    /// Append one byte; false when the name would leave the limit.
    pub fn push(&mut self, b: u8) -> bool {
        if self.len as usize >= spec::NAME_MAX {
            return false;
        }
        self.buf[self.len as usize] = b;
        self.len += 1;
        true
    }
}

/// One entry of an enumeration.
#[derive(Clone, Copy)]
pub struct Entry {
    pub name: Name,
    pub obj: Obj,
    /// The identity the type report answers for the same object.
    pub ino: u64,
}

/// The result of looking one name up in one directory.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Found {
    /// The name denotes this object.
    Obj(Obj),
    /// The name denotes nothing in that directory: `ENOENT`.
    Missing,
    /// The name is a capability name of a facility this system does not have
    /// (`capability_query/reserved_surface`): `ENOTSUP`, deliberately not
    /// `ENOENT`.
    Facility,
}

/// The components of a canonical path, without the empty first one.
fn components(path: &str) -> impl Iterator<Item = &str> {
    path.split('/').filter(|c| !c.is_empty())
}

/// The component `index` of `path`, when it has one.
fn component(path: &str, index: usize) -> Option<&str> {
    components(path).nth(index)
}

/// True when `a` and `b` share their first `depth` components.
fn shares_prefix(a: &str, b: &str, depth: usize) -> bool {
    let mut left = components(a);
    let mut right = components(b);
    for _ in 0..depth {
        match (left.next(), right.next()) {
            (Some(x), Some(y)) if x.as_bytes() == y.as_bytes() => {}
            _ => return false,
        }
    }
    true
}

/// The canonical path of `loc`, written into `out`; the length, or `None` when
/// it does not fit (`spec::PATH_MAX`).
///
/// This is the one place a path is built, so the identity a check compares and
/// the path a program named cannot describe different objects.
pub fn path_of(loc: Loc, out: &mut [u8; spec::PATH_MAX]) -> Option<usize> {
    let mut n = 0usize;
    let mut put = |bytes: &[u8], n: &mut usize| -> bool {
        if *n + bytes.len() >= out.len() {
            return false;
        }
        out[*n..*n + bytes.len()].copy_from_slice(bytes);
        *n += bytes.len();
        true
    };
    match loc {
        #[cfg(feature="experimental-tmpfs")]
        Loc::TmpRoot => { if !put(b"/tmp",&mut n) { return None; } }
        #[cfg(feature="experimental-tmpfs")]
        Loc::TmpPrefix => { if !put(b"/opt/homebrew",&mut n) { return None; } }
        #[cfg(feature="experimental-tmpfs")]
        Loc::TmpFile(id)|Loc::TmpLink(id)|Loc::TmpDir(id) => {
            let mut parts=[0u8;super::tmpfs::FILES];
            let mut used=0;
            let mut current=id;
            let root=loop {
                *parts.get_mut(used)?=current;
                used+=1;
                match super::tmpfs::parent_of(current) {
                    root @ (Loc::TmpRoot|Loc::TmpPrefix)=>break root,
                    Loc::TmpDir(parent)=>current=parent,
                    _=>return None,
                }
            };
            let prefix:&[u8]=if root==Loc::TmpPrefix{b"/opt/homebrew"}else{b"/tmp"};
            if !put(prefix,&mut n){return None;}
            for &part in parts[..used].iter().rev(){
                let name=super::tmpfs::name(part)?;
                if !put(b"/",&mut n)||!put(name.as_bytes(),&mut n){return None;}
            }
        }
        Loc::Dir { lodestar, depth } => {
            let node = spec::PLACED.get(lodestar as usize)?;
            for (i, part) in components(node.path).enumerate() {
                if i >= depth as usize {
                    break;
                }
                if !put(b"/", &mut n) || !put(part.as_bytes(), &mut n) {
                    return None;
                }
            }
        }
        Loc::Placed(index) => {
            let node = spec::PLACED.get(index as usize)?;
            if !put(node.path.as_bytes(), &mut n) {
                return None;
            }
        }
        Loc::Volumes => {
            if !put(b"/", &mut n) || !put(disk::VOLUMES, &mut n) { return None; }
        }
        Loc::DiskRoot | Loc::DiskFile(_) => {
            if !put(disk::MOUNT, &mut n) { return None; }
            if let Loc::DiskFile(slot) = loc {
                if !put(b"/", &mut n) || !put(disk::name(slot)?.as_bytes(), &mut n) { return None; }
            }
        }
        Loc::Reserved(res) => {
            if !put(b"/", &mut n) || !put(spec::VFS_ROOT_NAME, &mut n) {
                return None;
            }
            match res {
                Res::Root => {}
                Res::Caps => {
                    if !put(b"/", &mut n) || !put(spec::CAPABILITIES_NAME, &mut n) {
                        return None;
                    }
                }
                Res::Cap(index) => {
                    let name = spec::CAPABILITY_NAMES.get(index as usize)?;
                    if !put(b"/", &mut n)
                        || !put(spec::CAPABILITIES_NAME, &mut n)
                        || !put(b"/", &mut n)
                        || !put(name.as_bytes(), &mut n)
                    {
                        return None;
                    }
                }
                Res::Mounts => {
                    if !put(b"/", &mut n) || !put(spec::MOUNTS_NAME, &mut n) {
                        return None;
                    }
                }
                Res::Mount(index) => {
                    let digit = *b"0123456789".get(index as usize)?;
                    if index >= 10 {
                        return None;
                    }
                    if !put(b"/", &mut n)
                        || !put(spec::MOUNTS_NAME, &mut n)
                        || !put(b"/", &mut n)
                        || !put(&[digit], &mut n)
                    {
                        return None;
                    }
                }
                Res::Field(index, field) => {
                    let digit = *b"0123456789".get(index as usize)?;
                    if index >= 10 {
                        return None;
                    }
                    let name = spec::MOUNT_SURFACE_FILES.get(field as usize)?;
                    if !put(b"/", &mut n)
                        || !put(spec::MOUNTS_NAME, &mut n)
                        || !put(b"/", &mut n)
                        || !put(&[digit], &mut n)
                        || !put(b"/", &mut n)
                        || !put(name.as_bytes(), &mut n)
                    {
                        return None;
                    }
                }
            }
        }
    }
    Some(n)
}

/// The identity of an object: a hash of its canonical path
/// (`type_report/stat_mode.identity`).
///
/// FNV-1a over the path's bytes. An identity is meaningful only inside the mount
/// that reported it, and this backend is the mount at index 0, so the path alone
/// decides it.
pub fn identity(loc: Loc) -> u64 {
    #[cfg(feature="experimental-tmpfs")]
    match loc {
        Loc::TmpRoot|Loc::TmpPrefix => return 1,
        Loc::TmpFile(id)|Loc::TmpLink(id)|Loc::TmpDir(id) => return super::tmpfs::inode(id),
        _ => {}
    }
    let mut path = [0u8; spec::PATH_MAX];
    let n = path_of(loc, &mut path).unwrap_or(0);
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in &path[..n] {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// The kind of the object at `loc`.
pub fn kind_of(loc: Loc) -> Kind {
    match loc {
        Loc::Dir { .. } | Loc::Volumes | Loc::DiskRoot => Kind::Dir,
        Loc::DiskFile(_) => Kind::File,
        #[cfg(feature="experimental-tmpfs")]
        Loc::TmpRoot|Loc::TmpPrefix|Loc::TmpDir(_) => Kind::Dir,
        #[cfg(feature="experimental-tmpfs")]
        Loc::TmpFile(_) => Kind::File,
        #[cfg(feature="experimental-tmpfs")]
        Loc::TmpLink(_) => Kind::Link,
        Loc::Placed(index) => {
            if matches!(spec::PLACED[index as usize].path, "/dev/null" | "/dev/tty") {
                Kind::Char
            } else if spec::PLACED[index as usize].kind == spec::KIND_LINK {
                Kind::Link
            } else {
                Kind::File
            }
        }
        Loc::Reserved(Res::Root) | Loc::Reserved(Res::Caps) | Loc::Reserved(Res::Mounts) => {
            Kind::Dir
        }
        Loc::Reserved(Res::Mount(_)) => Kind::Dir,
        Loc::Reserved(Res::Cap(_)) | Loc::Reserved(Res::Field(_, _)) => Kind::File,
    }
}

/// True for the built-in character node that names the actual console.
pub fn is_tty(loc: Loc) -> bool {
    match loc {
        Loc::Placed(index) => spec::PLACED.get(index as usize)
            .is_some_and(|n| n.path == "/dev/tty"),
        _ => false,
    }
}

/// True when the object at `loc` is a directory.
pub fn is_dir(loc: Loc) -> bool {
    matches!(kind_of(loc), Kind::Dir)
}

/// The parent of a directory (`path_grammar.components.dotdot`).
///
/// At the root of the mount table, `..` names the root again and is not an
/// error; `spec::VFS_ROOT`'s parent is the root for the same reason.
pub fn parent(dir: Loc) -> Loc {
    match dir {
        Loc::Dir { lodestar, depth } => {
            if depth == 0 {
                ROOT
            } else if depth == 2 && disk::mounted()
                && component(spec::PLACED[lodestar as usize].path, 0) == Some("Volumes")
            {
                Loc::Volumes
            } else {
                Loc::Dir {
                    lodestar,
                    depth: depth - 1,
                }
            }
        }
        #[cfg(feature="experimental-tmpfs")]
        Loc::TmpRoot => ROOT,
        #[cfg(feature="experimental-tmpfs")]
        Loc::TmpPrefix => prefix_point().map_or(ROOT,|idx|Loc::Dir{lodestar:idx,depth:1}),
        #[cfg(feature="experimental-tmpfs")]
        Loc::TmpFile(id)|Loc::TmpLink(id)|Loc::TmpDir(id) => super::tmpfs::parent_of(id),
        Loc::Volumes => ROOT,
        Loc::DiskRoot => Loc::Volumes,
        Loc::DiskFile(_) => Loc::DiskRoot,
        Loc::Reserved(Res::Root) | Loc::Reserved(Res::Mounts) => ROOT,
        Loc::Reserved(Res::Caps) => Loc::Reserved(Res::Root),
        Loc::Reserved(Res::Cap(_)) => Loc::Reserved(Res::Caps),
        Loc::Reserved(Res::Mount(_)) => Loc::Reserved(Res::Mounts),
        Loc::Reserved(Res::Field(index, _)) => Loc::Reserved(Res::Mount(index)),
        // A file or a link has no parent of its own: `..` is asked of a
        // directory only, and a resolution that reached one of these answers
        // ENOTDIR before it asks.
        Loc::Placed(_) => ROOT,
    }
}

/// True when the mount at `index` can perform the facility at `bit`
/// (`capability_set/facilities.word`): one bit per facility, bit 0 first.
pub fn facility_present(index: u8, bit: u8) -> bool {
    if bit >= 64 {
        return false;
    }
    capability_word(index) & (1u64 << bit) != 0
}

/// The capability word of the mount at `index`, read from the 16 hexadecimal
/// digits the mount surface reports.
pub fn capability_word(index: u8) -> u64 {
    let Some(mount) = spec::MOUNTS.get(index as usize) else {
        return 0;
    };
    let mut word = 0u64;
    for b in mount.capabilities_hex.bytes() {
        let digit = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            _ => return 0,
        };
        word = (word << 4) | digit as u64;
    }
    word
}

/// The bytes of the object at `loc`, when it has content.
///
/// A regular file answers its content, a link its target, a file of the mount
/// surface its value (`mount_model/volume_table.surface`), and a capability
/// name the one byte that says the facility exists. A directory has no content.
pub fn data(loc: Loc) -> Option<&'static [u8]> {
    match loc {
        Loc::Placed(index) => spec::PLACED.get(index as usize)
            .filter(|n| !matches!(n.path, "/dev/null" | "/dev/tty")).map(|n| n.data),
        Loc::Reserved(Res::Cap(_)) => Some(&spec::CAPABILITY_BYTE),
        Loc::Reserved(Res::Field(index, field)) => {
            let name = *spec::MOUNT_SURFACE_FILES.get(field as usize)?;
            if index as usize == spec::MOUNTS.len() && disk::mounted() {
                return match name {
                    "mount_point" => Some(disk::MOUNT),
                    "case_sensitive" | "read_only" => Some(b"1"),
                    "normalization" => Some(b"none"),
                    "capabilities" => Some(b"0000000000000000"),
                    _ => None,
                };
            }
            let mount = spec::MOUNTS.get(index as usize)?;
            let value = match name {
                "mount_point" => mount.point,
                "case_sensitive" => mount.case_sensitive,
                "normalization" => mount.normalization,
                "read_only" => mount.read_only,
                "capabilities" => mount.capabilities_hex,
                _ => return None,
            };
            Some(value.as_bytes())
        }
        _ => None,
    }
}

pub(super) fn with_link_target<R>(loc:Loc,visit:impl FnOnce(&[u8])->R)->Option<R>{
    #[cfg(feature="experimental-tmpfs")]
    if let Loc::TmpLink(id)=loc {return super::tmpfs::with_target(id,visit);}
    data(loc).map(visit)
}
pub(super) fn is_tmp_link(_loc:Loc)->bool{
    #[cfg(feature="experimental-tmpfs")]
    {matches!(_loc,Loc::TmpLink(_))}
    #[cfg(not(feature="experimental-tmpfs"))]
    false
}

pub(super) fn content_size(loc: Loc) -> u64 {
    #[cfg(feature="experimental-tmpfs")]
    if let Loc::TmpFile(id)|Loc::TmpLink(id)=loc { return super::tmpfs::len(id); }
    if let Loc::DiskFile(slot) = loc { return disk::size(slot).unwrap_or(0); }
    data(loc).map_or(0, |d| d.len() as u64)
}

pub(super) fn read_content(loc: Loc, off: u64, out: &mut [u8]) -> Result<usize, i32> {
    #[cfg(feature="experimental-tmpfs")]
    if let Loc::TmpFile(id)=loc { return super::tmpfs::read(id,off,out); }
    if let Loc::DiskFile(slot) = loc { return disk::read(slot, off, out); }
    let bytes = data(loc).unwrap_or(&[]);
    if off >= bytes.len() as u64 { return Ok(0); }
    let rest = &bytes[off as usize..];
    let len = out.len().min(rest.len());
    out[..len].copy_from_slice(&rest[..len]);
    Ok(len)
}

// When a staged /Volumes directory already exists the mount must not hide its
// other children. Only the KitDisk dentry is overlaid.
fn staged_volumes() -> Option<Loc> {
    spec::PLACED.iter().enumerate().find_map(|(i, node)| {
        (component(node.path, 0) == Some("Volumes") && (node.kind == spec::KIND_DIR || component(node.path, 1).is_some()))
            .then_some(Loc::Dir { lodestar: i as u16, depth: 1 })
    })
}

/// An explicit staged directory is the mount point. A missing path or a
/// symlink with the same name is deliberately not substituted.
#[cfg(feature="experimental-tmpfs")]
fn prefix_point()->Option<u16>{
    if !super::tmpfs::PREFIX_ENABLED{return None;}
    spec::PLACED.iter().position(|node|node.path=="/opt/homebrew"&&node.kind==spec::KIND_DIR)
        .and_then(|i|u16::try_from(i).ok())
}

#[cfg(feature="experimental-tmpfs")]
fn is_prefix_child(depth:usize,lodestar:u16,name:&[u8])->bool{
    depth==1&&name==b"homebrew"
        &&component(spec::PLACED[lodestar as usize].path,0)==Some("opt")
        &&prefix_point().is_some()
}

fn mount_count() -> usize { spec::MOUNTS.len() + usize::from(disk::mounted()) }

/// Look one name up in one directory.
///
/// The comparison is the mount's policy (`mount_policy/name_policy`): mount 0
/// declares `case_sensitive 1` and `normalization 'none'`, so two names are the
/// same name exactly when their bytes are equal.
pub fn lookup(dir: Loc, name: &[u8]) -> Found {
    if name.is_empty() || name.len() > spec::NAME_MAX {
        return Found::Missing;
    }
    match dir {
        Loc::Dir { lodestar, depth } => {
            let depth = depth as usize;
            #[cfg(feature="experimental-tmpfs")]
            if depth==0 && name==super::tmpfs::NAME { return Found::Obj(Obj::at(Loc::TmpRoot)); }
            #[cfg(feature="experimental-tmpfs")]
            if is_prefix_child(depth,lodestar,name){return Found::Obj(Obj::at(Loc::TmpPrefix));}
            if depth == 0 && disk::mounted() && name == disk::VOLUMES {
                return Found::Obj(Obj::at(Loc::Volumes));
            }
            for (index, node) in spec::PLACED.iter().enumerate() {
                if !shares_prefix(node.path, spec::PLACED[lodestar as usize].path, depth) {
                    continue;
                }
                let Some(part) = component(node.path, depth) else {
                    continue;
                };
                if part.as_bytes() != name {
                    continue;
                }
                let more = node.kind == spec::KIND_DIR || component(node.path, depth + 1).is_some();
                return if more {
                    Found::Obj(Obj::at(Loc::Dir {
                        lodestar: index as u16,
                        depth: (depth + 1) as u16,
                    }))
                } else {
                    Found::Obj(Obj::at(Loc::Placed(index as u16)))
                };
            }
            // The reserved name is a child of the root of the mount table, and
            // it is answered before the backend's own entries are consulted.
            if depth == 0 && name == spec::VFS_ROOT_NAME {
                return Found::Obj(Obj::at(Loc::Reserved(Res::Root)));
            }
            Found::Missing
        }
        Loc::Volumes => {
            if name == disk::VOLUME { Found::Obj(Obj::at(Loc::DiskRoot)) }
            else { staged_volumes().map_or(Found::Missing, |dir| lookup(dir, name)) }
        }
        Loc::DiskRoot => {
            disk::find(name).map_or(Found::Missing, |slot| Found::Obj(Obj::at(Loc::DiskFile(slot))))
        }
        #[cfg(feature="experimental-tmpfs")]
        Loc::TmpRoot|Loc::TmpPrefix|Loc::TmpDir(_) => super::tmpfs::find(dir,name).map_or(Found::Missing,|id|Found::Obj(Obj::at(super::tmpfs::location(id)))),
        #[cfg(feature="experimental-tmpfs")]
        Loc::TmpFile(_)|Loc::TmpLink(_) => Found::Missing,
        Loc::DiskFile(_) => Found::Missing,
        Loc::Reserved(Res::Root) => {
            if name == spec::CAPABILITIES_NAME {
                Found::Obj(Obj::at(Loc::Reserved(Res::Caps)))
            } else if name == spec::MOUNTS_NAME {
                Found::Obj(Obj::at(Loc::Reserved(Res::Mounts)))
            } else {
                Found::Missing
            }
        }
        Loc::Reserved(Res::Caps) => {
            for (index, candidate) in spec::CAPABILITY_NAMES.iter().enumerate() {
                if candidate.as_bytes() != name {
                    continue;
                }
                let bit = spec::CAPABILITY_BITS[index];
                // A facility the system does not have is not a missing name:
                // the set of names is fixed (`capability_query/reserved_surface`).
                return if facility_present(0, bit) {
                    Found::Obj(Obj::at(Loc::Reserved(Res::Cap(index as u8))))
                } else {
                    Found::Facility
                };
            }
            Found::Missing
        }
        Loc::Reserved(Res::Mounts) => {
            if name.len() != 1 {
                return Found::Missing;
            }
            let index = (name[0] as char).to_digit(10).unwrap_or(99);
            if (index as usize) < mount_count() {
                Found::Obj(Obj::at(Loc::Reserved(Res::Mount(index as u8))))
            } else {
                Found::Missing
            }
        }
        Loc::Reserved(Res::Mount(index)) => {
            for (field, candidate) in spec::MOUNT_SURFACE_FILES.iter().enumerate() {
                if candidate.as_bytes() == name {
                    return Found::Obj(Obj::at(Loc::Reserved(Res::Field(index, field as u8))));
                }
            }
            Found::Missing
        }
        Loc::Reserved(Res::Cap(_)) | Loc::Reserved(Res::Field(_, _)) | Loc::Placed(_) => {
            Found::Missing
        }
    }
}

/// The number of entries in a directory, `.` and `..` included.
pub fn entry_count(dir: Loc) -> u32 {
    let mut n = 2u32;
    while entry_at(dir, n).is_some() {
        n += 1;
    }
    n
}

/// The entry at `ordinal` of `dir`: `0` is `.`, `1` is `..`, and the rest are
/// the directory's own names in the backend's order.
///
/// The order is the backend's and no caller may rely on it
/// (`enumeration_contract/directory_entries.order`); what is fixed is that each
/// entry appears once and that `.` and `..` are the first two.
pub fn entry_at(dir: Loc, ordinal: u32) -> Option<Entry> {
    let mut name = Name::new();
    match ordinal {
        0 => {
            name.set(b".");
            let obj = Obj::at(dir);
            return Some(Entry {
                name,
                obj,
                ino: identity(dir),
            });
        }
        1 => {
            name.set(b"..");
            let up = parent(dir);
            return Some(Entry {
                name,
                obj: Obj::at(up),
                ino: identity(up),
            });
        }
        _ => {}
    }
    let want = (ordinal - 2) as usize;
    let mut seen = 0usize;
    match dir {
        Loc::Dir { lodestar, depth } => {
            let depth = depth as usize;
            for (index, node) in spec::PLACED.iter().enumerate() {
                if !shares_prefix(node.path, spec::PLACED[lodestar as usize].path, depth) {
                    continue;
                }
                let Some(part) = component(node.path, depth) else {
                    continue;
                };
                // A name appears once, however many paths continue below it.
                if spec::PLACED[..index].iter().any(|earlier| {
                    shares_prefix(earlier.path, node.path, depth)
                        && component(earlier.path, depth) == Some(part)
                }) {
                    continue;
                }
                if seen == want {
                    name.set(part.as_bytes());
                    let loc = if depth == 0 && disk::mounted() && part.as_bytes() == disk::VOLUMES {
                        Loc::Volumes
                    } else if node.kind == spec::KIND_DIR || component(node.path, depth + 1).is_some() {
                        Loc::Dir {
                            lodestar: index as u16,
                            depth: (depth + 1) as u16,
                        }
                    } else {
                        Loc::Placed(index as u16)
                    };
                    #[cfg(feature="experimental-tmpfs")]
                    let loc = if depth==0 && part.as_bytes()==super::tmpfs::NAME { Loc::TmpRoot }
                        else if is_prefix_child(depth,lodestar,part.as_bytes()) {Loc::TmpPrefix}
                        else {loc};
                    return Some(Entry {
                        name,
                        obj: Obj::at(loc),
                        ino: identity(loc),
                    });
                }
                seen += 1;
            }
            #[cfg(feature="experimental-tmpfs")]
            if depth==0 && !spec::PLACED.iter().any(|p|component(p.path,0)==Some("tmp")) {
                if seen==want {
                    name.set(super::tmpfs::NAME);
                    return Some(Entry{name,obj:Obj::at(Loc::TmpRoot),ino:1});
                }
                seen+=1;
            }
            if depth == 0 && disk::mounted()
                && !spec::PLACED.iter().any(|p| component(p.path, 0) == Some("Volumes"))
            {
                if seen == want {
                    name.set(disk::VOLUMES);
                    let loc = Loc::Volumes;
                    return Some(Entry { name, obj: Obj::at(loc), ino: identity(loc) });
                }
                seen += 1;
            }
            // A mounted tree always enumerates the reserved name in the
            // enumeration of its root (`constant/reserved_names.rules[1]`).
            if depth == 0 {
                if seen == want {
                    name.set(spec::VFS_ROOT_NAME);
                    let loc = Loc::Reserved(Res::Root);
                    return Some(Entry {
                        name,
                        obj: Obj::at(loc),
                        ino: identity(loc),
                    });
                }
            }
            // Nothing follows the reserved name in the root's enumeration.
            None
        }
        Loc::Volumes => {
            if let Some(staged) = staged_volumes() {
                if let Some(entry) = entry_at(staged, ordinal) {
                    if entry.name.as_bytes() != disk::VOLUME { return Some(entry); }
                    let loc = Loc::DiskRoot;
                    return Some(Entry { name: entry.name, obj: Obj::at(loc), ino: identity(loc) });
                }
                if ordinal != entry_count(staged) || !matches!(lookup(staged, disk::VOLUME), Found::Missing) {
                    return None;
                }
            } else if want != 0 {
                return None;
            }
            name.set(disk::VOLUME);
            let loc = Loc::DiskRoot;
            Some(Entry { name, obj: Obj::at(loc), ino: identity(loc) })
        }
        Loc::DiskRoot => {
            let slot = u8::try_from(want).ok()?;
            let name = disk::name(slot)?;
            let loc = Loc::DiskFile(slot);
            Some(Entry { name, obj: Obj::at(loc), ino: identity(loc) })
        }
        #[cfg(feature="experimental-tmpfs")]
        Loc::TmpRoot|Loc::TmpPrefix|Loc::TmpDir(_) => super::tmpfs::nth(dir,want).map(|(id,name)|{
            let loc=super::tmpfs::location(id);
            Entry{name,obj:Obj::at(loc),ino:identity(loc)}
        }),
        #[cfg(feature="experimental-tmpfs")]
        Loc::TmpFile(_)|Loc::TmpLink(_) => None,
        Loc::DiskFile(_) => None,
        Loc::Reserved(Res::Root) => {
            let (leaf, res) = if want == 0 {
                (spec::CAPABILITIES_NAME, Res::Caps)
            } else if want == 1 {
                (spec::MOUNTS_NAME, Res::Mounts)
            } else {
                return None;
            };
            name.set(leaf);
            let loc = Loc::Reserved(res);
            Some(Entry {
                name,
                obj: Obj::at(loc),
                ino: identity(loc),
            })
        }
        Loc::Reserved(Res::Caps) => {
            let mut seen = 0usize;
            for (index, candidate) in spec::CAPABILITY_NAMES.iter().enumerate() {
                if !facility_present(0, spec::CAPABILITY_BITS[index]) {
                    continue;
                }
                if seen == want {
                    name.set(candidate.as_bytes());
                    let loc = Loc::Reserved(Res::Cap(index as u8));
                    return Some(Entry {
                        name,
                        obj: Obj::at(loc),
                        ino: identity(loc),
                    });
                }
                seen += 1;
            }
            None
        }
        Loc::Reserved(Res::Mounts) => {
            if want >= mount_count() {
                return None;
            }
            name.set(&[b'0' + want as u8]);
            let loc = Loc::Reserved(Res::Mount(want as u8));
            Some(Entry {
                name,
                obj: Obj::at(loc),
                ino: identity(loc),
            })
        }
        Loc::Reserved(Res::Mount(index)) => {
            let candidate = *spec::MOUNT_SURFACE_FILES.get(want)?;
            name.set(candidate.as_bytes());
            let loc = Loc::Reserved(Res::Field(index, want as u8));
            Some(Entry {
                name,
                obj: Obj::at(loc),
                ino: identity(loc),
            })
        }
        Loc::Reserved(Res::Cap(_)) | Loc::Reserved(Res::Field(_, _)) | Loc::Placed(_) => None,
    }
}

/// The link count of an object (`type_report/stat_mode.identity.nlink`).
///
/// A directory reports at least 2 — its `.` entry and the name that reaches it
/// — plus one per directory below it. A file and a link report 1: this tree has
/// no second name for either.
pub fn nlink(loc: Loc) -> u16 {
    #[cfg(feature="experimental-tmpfs")]
    if let Loc::TmpFile(id)|Loc::TmpLink(id)=loc { return super::tmpfs::links(id); }
    #[cfg(feature="experimental-tmpfs")]
    if matches!(loc,Loc::TmpDir(_)) && !super::tmpfs::linked_dir(loc) { return 0; }
    if !is_dir(loc) {
        return 1;
    }
    let mut links = 2u16;
    let mut ordinal = 2u32;
    while let Some(entry) = entry_at(loc, ordinal) {
        if entry.obj.kind == Kind::Dir {
            links += 1;
        }
        ordinal += 1;
    }
    links
}
