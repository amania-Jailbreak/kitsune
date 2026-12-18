//! Bounded volatile backing for the opt-in /tmp mount.
//! Single boot CPU, no interrupt path touches these nodes. MIT OR Apache-2.0.
use super::{tree::{Loc,Name}, spec};
use crate::{abi::{errno,structs::Timespec}, mm::uaccess};

const INODES_PER_MOUNT:usize=16;
pub(super) const FILES:usize=INODES_PER_MOUNT * if cfg!(feature="experimental-brew-prefix"){2}else{1};
pub(super) const PREFIX_ENABLED:bool=cfg!(feature="experimental-brew-prefix");
pub(super) const PREFIX_OWNER:u32=501;
pub(super) const PREFIX_GROUP:u32=20;
pub(super) const PREFIX_MODE:u16=0o755;
const BLOCK_SIZE: usize = 4096;
const FILE_BLOCKS: usize = if cfg!(any(feature="experimental-tmpfs-large",feature="experimental-brew-prefix")) { 32 } else { 1 };
const POOL_BLOCKS:usize=if cfg!(feature="experimental-tmpfs-large"){64}else{INODES_PER_MOUNT};
const PREFIX_POOL_BLOCKS:usize=if PREFIX_ENABLED {64}else{0};
fn is_prefix(id:u8)->bool { id as usize>=INODES_PER_MOUNT }
fn capacity(id:u8)->u64 {
    if is_prefix(id)||cfg!(feature="experimental-tmpfs-large"){(32*BLOCK_SIZE) as u64}else{BLOCK_SIZE as u64}
}
const HOLE: u8 = u8::MAX;
pub(super) const NAME: &[u8] = b"tmp";
pub(super) const ROOT_MODE: u16 = 0o1777;

#[derive(Clone,Copy)]
pub(super) struct Times {
    pub atime:Timespec,
    pub mtime:Timespec,
    pub ctime:Timespec,
    pub birth:Timespec,
}
impl Times {
    const fn at(t:Timespec)->Self{ Self{atime:t,mtime:t,ctime:t,birth:t} }
}
const EMPTY_TIMES:Times=Times::at(Timespec{tv_sec:0,tv_nsec:0});
fn clock()->Result<Timespec,i32>{
    crate::drivers::pl031::seconds()
        .map(|seconds|Timespec{tv_sec:i64::from(seconds),tv_nsec:0})
        .ok_or(errno::ENODEV)
}

pub(super) fn mount_times()->Result<Times,i32>{
    if let Some(seconds)=crate::drivers::pl031::boot_seconds(){
        Ok(Times::at(Timespec{tv_sec:i64::from(seconds),tv_nsec:0}))
    } else {clock().map(Times::at)}
}

#[derive(Clone, Copy)]
struct Node {
    ino: u64,
    linked: bool,
    link:bool,
    directory:bool,
    parent:Loc,
    opens: u16, // one per OFD, not one per duplicated descriptor
    name: Name,
    uid: u32,
    gid: u32,
    mode: u16,
    len: usize,
    times: Times,
    blocks: [u8; FILE_BLOCKS],
}
const EMPTY: Node = Node { ino: 0, linked: false,link:false, directory:false, parent:Loc::TmpRoot, opens: 0, name: Name::new(),
    uid: 0, gid: 0, mode: 0, len: 0, times:EMPTY_TIMES, blocks: [HOLE; FILE_BLOCKS] };
static mut NODES: [Node; FILES] = [EMPTY; FILES];
// Fixed-size volatile arena, allocated lazily to individual files. Slots are
// exclusively owned until truncation or the last reference to an unlinked inode.
static mut BLOCKS: [[u8; BLOCK_SIZE]; POOL_BLOCKS] = [[0; BLOCK_SIZE]; POOL_BLOCKS];
static mut PREFIX_BLOCKS:[[u8;BLOCK_SIZE];PREFIX_POOL_BLOCKS]=[[0;BLOCK_SIZE];PREFIX_POOL_BLOCKS];
static mut USED:[u64;2]=[0;2];
static mut NEXT_ID: u64 = 2;
// Separate from mutable inode metadata: resolving a link can recurse through
// find/read metadata without aliasing the immutable target borrow.
static mut TARGETS:[[u8;spec::PATH_MAX];FILES]=[[0;spec::PATH_MAX];FILES];


fn table() -> &'static mut [Node; FILES] { unsafe { &mut *core::ptr::addr_of_mut!(NODES) } }
fn node(id: u8) -> Result<&'static mut Node, i32> {
    table().get_mut(id as usize).filter(|n| n.ino != 0).ok_or(errno::ENOENT)
}

pub(super) fn find(parent:Loc,name: &[u8]) -> Option<u8> {
    table().iter().position(|n| n.linked && n.parent==parent && n.name.as_bytes()==name).map(|i| i as u8)
}
pub(super) fn nth(parent:Loc,ordinal: usize) -> Option<(u8, Name)> {
    table().iter().enumerate().filter(|(_,n)| n.linked && n.parent==parent).nth(ordinal)
        .map(|(i,n)| (i as u8,n.name))
}

fn validate_name(name:&[u8])->Result<(),i32>{
    if name.is_empty() || name.len() > spec::NAME_MAX || matches!(name,b"."|b"..")
        || name.contains(&b'/') || name.contains(&0) {return Err(errno::EINVAL);}
    Ok(())
}

pub(super) fn create(parent:Loc,name: &[u8], uid: u32, gid: u32, mode: u16) -> Result<u8,i32> {
    validate_name(name)?;
    if !linked_dir(parent){return Err(errno::ENOENT);}
    let mut full=[0;spec::PATH_MAX];
    let prefix=super::tree::path_of(parent,&mut full).ok_or(errno::ENOENT)?;
    if prefix+1+name.len()>=spec::PATH_MAX{return Err(errno::ENAMETOOLONG);}
    if find(parent,name).is_some() { return Err(errno::EEXIST); }
    let range=match mount_of(parent){
        Some(Loc::TmpRoot)=>0..INODES_PER_MOUNT,
        Some(Loc::TmpPrefix)=>INODES_PER_MOUNT..FILES,
        _=>return Err(errno::ENOENT),
    };
    let at=range.into_iter().find(|&i|table()[i].ino==0).ok_or(errno::ENOSPC)?;
    let times=Times::at(clock()?);
    let next=unsafe { &mut *core::ptr::addr_of_mut!(NEXT_ID) };
    let ino=*next;
    *next=ino.checked_add(1).ok_or(errno::ENOSPC)?;
    let n=&mut table()[at];
    *n=EMPTY;
    n.name.set(name);
    n.parent=parent;
    (n.uid,n.gid,n.mode,n.ino,n.linked,n.times)=(uid,gid,mode,ino,true,times);
    Ok(at as u8)
}

pub(super) fn location(id:u8)->Loc {
    match node(id) {
        Ok(n) if n.link=>Loc::TmpLink(id),
        Ok(n) if n.directory=>Loc::TmpDir(id),
        _=>Loc::TmpFile(id),
    }
}

pub(super) fn symlink(parent:Loc,name:&[u8],target:&[u8],uid:u32,gid:u32)->Result<(),i32>{
    if target.is_empty(){return Err(errno::ENOENT);}
    if target.len()>=spec::PATH_MAX {return Err(errno::ENAMETOOLONG);}
    let id=create(parent,name,uid,gid,0o777)?;
    let n=node(id).expect("new link inode");
    n.link=true;
    n.len=target.len();
    // SAFETY: the boot CPU is in one masked VFS operation, and no code can
    // borrow targets between publishing this entry and copying its bytes.
    unsafe{(&mut *core::ptr::addr_of_mut!(TARGETS))[id as usize][..target.len()].copy_from_slice(target);}
    Ok(())
}

pub(super) fn with_target<R>(id:u8,visit:impl FnOnce(&[u8])->R)->Option<R>{
    let len={
        let n=node(id).ok()?;
        if !n.link||!n.linked{return None;}
        n.len
    };
    // SAFETY: only lookup and readlink call this private function. Their
    // visitors do not mutate the mount, so this inode's target stays immutable.
    // The callback cannot return a reference to this short-lived borrow.
    Some(visit(unsafe{&(&*core::ptr::addr_of!(TARGETS))[id as usize][..len]}))
}

pub(super) fn parent_of(id:u8)->Loc {
    node(id).ok().filter(|n|n.linked).map_or(Loc::TmpRoot,|n|n.parent)
}

pub(super) fn linked_dir(loc:Loc)->bool {
    match loc { Loc::TmpRoot=>true, Loc::TmpPrefix=>PREFIX_ENABLED, Loc::TmpDir(id)=>node(id).is_ok_and(|n|n.linked), _=>false }
}

pub(super) fn mount_of(loc:Loc)->Option<Loc>{
    match loc {
        Loc::TmpRoot=>Some(Loc::TmpRoot),
        Loc::TmpPrefix if PREFIX_ENABLED=>Some(Loc::TmpPrefix),
        Loc::TmpDir(id)|Loc::TmpFile(id)|Loc::TmpLink(id)=>
            Some(if is_prefix(id){Loc::TmpPrefix}else{Loc::TmpRoot}),
        _=>None,
    }
}

pub(super) fn mkdir(parent:Loc,name:&[u8],uid:u32,gid:u32,mode:u16)->Result<(),i32>{
    let id=create(parent,name,uid,gid,mode)?;
    node(id)?.directory=true;
    Ok(())
}

pub(super) fn rmdir(id:u8)->Result<(),i32>{
    if nth(Loc::TmpDir(id),0).is_some(){return Err(errno::ENOTEMPTY);}
    unlink(id)
}

fn blocks(inode:u8)->&'static mut [[u8;BLOCK_SIZE]]{
    unsafe {
        if is_prefix(inode){&mut *core::ptr::addr_of_mut!(PREFIX_BLOCKS)}
        else {&mut *core::ptr::addr_of_mut!(BLOCKS)}
    }
}

fn used(inode:u8)->&'static mut u64 {
    unsafe {&mut (*core::ptr::addr_of_mut!(USED))[usize::from(is_prefix(inode))]}
}

fn free(inode:u8)->u64 {
    let count=if is_prefix(inode){PREFIX_POOL_BLOCKS}else{POOL_BLOCKS};
    if count==0 {0} else {(u64::MAX >> (64-count)) & !*used(inode)}
}

fn release_block(inode:u8,slot:&mut u8){
    if *slot!=HOLE{
        *used(inode)&=!(1u64<<*slot);
        *slot=HOLE;
    }
}

fn allocate_block(inode:u8,slot:&mut u8){
    debug_assert_eq!(*slot,HOLE);
    let free=free(inode);
    assert_ne!(free,0,"reservation required");
    let id=free.trailing_zeros() as u8;
    blocks(inode)[id as usize].fill(0);
    *used(inode)|=1u64<<id;
    *slot=id;
}

fn discard(id:u8,n:&mut Node){
    for slot in &mut n.blocks {release_block(id,slot);}
    *n=EMPTY;
}

pub(super) fn retain(id: u8) -> Result<(), i32> {
    let n=node(id)?;
    n.opens=n.opens.checked_add(1).ok_or(errno::ENFILE)?;
    Ok(())
}
pub(super) fn release(id: u8) {
    let n=node(id).expect("tmpfs OFD lost its node");
    assert!(n.opens>0);
    n.opens-=1;
    if n.opens==0 && !n.linked { discard(id,n); }
}
/// Roll back an entry that never passed open descriptor allocation.
pub(super) fn discard_create(id:u8){
    let n=node(id).expect("failed create lost its node");
    assert!(n.linked&&n.opens==0);
    discard(id,n);
}

pub(super) fn unlink(id: u8) -> Result<(),i32> {
    let n=node(id)?;
    if !n.linked { return Err(errno::ENOENT); }
    n.times.ctime=clock()?;
    n.linked=false;
    if n.opens==0 { discard(id,n); }
    Ok(())
}
pub(super) fn rename(id:u8,parent:Loc,target:&[u8])->Result<(),i32>{
    validate_name(target)?;
    if mount_of(location(id))!=mount_of(parent){return Err(errno::EXDEV);}
    if !linked_dir(parent){return Err(errno::ENOENT);}
    if let Some(other)=find(parent,target) {
        return if other==id {Ok(())} else {Err(errno::EEXIST)};
    }
    let mut cursor=parent;
    while let Loc::TmpDir(p)=cursor {
        if p==id{return Err(errno::EINVAL);}
        cursor=parent_of(p);
    }
    let mut full=[0;spec::PATH_MAX];
    let prefix=super::tree::path_of(parent,&mut full).ok_or(errno::ENOENT)?;
    let new_len=prefix+1+target.len();
    if new_len>=spec::PATH_MAX{return Err(errno::ENAMETOOLONG);}
    if node(id)?.directory {
        // Preflight the complete subtree before moving any entry. Descendant
        // locations keep their identity; only the renamed node changes parent.
        let old_len=super::tree::path_of(location(id),&mut full).ok_or(errno::ENOENT)?;
        for candidate in 0..FILES as u8 {
            let Some((mut ancestor,linked))=node(candidate).ok().map(|n|(n.parent,n.linked)) else {continue};
            if !linked{continue;}
            while let Loc::TmpDir(a)=ancestor{
                if a==id{
                    let child=super::tree::path_of(location(candidate),&mut full).ok_or(errno::ENOENT)?;
                    if new_len+child-old_len>=spec::PATH_MAX{return Err(errno::ENAMETOOLONG);}
                    break;
                }
                ancestor=parent_of(a);
            }
        }
    }
    let n=node(id)?;
    if !n.linked {return Err(errno::ENOENT);}
    n.times.ctime=clock()?;
    n.parent=parent;
    n.name.set(target);
    Ok(())
}

pub(super) fn set_owner(id:u8,uid:u32,gid:u32)->Result<(),i32>{
    let n=node(id)?;
    n.times.ctime=clock()?;
    n.uid=uid;
    n.gid=gid;
    // Currently no tmpfs path can set these, but never preserve privilege
    // bits if another profile later enables them.
    n.mode&=!0o6000;
    Ok(())
}

pub(super) fn mode(id:u8,bits:u16)->Result<(),i32>{
    let n=node(id)?;
    n.times.ctime=clock()?;
    n.mode=bits;
    Ok(())
}
pub(super) fn utimes(id:u8,requested:Option<(Timespec,Timespec)>)->Result<(),i32>{
    let now=clock()?;
    let n=node(id)?;
    let (atime,mtime)=requested.unwrap_or((now,now));
    (n.times.atime,n.times.mtime,n.times.ctime)=(atime,mtime,now);
    Ok(())
}
pub(super) fn times(id:u8)->Result<Times,i32>{ Ok(node(id)?.times) }
pub(super) fn owner_mode(id: u8) -> Option<(u32,u32,u16)> {
    node(id).ok().map(|n|(n.uid,n.gid,n.mode))
}
pub(super) fn inode(id: u8) -> u64 { node(id).map_or(0,|n|n.ino) }
pub(super) fn len(id: u8) -> u64 { node(id).map_or(0,|n|n.len as u64) }
pub(super) fn links(id: u8) -> u16 { node(id).map_or(0,|n|u16::from(n.linked)) }
pub(super) fn name(id: u8) -> Option<Name> {
    node(id).ok().filter(|n|n.linked).map(|n|n.name)
}
/// Actual occupied space in 512-byte units, excluding sparse holes.
pub(super) fn allocated(id:u8)->i64 {
    node(id).map_or(0, |n| n.blocks.iter().filter(|&&slot| slot != HOLE).count() as i64
        * (BLOCK_SIZE as i64 / 512))
}

pub(super) fn read(id: u8, pos: u64, out: &mut [u8]) -> Result<usize,i32> {
    let n=node(id)?;
    let start=pos.min(n.len as u64) as usize;
    let count=out.len().min(n.len-start);
    if count!=0 { n.times.atime=clock()?; }
    let mut done=0;
    while done<count {
        let (logical,offset)=((start+done)/BLOCK_SIZE,(start+done)%BLOCK_SIZE);
        let size=(BLOCK_SIZE-offset).min(count-done);
        let slot=n.blocks[logical];
        let dest=&mut out[done..done+size];
        if slot==HOLE { dest.fill(0); }
        else { dest.copy_from_slice(&blocks(id)[slot as usize][offset..offset+size]); }
        done+=size;
    }
    Ok(count)
}
pub(super) fn resize(id:u8,len:u64)->Result<(),i32>{
    let n=node(id)?;
    if len > capacity(id) { return Err(errno::EFBIG); }
    let now=clock()?;
    let len=len as usize;
    if len<n.len {
        for slot in &mut n.blocks[len.div_ceil(BLOCK_SIZE)..] { release_block(id,slot); }
        if len%BLOCK_SIZE!=0 && n.blocks[len/BLOCK_SIZE]!=HOLE {
            blocks(id)[n.blocks[len/BLOCK_SIZE] as usize][len%BLOCK_SIZE..].fill(0);
        }
    }
    // A new extension consists entirely of holes or already-zero block tails.
    n.len=len;
    (n.times.mtime,n.times.ctime)=(now,now);
    Ok(())
}

/// Reject bad pointers and reserve capacity for the entire write before
/// changing any bytes, timestamps, or length. The VFS call does not yield.
pub(super) fn write_user(id:u8,pos:u64,address:u64,count:u64)->Result<u64,i32>{
    if count==0 { return Ok(pos); }
    let end=pos.checked_add(count).filter(|&v|v<=capacity(id)).ok_or(errno::EFBIG)?;
    if !uaccess::range_has(address,count,uaccess::Access::Read) { return Err(errno::EFAULT); }
    let n=node(id)?;
    let start=pos as usize;
    let tail=end as usize;
    let needed=n.blocks[start/BLOCK_SIZE..tail.div_ceil(BLOCK_SIZE)].iter()
        .filter(|&&slot| slot==HOLE).count();
    if needed>free(id).count_ones() as usize { return Err(errno::ENOSPC); }
    let now=clock()?;
    let mut done=0;
    while start+done<tail {
        let (logical,offset)=((start+done)/BLOCK_SIZE,(start+done)%BLOCK_SIZE);
        let size=(BLOCK_SIZE-offset).min(tail-start-done);
        let slot=&mut n.blocks[logical];
        if *slot==HOLE { allocate_block(id,slot); }
        let dest=&mut blocks(id)[*slot as usize][offset..offset+size];
        // SAFETY: range_has prevalidated every source page and the complete
        // range (including overflow and EL0 permissions). No other CPU or
        // concurrent address-space mutation can invalidate that result while
        // the kernel performs this non-yielding syscall.
        for (i,byte) in dest.iter_mut().enumerate() {
            *byte=unsafe{core::ptr::read_volatile((address+(done+i) as u64) as *const u8)};
        }
        done+=size;
    }
    n.len=n.len.max(tail);
    (n.times.mtime,n.times.ctime)=(now,now);
    Ok(end)
}
