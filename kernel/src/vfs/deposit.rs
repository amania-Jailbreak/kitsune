// SPDX-License-Identifier: MIT OR Apache-2.0
//! Opt-in, volatile storage for trusted root-owned package deposition experiments.
//! Fixed quotas; no removals, links, exec mappings, or persistence.
use super::tree::{Entry, Kind, Loc, Name, Obj, ROOT};
use crate::abi::errno;
pub const NAME: &[u8] = b"Cellar";
const NODES: usize = 32;
const FILE_LIMIT: usize = 80 * 1024;
#[derive(Clone,Copy)]
struct Node { name: Name, parent: u8, kind: Kind, mode: u16, len: usize }
const EMPTY: Node = Node { name: Name::new(), parent: 0, kind: Kind::Dir, mode:0, len:0 };
static mut N: [Node; NODES] = {
    let mut n = [EMPTY; NODES];
    n[0].mode=0o755;
    n
};
static mut DATA: [[u8; FILE_LIMIT]; NODES] = [[0; FILE_LIMIT]; NODES];

fn node(id:u8)->Node { unsafe { core::ptr::addr_of!(N).cast::<Node>().add(id as usize).read() } }
fn put(id:u8,n:Node) { unsafe { core::ptr::addr_of_mut!(N).cast::<Node>().add(id as usize).write(n) } }
pub fn kind(id:u8)->Kind { node(id).kind }
pub fn mode(id:u8)->u16 { node(id).mode }
pub fn size(id:u8)->u64 { node(id).len as u64 }
pub fn parent(id:u8)->Loc { if id==0 {ROOT} else {Loc::Deposit(node(id).parent)} }
pub fn find(id:u8,name:&[u8])->Option<u8>{
    if kind(id)!=Kind::Dir{return None}
    (1..NODES as u8).find(|&i| {let n=node(i); n.parent==id && !n.name.is_empty() && n.name.as_bytes()==name})
}
pub fn entry(id:u8,want:usize)->Option<Entry>{
    if kind(id)!=Kind::Dir{return None}
    let i=(1..NODES as u8).filter(|&i| {let n=node(i);n.parent==id && !n.name.is_empty()}).nth(want)?;
    let loc=Loc::Deposit(i);
    Some(Entry{name:node(i).name,obj:Obj::at(loc),ino:super::tree::identity(loc)})
}
pub fn path(id:u8,out:&mut[u8])->Option<usize>{
    let mut ids=[0;NODES];
    let mut cur=id;
    let mut depth=0;
    while cur!=0 {
        *ids.get_mut(depth)?=cur;
        depth+=1;
        cur=node(cur).parent;
    }
    out.get_mut(..NAME.len()+1)?.copy_from_slice(b"/Cellar");
    let mut at=NAME.len()+1;
    for &i in ids[..depth].iter().rev(){
        let n=node(i);
        *out.get_mut(at)?=b'/';at+=1;
        out.get_mut(at..at+n.name.len())?.copy_from_slice(n.name.as_bytes()); at+=n.name.len();
    }
    *out.get_mut(at)?=0;
    Some(at)
}
pub fn create(dir:u8,name:&[u8],kind:Kind,mode:u16)->Result<Obj,i32>{
    if kind_of_caller()!=0 {return Err(errno::EACCES)}
    if self::kind(dir)!=Kind::Dir {return Err(errno::ENOTDIR)}
    if name.is_empty()||name==b"."||name==b".." {return Err(errno::EINVAL)}
    if find(dir,name).is_some(){return Err(errno::EEXIST)}
    let i=(1..NODES as u8).find(|&i|node(i).name.is_empty()).ok_or(errno::ENOSPC)?;
    let mut n=Node { kind, parent:dir, mode:mode&0o777, ..EMPTY };
    if !n.name.set(name){return Err(errno::ENAMETOOLONG)}
    // Do not install a name that canonical path reporting cannot represent.
    let mut buf=[0; super::spec::PATH_MAX];
    if path(dir,&mut buf).is_none_or(|off| off+1+name.len()>=buf.len()){
        return Err(errno::ENAMETOOLONG)
    }
    put(i,n);
    Ok(Obj::at(Loc::Deposit(i)))
}
fn kind_of_caller()->u32 { crate::syscall::credentials::current().user.effective }
pub fn chmod(id:u8,mode:u16)->Result<(),i32>{
    if id==0 || kind_of_caller()!=0 {return Err(errno::EPERM)}
    let mut n=node(id);n.mode=mode&0o777;put(id,n);Ok(())
}
pub fn truncate(id:u8) {
    let mut n=node(id);
    n.len=0;
    put(id,n);
}
pub fn read(id:u8,pos:u64,out:&mut[u8])->Result<usize,i32>{
    let n=node(id);
    if n.kind!=Kind::File{return Err(errno::EISDIR)}
    if pos>=n.len as u64{return Ok(0)}
    let pos=pos as usize;
    let len=out.len().min(n.len-pos);
    unsafe {core::ptr::copy_nonoverlapping(core::ptr::addr_of!(DATA).cast::<u8>().add(id as usize*FILE_LIMIT+pos),out.as_mut_ptr(),len)}
    Ok(len)
}
pub fn write(id:u8,pos:u64,src:u64,len:u64)->Result<u64,i32>{
    use crate::mm::uaccess;
    let mut n=node(id);
    if n.kind!=Kind::File{return Err(errno::EISDIR)}
    if len==0{return Ok(0)}
    let end=pos.checked_add(len).filter(|&e|e<=FILE_LIMIT as u64).ok_or(errno::EFBIG)? as usize;
    if !uaccess::range_has(src,len,uaccess::Access::Read){return Err(errno::EFAULT)}
    let base=unsafe {core::ptr::addr_of_mut!(DATA).cast::<u8>().add(id as usize*FILE_LIMIT)};
    let pos=pos as usize;
    unsafe {
        let dst=core::slice::from_raw_parts_mut(base.add(pos),len as usize);
        if crate::mm::vm::read_user(src,dst)!=Some(len as usize){return Err(errno::EFAULT)}
        if pos>n.len {base.add(n.len).write_bytes(0,pos-n.len);}
    }
    n.len=n.len.max(end);put(id,n);Ok(len)
}
