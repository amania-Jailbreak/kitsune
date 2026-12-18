//! Read-only HFS Plus primitives based on Apple TN1150 (on-disk format).
//! SPDX-License-Identifier: MIT OR Apache-2.0
//! No wrapper, partition discovery, HFSX, journal replay, or overflow mapping.
pub const NODE_SCRATCH: usize = 32768;
const HDR: u64 = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error { Io, Corrupt, Unsupported }

pub trait Device {
    /// Byte size of the volume, not the enclosing partition table or disk.
    fn len(&self) -> u64;
    fn read_exact(&mut self, offset: u64, out: &mut [u8]) -> Result<(), Error>;
}

fn bytes(b: &[u8], p: usize, n: usize) -> Result<&[u8], Error> {
    b.get(p..p + n).ok_or(Error::Corrupt)
}
fn u16b(b: &[u8], p: usize) -> Result<u16, Error> {
    Ok(u16::from_be_bytes(bytes(b,p,2)?.try_into().unwrap()))
}
fn u32b(b: &[u8], p: usize) -> Result<u32, Error> {
    Ok(u32::from_be_bytes(bytes(b,p,4)?.try_into().unwrap()))
}
fn u64b(b: &[u8], p: usize) -> Result<u64, Error> {
    Ok(u64::from_be_bytes(bytes(b,p,8)?.try_into().unwrap()))
}

#[derive(Clone, Copy, Default)]
struct Extent { start: u32, count: u32 }
#[derive(Clone, Copy)]
struct Fork { size: u64, blocks: u32, inline: u32, extents: [Extent; 8] }
#[derive(Clone, Copy)]
struct Geo { bs: u64, blocks: u32 }
impl Geo {
    fn fork(&self, b: &[u8]) -> Result<Fork, Error> {
        let size = u64b(b,0)?;
        let blocks = u32b(b,12)?;
        if size > u64::from(blocks) * self.bs || blocks > self.blocks {
            return Err(Error::Corrupt);
        }
        let mut extents = [Extent::default();8];
        let mut inline = 0u32;
        let mut ended = false;
        for i in 0..8 {
            let start = u32b(b,16+i*8)?;
            let count = u32b(b,20+i*8)?;
            if count == 0 {
                ended = true;
                if start != 0 {return Err(Error::Corrupt)}
                continue;
            }
            let end = start.checked_add(count).ok_or(Error::Corrupt)?;
            if ended || end > self.blocks || (u64::from(start)*self.bs < HDR+512)
                || (end > self.blocks.saturating_sub(if self.bs == 512 {2} else {1})) ||
                extents[..i].iter().any(|e| start < e.start + e.count && e.start < end) {
                return Err(Error::Corrupt);
            }
            inline = inline.checked_add(count).ok_or(Error::Corrupt)?;
            extents[i] = Extent {start,count};
        }
        if inline > blocks || (inline < blocks && ended) {return Err(Error::Corrupt)}
        Ok(Fork {size, blocks, inline, extents})
    }
    #[cfg(any(test,feature="experimental-hfsplus-writer-test"))]
    fn physical_span(&self,f:&Fork,mut pos:u64,len:u64)->Result<u64,Error>{
        if pos.checked_add(len).filter(|n|*n<=f.size).is_none(){return Err(Error::Unsupported)}
        for ex in f.extents{
            let n=u64::from(ex.count)*self.bs;
            if pos>=n {pos-=n;continue}
            if len>n-pos{return Err(Error::Unsupported)}
            return Ok(u64::from(ex.start)*self.bs+pos)
        }
        Err(Error::Unsupported)
    }
    fn read(&self, dev: &mut impl Device, f: &Fork, mut pos: u64, mut dst: &mut [u8]) -> Result<(),Error> {
        if pos.checked_add(dst.len() as u64).ok_or(Error::Corrupt)? > f.size {
            return Err(Error::Corrupt);
        }
        for e in f.extents {
            if dst.is_empty() {break}
            let n = u64::from(e.count)*self.bs;
            if pos >= n {pos -= n; continue}
            let take = (n-pos).min(dst.len() as u64) as usize;
            dev.read_exact(u64::from(e.start)*self.bs+pos,&mut dst[..take])?;
            dst = &mut dst[take..];
            pos=0;
        }
        if dst.is_empty() {Ok(())} else {Err(Error::Unsupported)}
    }
}

pub struct Volume { geo: Geo, catalog: Fork, allocation: Fork, system: [Fork;5] }
impl Volume {
    pub fn open(dev: &mut impl Device) -> Result<Self,Error> {
        let volume_len = dev.len();
        if volume_len < 4096 || volume_len % 512 != 0 {return Err(Error::Corrupt)}
        let mut h = [0u8;512];
        dev.read_exact(HDR,&mut h)?;
        if bytes(&h,0,2)? != b"H+" || u16b(&h,2)? != 4 {return Err(Error::Unsupported)}
        let flags=u32b(&h,4)?;
        // Refuse dirty, inconsistent or journaled media until recovery exists.
        if flags & (1<<8) == 0 || flags & ((1<<11)|(1<<13)) != 0 {
            return Err(Error::Unsupported);
        }
        let bs=u64::from(u32b(&h,40)?);
        let blocks=u32b(&h,44)?;
        if !(512..=volume_len).contains(&bs) || !bs.is_power_of_two() ||
            blocks == 0 || u64::from(blocks) != volume_len/bs || u32b(&h,48)?>blocks {
            return Err(Error::Corrupt);
        }
        let geo=Geo {bs,blocks};
        let first=geo.fork(bytes(&h,112,80)?)?;
        let overflow=geo.fork(bytes(&h,192,80)?)?;
        let catalog=geo.fork(bytes(&h,272,80)?)?;
        let attrs=geo.fork(bytes(&h,352,80)?)?;
        let startup=geo.fork(bytes(&h,432,80)?)?;
        if first.size < u64::from(blocks).div_ceil(8) || catalog.size == 0 || overflow.size == 0 {
            return Err(Error::Corrupt);
        }
        let v=Self {geo,catalog,allocation:first,system:[first,overflow,catalog,attrs,startup]};
        for (i,f) in v.system.iter().enumerate() {
            v.allocated(dev,f)?;
            if v.system[..i].iter().any(|g| clash(g,f)) {return Err(Error::Corrupt)}
        }
        let tail = if bs == 512 {2} else {1};
        for b in (0..1536u64.div_ceil(bs) as u32).chain(blocks-tail..blocks) {
            let mut byte=[0];
            v.geo.read(dev,&v.allocation,u64::from(b)/8,&mut byte)?;
            if byte[0] & (0x80 >> (b % 8)) == 0 {return Err(Error::Corrupt)}
        }
        Ok(v)
    }

    fn allocated(&self,dev:&mut impl Device,f:&Fork)->Result<(),Error>{
        if f.inline!=f.blocks {return Err(Error::Unsupported)}
        let mut buf=[0u8;512];
        for e in f.extents {
            let end=e.start+e.count;
            let mut block=e.start;
            while block<end {
                let pos=u64::from(block)/8;
                let byte_end=u64::from(end).div_ceil(8);
                let take=(byte_end-pos).min(buf.len() as u64) as usize;
                self.geo.read(dev,&self.allocation,pos,&mut buf[..take])?;
                let stop=u64::from(end).min((pos+take as u64)*8) as u32;
                while block<stop {
                    if buf[(u64::from(block)/8-pos) as usize]&(0x80>>(block%8))==0 {
                        return Err(Error::Corrupt);
                    }
                    block+=1;
                }
            }
        }
        Ok(())
    }

    /// Enumerate every physical record including the root and each child.
    pub fn all_entries(&self,dev:&mut impl Device,scratch:&mut [u8;NODE_SCRATCH],mut emit:impl FnMut(Entry<'_>)->Result<(),Error>)->Result<(),Error>{
        self.scan(dev,scratch,|_,e|emit(e))
    }

    /// Enumerate physical directory entries for a parent CNID (2 is root).
    /// Callbacks are provisional until this function returns success.
    pub fn entries(&self, dev:&mut impl Device,scratch:&mut [u8;NODE_SCRATCH],parent:u32,
                   mut emit:impl FnMut(Entry<'_>))->Result<(),Error> {
        self.scan(dev,scratch,|_,e| {if e.parent==parent {emit(e)} Ok(())})
    }

    /// Authorize a bounded same-size update from on-disk catalog geometry only.
    /// All file data and resource forks are checked for ownership of the target
    /// data range. No allocation or growth is permitted.
    #[cfg(any(test,feature="experimental-hfsplus-writer-test"))]
    pub fn plan_overwrite(&self,dev:&mut impl Device,scratch:&mut[u8;NODE_SCRATCH],
                          id:u32,pos:u64,len:usize,mode:Option<u16>)->Result<WritePlan,Error>{
        if len==0 || mode.is_some_and(|m|m&!0o7777!=0){return Err(Error::Unsupported)}
        let (data,logical_mode,_,old_mode)=self.writable_file(dev,scratch,id)?;
        let physical=self.geo.physical_span(&data,pos,len as u64)?;
        if (physical%512)+len as u64>512{return Err(Error::Unsupported)}
        let metadata=if let Some(m)=mode {
            let metadata=self.geo.physical_span(&self.catalog,logical_mode,2)?;
            if metadata%512>510{return Err(Error::Unsupported)}
            Some((metadata,(old_mode&0xf000)|m))
        }else{None};
        Ok(WritePlan {physical,metadata})
    }

    #[cfg(any(test,feature="experimental-hfsplus-writer-test"))]
    fn writable_file(&self,dev:&mut impl Device,scratch:&mut[u8;NODE_SCRATCH],id:u32)
                     ->Result<(Fork,u64,u64,u16),Error>{
        let mut file=None;
        self.scan(dev,scratch,|_,e|{
            if let Some(data)=e.fork{
                if e.id==id {
                    if file.is_some(){return Err(Error::Corrupt)}
                    if e.special || e.mode&0xf000!=0x8000 || e.locked{return Err(Error::Unsupported)}
                    file=Some((data,e.logical_mode,e.logical_eof,e.mode));
                }
            }
            Ok(())
        })?;
        let (data,_,_,_)=file.ok_or(Error::Unsupported)?;
        if self.system.iter().any(|f|clash(f,&data)){return Err(Error::Corrupt)}
        // Rewalk instead of keeping one fork array per file on the boot stack.
        self.scan(dev,scratch,|dev,e|{
            if let (Some(d),Some(r))=(e.fork,e.resource){
                // Reject volume layouts that may conceal ownership in overflow.
                self.allocated(dev,&d)?;
                self.allocated(dev,&r)?;
                if (e.id!=id&&clash(&d,&data))||clash(&r,&data)
                    ||self.system.iter().any(|f|clash(f,&d)||clash(f,&r)){
                    return Err(Error::Corrupt)
                }
            }
            Ok(())
        })?;
        file.ok_or(Error::Unsupported)
    }

    #[cfg(any(test,feature="experimental-hfsplus-truncate-test"))]
    pub fn plan_resize(&self,dev:&mut impl Device,scratch:&mut[u8;NODE_SCRATCH],id:u32,new:u64)
                       ->Result<ResizePlan,Error>{
        let (mut data,_,logical_eof,_)=self.writable_file(dev,scratch,id)?;
        let old=data.size;
        let capacity=u64::from(data.blocks)*self.geo.bs;
        if new>capacity || new>i64::MAX as u64 || old==new{return Err(Error::Unsupported)}
        // Address within allocated blocks, not only the old logical EOF.
        data.size=capacity;
        let mut from=old.min(new);
        let end=old.max(new);
        let mut runs=[ZeroRun{physical:0,len:0};8];
        let mut count=0;
        while from<end{
            let p=self.geo.physical_span(&data,from,1)?;
            let len=(end-from).min(512-p%512);
            if self.geo.physical_span(&data,from,len)?!=p{return Err(Error::Corrupt)}
            *runs.get_mut(count).ok_or(Error::Unsupported)?=ZeroRun{physical:p,len:len as usize};
            count+=1;from+=len;
        }
        let eof=self.geo.physical_span(&self.catalog,logical_eof,8)?;
        if eof%512>504{return Err(Error::Unsupported)}
        Ok(ResizePlan{old,eof,runs,count})
    }

    /// Bounded catalog editor: root is one leaf, rename in place with the same
    /// encoded size and key position. In particular this cannot move a key.
    #[cfg(any(test,feature="experimental-hfsplus-rename-test"))]
    pub fn plan_rename(&self,dev:&mut impl Device,scratch:&mut[u8;NODE_SCRATCH],
                       id:u32,new:&[u8])->Result<RenamePlan,Error>{
        let _=self.writable_file(dev,scratch,id)?;
        if new.is_empty()||new.len()>63||matches!(new,b"."|b"..")||
            !new.iter().all(|b|test_name_byte(*b)) {return Err(Error::Unsupported)}
        let mut name=[0;126];
        for (pair,&b) in name.chunks_exact_mut(2).zip(new){pair[1]=b;}
        let name=&name[..2*new.len()];
        self.geo.read(dev,&self.catalog,0,&mut scratch[..512])?;
        let ns=usize::from(u16b(scratch,32)?);
        let root=u32b(scratch,16)?;
        let leaf_records=u32b(scratch,20)?;
        if !(4096..=NODE_SCRATCH).contains(&ns)||!ns.is_power_of_two()||
           u16b(scratch,14)?!=1 || u32b(scratch,24)?!=root || u32b(scratch,28)?!=root {
            return Err(Error::Unsupported)
        }
        let node=&mut scratch[..ns];
        let offset=u64::from(root)*ns as u64;
        self.geo.read(dev,&self.catalog,offset,node)?;
        if u32b(node,0)?!=0||u32b(node,4)?!=0||node[8]!=255||node[9]!=1||
            u32::from(u16b(node,10)?)!=leaf_records{return Err(Error::Corrupt)}
        let nr=usize::from(u16b(node,10)?);
        let mut file=None;
        let mut thread=None;
        let mut prev=None;
        let mut next_prev=None;
        for i in 0..nr{
            let r=record(node,nr,i)?;
            let start=offset+(r.as_ptr() as usize-node.as_ptr() as usize) as u64;
            let k=usize::from(u16b(r,0)?);
            let p=u32b(r,2)?;
            let n=usize::from(u16b(r,6)?);
            let old=bytes(r,8,2*n)?;
            check_test_name(old)?;
            if k!=6+2*n || p==0{return Err(Error::Corrupt)}
            let body=r.get(k+2..).ok_or(Error::Corrupt)?;
            let kind=u16b(body,0)?;
            let mut after=old;
            if kind==2 && u32b(body,8)?==id{
                if file.is_some() || u16b(body,2)?&2==0{return Err(Error::Corrupt)}
                if old.len()!=name.len() || old==name{return Err(Error::Unsupported)}
                file=Some((p,old,start+8));
                after=name;
            }
            if matches!(kind,3|4){
                if n!=0{return Err(Error::Corrupt)}
                let thread_len=usize::from(u16b(body,8)?);
                let thread_name=bytes(body,10,2*thread_len)?;
                check_test_name(thread_name)?;
                if body.len()!=10+2*thread_len{return Err(Error::Corrupt)}
                if p==id{
                    if kind!=4||thread.is_some(){return Err(Error::Corrupt)}
                    thread=Some((u32b(body,4)?,thread_name,start+(k+2+10) as u64));
                }
            }
            if prev.is_some_and(|last|!test_key_less(last,(p,old))){return Err(Error::Corrupt)}
            if next_prev.is_some_and(|last|!test_key_less(last,(p,after))){return Err(Error::Unsupported)}
            prev=Some((p,old));
            next_prev=Some((p,after));
        }
        let (parent,old,key)=file.ok_or(Error::Unsupported)?;
        let (back_parent,back_name,back)=thread.ok_or(Error::Corrupt)?;
        if back_parent!=parent||back_name!=old{return Err(Error::Corrupt)}
        let mut parent_found=false;
        for i in 0..nr{
            let r=record(node,nr,i)?;
            let b=r.get(2+usize::from(u16b(r,0)?)..).ok_or(Error::Corrupt)?;
            if u16b(b,0)?==1 && u32b(b,8)?==parent{
                if parent_found{return Err(Error::Corrupt)}
                parent_found=true;
            }
        }
        if !parent_found{return Err(Error::Corrupt)}
        let key=self.geo.physical_span(&self.catalog,key,name.len() as u64)?;
        let back=self.geo.physical_span(&self.catalog,back,name.len() as u64)?;
        if key%512+name.len() as u64>512||back%512+name.len() as u64>512{
            return Err(Error::Unsupported)
        }
        Ok(RenamePlan{key,back})
    }

    /// Read a regular data fork by unique CNID. No path or case-fold claims.
    pub fn read_file(&self,dev:&mut impl Device,scratch:&mut [u8;NODE_SCRATCH],
                     id:u32,pos:u64,out:&mut [u8])->Result<usize,Error>{
        let mut found=None;
        self.scan(dev,scratch,|_,e| {
            if e.id==id {
                if found.is_some(){return Err(Error::Corrupt)}
                if e.mode!=0 && e.mode & 0xf000 != 0x8000 {return Err(Error::Unsupported)}
                found=Some(e.fork.ok_or(Error::Unsupported)?);
            }
            Ok(())
        })?;
        let f=found.ok_or(Error::Unsupported)?;
        if self.system.iter().any(|g| clash(g,&f)){return Err(Error::Corrupt)}
        self.allocated(dev,&f)?;
        let n=f.size.saturating_sub(pos).min(out.len() as u64) as usize;
        if n!=0 {self.geo.read(dev,&f,pos,&mut out[..n])?;}
        Ok(n)
    }

    fn scan<D:Device>(&self,dev:&mut D,scratch:&mut [u8;NODE_SCRATCH],
            mut emit: impl FnMut(&mut D,Entry<'_>)->Result<(),Error>)->Result<(),Error>{
        self.geo.read(dev,&self.catalog,0,&mut scratch[..512])?;
        let ns=usize::from(u16b(scratch,32)?);
        if !(4096..=NODE_SCRATCH).contains(&ns)||!ns.is_power_of_two(){return Err(Error::Corrupt)}
        let node=&mut scratch[..ns];
        self.geo.read(dev,&self.catalog,0,node)?;
        if node[8]!=1 || node[9]!=0 || u32b(node,4)?!=0 || u16b(node,10)?!=3 {return Err(Error::Corrupt)}
        let h=record(node,3,0)?;
        if h.len()!=106 {return Err(Error::Corrupt)}
        let depth=u16b(h,0)?;
        let root=u32b(h,2)?;
        let expected=u32b(h,6)?;
        let mut next=u32b(h,10)?;
        let last=u32b(h,14)?;
        let total=u32b(h,22)?;
        if total==0 || u64::from(total)*ns as u64!=self.catalog.size ||
           depth==0 || root==0 || root>=total || expected==0 ||
           next==0 || next>=total || last==0 || last>=total ||
           (depth==1 && (next!=root || last!=root)) {return Err(Error::Corrupt)}
        let (mut prev,mut visited,mut seen,mut saw_root)=(0,0,0u32,false);
        while next!=0 {
            visited+=1;
            if visited>=total || next>=total {return Err(Error::Corrupt)}
            self.geo.read(dev,&self.catalog,u64::from(next)*ns as u64,node)?;
            if node[8]!=255 || node[9]!=1 || u32b(node,4)?!=prev {return Err(Error::Corrupt)}
            let nr=usize::from(u16b(node,10)?);
            if nr==0 {return Err(Error::Corrupt)}
            seen=seen.checked_add(nr as u32).ok_or(Error::Corrupt)?;
            if seen>expected {return Err(Error::Corrupt)}
            for i in 0..nr {
                let r=record(node,nr,i)?;
                let pos = u64::from(next)*ns as u64 + (r.as_ptr() as usize-node.as_ptr() as usize) as u64;
                if let Some(e)=self.entry(r,pos)? {
                    if e.id==2 {
                        if saw_root || e.parent!=1 || e.fork.is_some(){return Err(Error::Corrupt)}
                        saw_root=true;
                    }
                    emit(dev,e)?;
                }
            }
            prev=next;
            next=u32b(node,0)?;
        }
        if prev!=last||seen!=expected||!saw_root {Err(Error::Corrupt)} else {Ok(())}
    }

    fn entry<'a>(&self,r:&'a[u8],_logical:u64)->Result<Option<Entry<'a>>,Error>{
        let k=usize::from(u16b(r,0)?);
        let n=usize::from(u16b(r,6)?);
        if n>255 || k!=6+2*n {return Err(Error::Corrupt)}
        let parent=u32b(r,2)?;
        let name=bytes(r,8,2*n)?;
        let rec=r.get(k+2..).ok_or(Error::Corrupt)?;
        let t=u16b(rec,0)?;
        let need=match t {1=>88,2=>248,3|4=>return Ok(None),_=>return Err(Error::Corrupt)};
        if n==0 || rec.len()!=need || parent==0 {return Err(Error::Corrupt)}
        let id=u32b(rec,8)?;
        if id==0 {return Err(Error::Corrupt)}
        let mode=u16b(rec,42)?;
        let fork=if t==2 {Some(self.geo.fork(bytes(rec,88,80)?)?)} else {None};
        Ok(Some(Entry {id,parent,mode,name_utf16be:name, is_directory:t==1, size:fork.map_or(0,|f|f.size), special:t==2 && (&rec[48..56]==b"hlnkhfs+" || rec[41]&0x20!=0),fork,
            #[cfg(any(test,feature="experimental-hfsplus-writer-test"))]
            resource:if t==2 {Some(self.geo.fork(bytes(rec,168,80)?)?)} else {None},
            #[cfg(any(test,feature="experimental-hfsplus-writer-test"))]
            logical_mode:_logical+k as u64+2+42,
            #[cfg(any(test,feature="experimental-hfsplus-writer-test"))]
            logical_eof:_logical+k as u64+2+88,
            #[cfg(any(test,feature="experimental-hfsplus-writer-test"))]
            locked:t==2&&u16b(rec,2)?&1!=0,}))
    }
}

#[cfg(any(test,feature="experimental-hfsplus-writer-test"))]
pub struct WritePlan{ pub physical:u64,pub metadata:Option<(u64,u16)> }
#[cfg(any(test,feature="experimental-hfsplus-truncate-test"))]
#[derive(Clone,Copy)]
pub struct ZeroRun{pub physical:u64,pub len:usize}
#[cfg(any(test,feature="experimental-hfsplus-truncate-test"))]
pub struct ResizePlan{pub old:u64,pub eof:u64,pub runs:[ZeroRun;8],pub count:usize}
#[cfg(any(test,feature="experimental-hfsplus-rename-test"))]
fn test_name_byte(b:u8)->bool{b.is_ascii_alphanumeric()||b"._-".contains(&b)}
#[cfg(any(test,feature="experimental-hfsplus-rename-test"))]
fn check_test_name(name:&[u8])->Result<(),Error>{
    if name.chunks_exact(2).all(|p|p[0]==0&&test_name_byte(p[1])){Ok(())}else{Err(Error::Unsupported)}
}
#[cfg(any(test,feature="experimental-hfsplus-rename-test"))]
fn test_key_less(a:(u32,&[u8]),b:(u32,&[u8]))->bool{
    a.0<b.0 || (a.0==b.0 && a.1.chunks_exact(2).map(|p|p[1].to_ascii_lowercase())
        .cmp(b.1.chunks_exact(2).map(|p|p[1].to_ascii_lowercase())).is_lt())
}
#[cfg(any(test,feature="experimental-hfsplus-rename-test"))]
pub struct RenamePlan{pub key:u64,pub back:u64}
pub struct Entry<'a>{
    pub id:u32,pub parent:u32,pub mode:u16,pub name_utf16be:&'a[u8],pub is_directory:bool,
    pub size:u64, pub special:bool, fork:Option<Fork>,
    #[cfg(any(test,feature="experimental-hfsplus-writer-test"))]
    resource:Option<Fork>,
    #[cfg(any(test,feature="experimental-hfsplus-writer-test"))]
    logical_mode:u64,
    #[cfg(any(test,feature="experimental-hfsplus-writer-test"))]
    logical_eof:u64,
    #[cfg(any(test,feature="experimental-hfsplus-writer-test"))]
    locked:bool,
}
fn clash(a:&Fork,b:&Fork)->bool{
    a.extents.iter().filter(|x|x.count!=0).any(|x|
        b.extents.iter().filter(|y|y.count!=0).any(|y|
            x.start<y.start+y.count && y.start<x.start+x.count))
}
fn record(node:&[u8],n:usize,i:usize)->Result<&[u8],Error>{
    let limit=node.len().checked_sub(2*(n+1)).ok_or(Error::Corrupt)?;
    if limit<14 || i>=n || u16b(node,node.len()-2)?!=14 {return Err(Error::Corrupt)}
    let start=usize::from(u16b(node,node.len()-2*(i+1))?);
    let end=usize::from(u16b(node,node.len()-2*(i+2))?);
    if start<14 || start>=end || end>limit || (start|end)&1!=0 {return Err(Error::Corrupt)}
    Ok(&node[start..end])
}

#[cfg(any(test,feature="experimental-hfsplus-create-test",feature="experimental-hfsplus-unlink-test"))]
#[path="hfsplus_leaf_edit.rs"]
mod leaf_edit;
#[cfg(any(test,feature="experimental-hfsplus-create-test",feature="experimental-hfsplus-unlink-test"))]
pub use leaf_edit::{Edit,EDIT_NODE};

#[cfg(any(test,feature="experimental-hfsplus-alloc-test"))]
#[path="hfsplus_alloc.rs"]
mod alloc;

#[cfg(any(test,feature="experimental-hfsplus-journal-audit"))]
#[path="hfsplus_journal.rs"]
pub mod journal;

#[cfg(any(test,feature="experimental-hfsplus-journal-replay-test"))]
#[path="hfsplus_journal_replay.rs"]
pub mod journal_replay;
