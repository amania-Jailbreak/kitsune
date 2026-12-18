//! Read-only replay proposal for the bounded legacy TN1150 journal profile.
//! Nothing in this module can write, advance the journal or authorize mounting.
use super::{clash, Device, Error, Fork, Geo, bytes, u16b, u32b, u64b};

const SECTOR:u64=512;
const JOURNALED:u32=1<<13;
const MAX_JOURNAL:u64=8*1024*1024;
const MAX_WRITES:usize=24;
const MAX_LISTS:usize=16;
const MAX_ACTIVE:u64=1024*1024;

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum InspectError { Io, Corrupt, Unsupported }
impl From<Error> for InspectError {
    fn from(e:Error)->Self{match e{Error::Io=>Self::Io,Error::Corrupt=>Self::Corrupt,Error::Unsupported=>Self::Unsupported}}
}
use InspectError::{Corrupt,Unsupported};
type R<T>=Result<T,InspectError>;

#[derive(Debug,Clone,Copy,PartialEq,Eq,Default)]
pub struct Step{
    /// Physical volume offset and length of the proposed metadata copy.
    pub destination:u64,pub len:u32,
    /// An absolute journal byte offset. Split using ring_end/ring_floor.
    pub source:u64,pub transaction:u16,
}
#[derive(Debug)]
pub struct Plan{
    pub transactions:u16,pub lists:usize,pub disk_clean_flag:bool,
    pub ring_floor:u64,pub ring_end:u64,
    count:usize,writes:[Step;MAX_WRITES],
}
impl Plan{
    pub fn steps(&self)->&[Step]{&self.writes[..self.count]}
}

#[derive(Clone,Copy)]
enum Order{Be,Le}
impl Order{
    fn two(self,p:&[u8])->u16{match self{Self::Be=>u16::from_be_bytes(p.try_into().unwrap()),Self::Le=>u16::from_le_bytes(p.try_into().unwrap())}}
    fn four(self,p:&[u8])->u32{match self{Self::Be=>u32::from_be_bytes(p.try_into().unwrap()),Self::Le=>u32::from_le_bytes(p.try_into().unwrap())}}
    fn eight(self,p:&[u8])->u64{match self{Self::Be=>u64::from_be_bytes(p.try_into().unwrap()),Self::Le=>u64::from_le_bytes(p.try_into().unwrap())}}
}

/// TN1150 32-bit byte fold, with the indicated checksum word replaced by zero
/// during calculation. The fixed on-disk layout determines the byte range.
pub(super) fn checksum(b:&[u8],slot:usize)->u32{
    let value=b.iter().enumerate().fold(0u32,|acc,(i,b)|{
        let byte=if (slot..slot+4).contains(&i){0}else{u32::from(*b)};
        (acc << 8) ^ acc.wrapping_add(byte)
    });
    !value
}
struct Ring{base:u64,size:u64}
impl Ring {
    fn distance(&self,from:u64,to:u64)->u64{
        if to>=from{to-from}else{self.size-from+to-SECTOR}
    }
    fn step(&self,at:u64,n:u64)->u64{SECTOR+(at-SECTOR+n)%(self.size-SECTOR)}
    fn read(&self,d:&mut impl Device,at:u64,b:&mut[u8])->R<()>{
        let first=(self.size-at).min(b.len() as u64) as usize;
        d.read_exact(self.base+at,&mut b[..first])?;
        if first!=b.len(){d.read_exact(self.base+SECTOR,&mut b[first..])?;}
        Ok(())
    }
}
fn hits(a:u64,b:u64,c:u64,d:u64)->bool{a<d&&c<b}
fn inside_inline(f:&Fork,bs:u64,start:u64,end:u64)->bool{
    f.extents.iter().any(|e|e.count!=0&&u64::from(e.start)*bs<=start
                            &&u64::from(e.start+e.count)*bs>=end)
}

/// Inspect a raw volume. Validating this plan is not a proof that filesystem
/// metadata is otherwise coherent. Dirty volumes still must not be mounted.
pub fn inspect(dev:&mut impl Device)->R<Plan>{
    let len=dev.len();
    if len<4096||len%SECTOR!=0{return Err(Corrupt)}
    let mut vh=[0;512];dev.read_exact(1024,&mut vh)?;
    if &vh[..2]!=b"H+"||u16b(&vh,2)?!=4{return Err(Unsupported)}
    let attr=u32b(&vh,4)?;
    // Strict admitted bits: locked, clean, no-cache, journaled, software lock.
    if attr&JOURNALED==0||attr&!((1<<7)|(1<<8)|(1<<10)|JOURNALED|(1<<15))!=0
        ||&vh[8..12]!=b"HFSJ"{return Err(Unsupported)}
    let bs=u64::from(u32b(&vh,40)?);
    let blocks=u32b(&vh,44)?;
    if bs<SECTOR||bs>len||!bs.is_power_of_two()||u64::from(blocks)!=len/bs||
        u32b(&vh,48)?>blocks{return Err(Corrupt)}
    let geo=Geo{bs,blocks};
    let file=[geo.fork(bytes(&vh,112,80)?)?,geo.fork(bytes(&vh,192,80)?)?,
        geo.fork(bytes(&vh,272,80)?)?,geo.fork(bytes(&vh,352,80)?)?,geo.fork(bytes(&vh,432,80)?)?];
    for (i,f) in file.iter().enumerate(){
        if f.inline!=f.blocks{return Err(Unsupported)}
        if file[..i].iter().any(|g|clash(f,g)){return Err(Corrupt)}
    }
    let jib=u64::from(u32b(&vh,12)?).checked_mul(bs).ok_or(Corrupt)?;
    let jib_end=jib.checked_add(bs).ok_or(Corrupt)?;
    let reserved_end=if bs==512{len-1024}else{(u64::from(blocks)-1)*bs};
    if jib<1536||jib_end>reserved_end{return Err(Corrupt)}
    let mut block=[0u8;512];dev.read_exact(jib,&mut block)?;
    if u32b(&block,0)?!=1||block[4..36].iter().any(|&b|b!=0)||block[52..180].iter().any(|&b|b!=0){
        return Err(Unsupported)
    }
    let base=u64b(&block,36)?;
    let size=u64b(&block,44)?;
    let end=base.checked_add(size).ok_or(Corrupt)?;
    if base<1536||base%bs!=0||size%bs!=0||size<3*SECTOR||end>reserved_end
        ||hits(base,end,jib,jib_end){return Err(Corrupt)}
    if size>MAX_JOURNAL{return Err(Unsupported)}
    for f in &file {
        for e in f.extents{
            let lo=u64::from(e.start)*bs;
            let hi=u64::from(e.start+e.count)*bs;
            if e.count!=0&&(hits(base,end,lo,hi)||hits(jib,jib_end,lo,hi)){return Err(Corrupt)}
        }
    }
    // The JIB and journal reservation must exist in the bit map. Ownership
    // and consistency of the rest of the filesystem are not inferred.
    let mut cached=u64::MAX;
    let mut bitmap_chunk=[0;512];
    for p in core::iter::once(jib/bs).chain(base/bs..end/bs){
        let off=p/8;
        if off/512!=cached{
            let start=(off/512)*512;
            let length=file[0].size.checked_sub(start).ok_or(Corrupt)?.min(512) as usize;
            geo.read(dev,&file[0],start,&mut bitmap_chunk[..length])?;
            bitmap_chunk[length..].fill(0);
            cached=off/512;
        }
        if bitmap_chunk[(off%512) as usize]&(0x80>>(p%8))==0{return Err(Corrupt)}
    }
    dev.read_exact(base,&mut block)?;
    let o=match (&block[..4],&block[4..8]){
        (b"JNLx",[0x12,0x34,0x56,0x78])=>Order::Be,
        (b"xLNJ",[0x78,0x56,0x34,0x12])=>Order::Le,
        _=>return Err(Corrupt),
    };
    // The documented 44-byte header profile only; no version/flag or
    // sequence-number extension is used as a basis for a proposal.
    if o.eight(&block[24..32])!=size||o.four(&block[40..44])!=512{return Err(Corrupt)}
    if block[44..].iter().any(|&b|b!=0){return Err(Unsupported)}
    if checksum(&block[..44],36)!=o.four(&block[36..40]){return Err(Corrupt)}
    let start=o.eight(&block[8..16]);
    let tail=o.eight(&block[16..24]);
    let bl=u64::from(o.four(&block[32..36]));
    if [start,tail].iter().any(|&x|x<SECTOR||x>=size||x%SECTOR!=0)
        ||bl<SECTOR||bl>=size-SECTOR||bl%SECTOR!=0{return Err(Corrupt)}
    if bl>16384{return Err(Unsupported)}
    let ring=Ring{base,size};
    let mut left=ring.distance(start,tail);
    if left>MAX_ACTIVE{return Err(Unsupported)}
    let mut at=start;
    let mut p=Plan{transactions:0,lists:0,disk_clean_flag:attr&(1<<8)!=0,
        ring_floor:base+SECTOR,ring_end:end,count:0,writes:[Step::default();MAX_WRITES]};
    let mut transaction_first=0;
    let mut continued=false;
    let mut payload_sector=[0;512];
    while left!=0{
        if p.lists==MAX_LISTS{return Err(Unsupported)}
        if left<bl{return Err(Corrupt)}
        ring.read(dev,at,&mut block)?;
        if checksum(&block[..32],8)!=o.four(&block[8..12]){return Err(Corrupt)}
        if o.four(&block[12..16])!=0{return Err(Unsupported)}
        let n=usize::from(o.two(&block[2..4]));
        if n<2 || (16+16*n) as u64>bl{return Err(Corrupt)}
        if n>MAX_WRITES+1{return Err(Unsupported)}
        let used=u64::from(o.four(&block[4..8]));
        if used<=bl||used>left||used%SECTOR!=0{return Err(Corrupt)}
        let mut data=bl;
        for i in 1..n{
            let b=16+i*16;
            let sector=o.eight(&block[b..b+8]);
            let bytes=o.four(&block[b+8..b+12]);
            let n=u64::from(bytes);
            if n==0||n%SECTOR!=0||n>used-data{return Err(Corrupt)}
            if o.four(&block[b+12..b+16])!=0{return Err(Unsupported)}
            for k in 0..n/512 { ring.read(dev,ring.step(at,data+k*512),&mut payload_sector)?; }
            if sector!=u64::MAX{
                let dst=sector.checked_mul(SECTOR).ok_or(Corrupt)?;
                let dst_end=dst.checked_add(n).ok_or(Corrupt)?;
                if dst<1536||dst_end>reserved_end||hits(dst,dst_end,base,end)||hits(dst,dst_end,jib,jib_end){
                    return Err(Corrupt)
                }
                if !file[..4].iter().any(|f|inside_inline(f,bs,dst,dst_end)){
                    return Err(Unsupported)
                }
                if p.writes[transaction_first..p.count].iter().any(|s|
                    hits(dst,dst_end,s.destination,s.destination+u64::from(s.len))){return Err(Corrupt)}
                let step=p.writes.get_mut(p.count).ok_or(Unsupported)?;
                *step=Step{destination:dst,len:bytes,source:base+ring.step(at,data),transaction:p.transactions};
                p.count+=1;
            }
            data+=n;
        }
        if data!=used{return Err(Corrupt)}
        p.lists+=1;
        continued=o.four(&block[28..32])!=0;
        if !continued{
            p.transactions+=1;transaction_first=p.count;
        }
        left-=used;at=ring.step(at,used);
    }
    if at!=tail||continued{return Err(Corrupt)}
    // An empty dirty journal isn't evidence of clean state; the caller sees
    // the dirty flag and cannot use this as a mount decision.
    Ok(p)
}
