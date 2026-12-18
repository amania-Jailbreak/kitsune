//! A two-sector proof on exact original disposable media, not native replay.
use super::{Device, Error, journal::{self,InspectError}};
const EXACT_LEN:u64=65536;
const REFS:&[&[(usize,usize,u8)]]=include!("hfsplus_journal_replay_reference.rs");

#[derive(Debug,Clone,Copy,Eq,PartialEq)]
pub enum ResultState { Checkpointed, AlreadyCheckpointed }

/// This is a separate capability from journal inspection, restricted to this
/// fixture workflow. Writers without acknowledged durability are ineligible.
pub trait Durable: Device{
    fn put_sector(&mut self,lba:u64,bytes:&[u8;512])->Result<(),Error>;
    fn flush_stable(&mut self)->Result<(),Error>;
}
fn from_inspect(e:InspectError)->Error{
    match e {InspectError::Io=>Error::Io,InspectError::Corrupt=>Error::Corrupt,InspectError::Unsupported=>Error::Unsupported}
}
fn compare(dev:&mut impl Device, reference:&[(usize,usize,u8)])->Result<bool,Error>{
    if dev.len()!=EXACT_LEN{return Ok(false)}
    let mut map=reference.iter().peekable();
    let mut sector=[0u8;512];
    for p in 0..EXACT_LEN/512{
        dev.read_exact(p*512,&mut sector)?;
        for (i,byte) in sector.into_iter().enumerate(){
            let offset=p as usize*512+i;
            while map.peek().is_some_and(|&&(s,n,_)|offset>=s+n){map.next();}
            let wanted=map.peek().filter(|&&(s,_,_)|offset>=*s).map_or(0,|r|r.2);
            if wanted!=byte{return Ok(false)}
        }
    }
    Ok(true)
}
struct Overlay<'a,D>{
    base:&'a mut D,home:u64,home_bytes:&'a[ u8;512],journal:u64,journal_bytes:&'a[u8;512],
}
impl<D:Device> Device for Overlay<'_,D>{
    fn len(&self)->u64{self.base.len()}
    fn read_exact(&mut self,offset:u64,out:&mut[u8])->Result<(),Error>{
        self.base.read_exact(offset,out)?;
        let end=offset.checked_add(out.len() as u64).ok_or(Error::Corrupt)?;
        for (at,bytes) in [(self.home,self.home_bytes),(self.journal,self.journal_bytes)]{
            let from=offset.max(at);let to=end.min(at+512);
            if from<to{
                out[(from-offset) as usize..(to-offset) as usize]
                    .copy_from_slice(&bytes[(from-at) as usize..(to-at) as usize]);
            }
        }
        Ok(())
    }
}

pub fn replay_disposable(io:&mut impl Durable)->Result<ResultState,Error>{
    if compare(io,REFS[2])?{
        let plan=journal::inspect(io).map_err(from_inspect)?;
        if plan.disk_clean_flag||plan.transactions!=0||!plan.steps().is_empty(){return Err(Error::Corrupt)}
        return Ok(ResultState::AlreadyCheckpointed)
    }
    if !compare(io,REFS[0])?&&!compare(io,REFS[1])?{return Err(Error::Unsupported)}
    let p=journal::inspect(io).map_err(from_inspect)?;
    if p.disk_clean_flag||p.transactions!=1||p.lists!=1||p.steps().len()!=1{return Err(Error::Unsupported)}
    let step=p.steps()[0];
    let log_at=p.ring_floor.checked_sub(512).ok_or(Error::Corrupt)?;
    if step.len!=512||step.destination%512!=0||step.source+512>p.ring_end||log_at%512!=0{
        return Err(Error::Unsupported)
    }
    let mut sector=[0;512];
    io.read_exact(step.source,&mut sector)?;
    let mut next=[0;512];
    io.read_exact(log_at,&mut next)?;
    if &next[..4]!=b"JNLx"||next[8..16]==next[16..24]{return Err(Error::Unsupported)}
    next.copy_within(16..24,8); // checkpoint after the complete transaction only
    let sum=journal::checksum(&next[..44],36);
    next[36..40].copy_from_slice(&sum.to_be_bytes());
    // Entire prospective visible disk is checked against a reference produced
    // independently. The overlay has a read API only and is dropped before I/O.
    {
        let mut view=Overlay{base:&mut *io,home:step.destination,home_bytes:&sector,
            journal:log_at,journal_bytes:&next};
        if !compare(&mut view,REFS[2])?{return Err(Error::Corrupt)}
        let done=journal::inspect(&mut view).map_err(from_inspect)?;
        if done.disk_clean_flag||done.transactions!=0||!done.steps().is_empty(){return Err(Error::Corrupt)}
    }
    // Re-applying the same enrolled home block is safe after a prior
    // home-only crash. Do not checkpoint until the home FLUSH has completed.
    io.put_sector(step.destination/512,&sector)?;
    io.flush_stable()?;
    io.put_sector(log_at/512,&next)?;
    io.flush_stable()?;
    Ok(ResultState::Checkpointed)
}
