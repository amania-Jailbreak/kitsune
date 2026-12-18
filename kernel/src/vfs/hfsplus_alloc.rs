//! Single-sector bitmap, one fresh block, complete ownership enumeration.
//! Format source: Apple TN1150, allocation file and fork descriptors.
use super::{u32b,Device,Error,Fork,Volume,NODE_SCRATCH};
const MAX_BLOCKS:u32=512*8;

pub struct AllocationPlan{
    pub block:u32,
    pub bitmap:u64,
    pub fork:u64,
    pub free_before:u32,
}

fn mask(block:u32)->(usize,u8){((block/8) as usize,0x80>>(block%8))}
fn claim(bitmap:&mut[u8;512],block:u32)->Result<(),Error>{
    if block>=MAX_BLOCKS{return Err(Error::Unsupported)}
    let (i,m)=mask(block);
    if bitmap[i]&m!=0{return Err(Error::Corrupt)}
    bitmap[i]|=m;
    Ok(())
}
fn fork_claim(owners:&mut[u8;512],f:&Fork)->Result<(),Error>{
    if f.inline!=f.blocks{return Err(Error::Unsupported)}
    for e in f.extents{
        for b in e.start..e.start+e.count{claim(owners,b)?;}
    }
    Ok(())
}
impl Volume{
    pub fn plan_first_block(&self,dev:&mut impl Device,scratch:&mut[u8;NODE_SCRATCH],id:u32)
                            ->Result<AllocationPlan,Error>{
        if self.geo.bs!=512||self.geo.blocks>MAX_BLOCKS||self.geo.blocks<8{
            return Err(Error::Unsupported)
        }
        let (f,_,eof,_)=self.writable_file(dev,scratch,id)?;
        if f.size!=0||f.blocks!=0{return Err(Error::Unsupported)}
        let mut h=[0;512];
        dev.read_exact(1024,&mut h)?;
        // Spared/unmapped blocks and special extents need a different policy.
        if u32b(&h,4)?&(1<<9)!=0{return Err(Error::Unsupported)}
        let mut ownership=[0u8;512];
        for b in (0..3).chain(self.geo.blocks-2..self.geo.blocks){claim(&mut ownership,b)?;}
        for f in &self.system{fork_claim(&mut ownership,f)?;}
        self.scan(dev,scratch,|_,e|{
            if e.special{return Err(Error::Unsupported)}
            if let (Some(d),Some(r))=(e.fork,e.resource){
                fork_claim(&mut ownership,&d)?;
                fork_claim(&mut ownership,&r)?;
            }
            Ok(())
        })?;
        let alloc_bytes=u64::from(self.geo.blocks).div_ceil(8);
        let bitmap=self.geo.physical_span(&self.allocation,0,alloc_bytes)?;
        if bitmap%512!=0{return Err(Error::Unsupported)}
        let mut on_disk=[0;512];
        dev.read_exact(bitmap,&mut on_disk)?;
        let mut free=0u32;
        let mut first=None;
        for b in 0..self.geo.blocks{
            let (i,m)=mask(b);
            match (ownership[i]&m!=0,on_disk[i]&m!=0){
                (true,true)=>(),
                (false,false)=>{free+=1;if first.is_none(){first=Some(b);}},
                _=>return Err(Error::Corrupt),
            }
        }
        if free!=u32b(&h,48)?{return Err(Error::Corrupt)}
        let block=first.ok_or(Error::Unsupported)?;
        let fork=self.geo.physical_span(&self.catalog,eof,80)?;
        if fork%512>432{return Err(Error::Unsupported)}
        Ok(AllocationPlan{block,bitmap,fork,free_before:free})
    }
}
