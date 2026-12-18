//! An ordered, test-fixture-only HFS+ overwrite. Not a filesystem writer API.
use super::hfsplus::{Device,Error,Volume,NODE_SCRATCH};

pub const MARKER:&[u8]=b"KITSUNE-HFS+-DISPOSABLE-WRITER-v1";
const REF_RUNS:&[(usize,usize,u8)]=include!("hfsplus_writer_reference.rs");
const BYTES:u64=65536;
const HEADER:u64=2;
const CLEAN:u32=1<<8;
pub trait WriteDevice:Device{
    fn write_sector(&mut self, sector:u64, buf:&[u8;512])->Result<(),Error>;
    fn flush(&mut self)->Result<(),Error>;
}

pub fn fixture_overwrite(dev:&mut impl WriteDevice, scratch:&mut [u8;NODE_SCRATCH])->Result<(),Error>{
    enrolled_overwrite(dev,scratch,16,512,b"FOX",Some(0o600))
}
pub fn enrolled_overwrite(dev:&mut impl WriteDevice,scratch:&mut[u8;NODE_SCRATCH],
                          cnid:u32,offset:u64,bytes:&[u8],mode:Option<u16>)->Result<(),Error>{
    overwrite_with_tag(dev,scratch,cnid,offset,bytes,mode,b"KtE1")
}
#[cfg(feature="experimental-hfsplus-vfs-write-test")]
pub(super) fn enrolled_vfs_overwrite(dev:&mut impl WriteDevice,scratch:&mut[u8;NODE_SCRATCH],
                                     cnid:u32,offset:u64,bytes:&[u8])->Result<(),Error>{
    overwrite_with_tag(dev,scratch,cnid,offset,bytes,None,b"KtV1")
}
fn overwrite_with_tag(dev:&mut impl WriteDevice,scratch:&mut[u8;NODE_SCRATCH],cnid:u32,offset:u64,
                      bytes:&[u8],mode:Option<u16>,tag:&[u8;4])->Result<(),Error>{
    check_enrollment(dev)?;
    let mut sector=[0;512];
    let v=Volume::open(dev)?;
    let plan=v.plan_overwrite(dev,scratch,cnid,offset,bytes.len(),mode)?;
    let mut header=[0;512];
    dev.read_exact(HEADER*512,&mut header)?;
    let data_lba=plan.physical/512;
    let in_sector=(plan.physical%512) as usize;
    dev.read_exact(data_lba*512,&mut sector)?;
    sector[in_sector..in_sector+bytes.len()].copy_from_slice(bytes);
    let mut c=[0;512];
    let metadata_lba=if let Some((physical,new_mode))=plan.metadata{
        let lba=physical/512;
        dev.read_exact(lba*512,&mut c)?;
        let p=(physical%512) as usize;
        c[p..p+2].copy_from_slice(&new_mode.to_be_bytes());
        Some(lba)
    }else{None};
    let attr=u32::from_be_bytes(header[4..8].try_into().unwrap());
    let writes=u32::from_be_bytes(header[68..72].try_into().unwrap()).checked_add(1).ok_or(Error::Corrupt)?;
    // Stable dirty primary precedes all data writes. The alternate header is
    // unchanged because no special file's size or location changes (TN1150).
    header[4..8].copy_from_slice(&(attr&!CLEAN).to_be_bytes());
    dev.write_sector(HEADER,&header)?;
    dev.flush()?;
    dev.write_sector(data_lba,&sector)?;
    dev.flush()?;
    if let Some(lba)=metadata_lba{dev.write_sector(lba,&c)?;}
    dev.flush()?;
    // Update only the primary header's clean marker, creator and write count.
    header[4..8].copy_from_slice(&attr.to_be_bytes());
    header[8..12].copy_from_slice(tag);
    header[68..72].copy_from_slice(&writes.to_be_bytes());
    dev.write_sector(HEADER,&header)?;
    dev.flush()?;
    Ok(())
}


pub(super) fn check_enrollment(dev:&mut impl WriteDevice)->Result<(),Error>{
    check_reference(dev,REF_RUNS)
}
fn check_reference(dev:&mut impl WriteDevice,reference:&[(usize,usize,u8)])->Result<(),Error>{
    if dev.len()!=BYTES{return Err(Error::Unsupported)}
    let mut sector=[0;512];
    let mut runs=reference.iter().peekable();
    for p in 0..BYTES/512 {
        dev.read_exact(p*512,&mut sector)?;
        if p==0 && !sector.starts_with(MARKER){return Err(Error::Unsupported)}
        for (i,b) in sector.into_iter().enumerate(){
            let pos=p as usize*512+i;
            while runs.peek().is_some_and(|&&(start,len,_)|pos>=start+len){runs.next();}
            let expected=runs.peek().filter(|&&(start,_,_)|pos>=*start).map_or(0,|r|r.2);
            if b!=expected{return Err(Error::Unsupported)}
        }
    }
    Ok(())
}

#[cfg(any(test,feature="experimental-hfsplus-truncate-test"))]
pub fn enrolled_resize(dev:&mut impl WriteDevice,scratch:&mut[u8;NODE_SCRATCH],
                       cnid:u32,new:u64)->Result<(),Error>{
    check_enrollment(dev)?;
    let v=Volume::open(dev)?;
    let plan=v.plan_resize(dev,scratch,cnid,new)?;
    let mut h=[0;512];
    dev.read_exact(HEADER*512,&mut h)?;
    let attr=u32::from_be_bytes(h[4..8].try_into().unwrap());
    let writes=u32::from_be_bytes(h[68..72].try_into().unwrap()).checked_add(1).ok_or(Error::Corrupt)?;
    let mut catalog=[0;512];
    let eof_lba=plan.eof/512;
    let eof_offset=(plan.eof%512) as usize;
    dev.read_exact(eof_lba*512,&mut catalog)?;
    if catalog[eof_offset..eof_offset+8]!=plan.old.to_be_bytes(){return Err(Error::Corrupt)}
    catalog[eof_offset..eof_offset+8].copy_from_slice(&new.to_be_bytes());
    // Complete the plan and read all affected sectors before publishing dirty.
    let mut images=[[0;512];8];
    for (r,buf) in plan.runs[..plan.count].iter().zip(images.iter_mut()){
        dev.read_exact((r.physical/512)*512,buf)?;
        let p=(r.physical%512) as usize;
        buf[p..p+r.len].fill(0);
    }
    h[4..8].copy_from_slice(&(attr&!CLEAN).to_be_bytes());
    dev.write_sector(HEADER,&h)?;
    dev.flush()?;
    for (r,buf) in plan.runs[..plan.count].iter().zip(images.iter()){
        dev.write_sector(r.physical/512,buf)?;
    }
    dev.flush()?;
    dev.write_sector(eof_lba,&catalog)?;
    dev.flush()?;
    h[4..8].copy_from_slice(&attr.to_be_bytes());
    h[8..12].copy_from_slice(b"KtE2");
    h[68..72].copy_from_slice(&writes.to_be_bytes());
    dev.write_sector(HEADER,&h)?;
    dev.flush()?;
    Ok(())
}

#[cfg(any(test,feature="experimental-hfsplus-rename-test"))]
pub fn enrolled_rename(dev:&mut impl WriteDevice,scratch:&mut[u8;NODE_SCRATCH],
                       cnid:u32,name:&[u8])->Result<(),Error>{
    check_enrollment(dev)?;
    let v=Volume::open(dev)?;
    let plan=v.plan_rename(dev,scratch,cnid,name)?;
    let mut h=[0;512];
    dev.read_exact(HEADER*512,&mut h)?;
    let attr=u32::from_be_bytes(h[4..8].try_into().unwrap());
    let writes=u32::from_be_bytes(h[68..72].try_into().unwrap()).checked_add(1).ok_or(Error::Corrupt)?;
    let key_sector=plan.key/512;
    let thread_sector=plan.back/512;
    let mut k=[0;512];
    let mut t=[0;512];
    dev.read_exact(key_sector*512,&mut k)?;
    if key_sector!=thread_sector{dev.read_exact(thread_sector*512,&mut t)?;}
    fn encode(buf:&mut[u8;512],start:u64,name:&[u8]){
        let p=(start%512) as usize;
        for (pair,&b) in buf[p..p+2*name.len()].chunks_exact_mut(2).zip(name){pair[0]=0;pair[1]=b;}
    }
    encode(&mut k,plan.key,name);
    if key_sector==thread_sector{encode(&mut k,plan.back,name);}
    else{encode(&mut t,plan.back,name);}
    h[4..8].copy_from_slice(&(attr&!CLEAN).to_be_bytes());
    dev.write_sector(HEADER,&h)?;
    dev.flush()?;
    dev.write_sector(key_sector,&k)?;
    if key_sector!=thread_sector{dev.write_sector(thread_sector,&t)?;}
    dev.flush()?;
    h[4..8].copy_from_slice(&attr.to_be_bytes());
    h[8..12].copy_from_slice(b"KtE3");
    h[68..72].copy_from_slice(&writes.to_be_bytes());
    dev.write_sector(HEADER,&h)?;
    dev.flush()?;
    Ok(())
}

#[cfg(any(test,feature="experimental-hfsplus-create-test",feature="experimental-hfsplus-unlink-test"))]
pub fn enrolled_empty_edit(dev:&mut impl WriteDevice,scratch:&mut[u8;NODE_SCRATCH],
                           parent:u32,name:&[u8],edit:super::hfsplus::Edit)->Result<u32,Error>{
    use super::hfsplus::{Edit,EDIT_NODE};
    const CREATED:&[(usize,usize,u8)]=include!("hfsplus_writer_created_reference.rs");
    let create=matches!(edit,Edit::Create);
    check_reference(dev,if create{REF_RUNS}else{CREATED})?;
    let v=Volume::open(dev)?;
    let mut changed=[0;EDIT_NODE];
    let plan=v.edit_empty_leaf(dev,scratch,&mut changed,parent,name,edit)?;
    // This test only has authority over the specific empty node in the trial.
    if parent!=2||plan.id!=17||name!=b"empty.txt"{return Err(Error::Unsupported)}
    let mut h=[0;512];dev.read_exact(1024,&mut h)?;
    let attr=u32::from_be_bytes(h[4..8].try_into().unwrap());
    let writes=u32::from_be_bytes(h[68..72].try_into().unwrap()).checked_add(1).ok_or(Error::Corrupt)?;
    let tree=plan.tree_records/512;
    let mut t=[0;512];dev.read_exact(tree*512,&mut t)?;
    let p=(plan.tree_records%512) as usize;
    t[p..p+4].copy_from_slice(&plan.new_records.to_be_bytes());
    let first=plan.leaf/512;
    let mut dirty_sectors=0u8;
    let mut old=[0;512];
    for i in 0..8{
        dev.read_exact((first+i as u64)*512,&mut old)?;
        if old!=changed[i*512..(i+1)*512]{dirty_sectors|=1<<i;}
    }
    h[4..8].copy_from_slice(&(attr&!CLEAN).to_be_bytes());
    dev.write_sector(HEADER,&h)?;dev.flush()?;
    for i in 0..8{
        if dirty_sectors&(1<<i)!=0{
            let sector=changed[i*512..(i+1)*512].try_into().unwrap();
            dev.write_sector(first+i as u64,sector)?;
        }
    }
    dev.write_sector(tree,&t)?;
    dev.flush()?;
    h[4..8].copy_from_slice(&attr.to_be_bytes());
    h[8..12].copy_from_slice(if create{b"KtE4"}else{b"KtE5"});
    h[32..36].copy_from_slice(&plan.files.to_be_bytes());
    h[64..68].copy_from_slice(&plan.next_id.to_be_bytes());
    h[68..72].copy_from_slice(&writes.to_be_bytes());
    dev.write_sector(HEADER,&h)?;dev.flush()?;
    Ok(plan.id)
}

#[cfg(any(test,feature="experimental-hfsplus-alloc-test"))]
pub fn enrolled_first_block(dev:&mut impl WriteDevice,scratch:&mut[u8;NODE_SCRATCH],
                            id:u32,payload:&[u8])->Result<u32,Error>{
    if id!=17||payload.is_empty()||payload.len()>512{return Err(Error::Unsupported)}
    const CREATED:&[(usize,usize,u8)]=include!("hfsplus_writer_created_reference.rs");
    check_reference(dev,CREATED)?;
    let v=Volume::open(dev)?;
    let plan=v.plan_first_block(dev,scratch,id)?;
    let mut h=[0;512];dev.read_exact(1024,&mut h)?;
    let attr=u32::from_be_bytes(h[4..8].try_into().unwrap());
    let writes=u32::from_be_bytes(h[68..72].try_into().unwrap()).checked_add(1).ok_or(Error::Corrupt)?;
    let free=plan.free_before.checked_sub(1).ok_or(Error::Corrupt)?;
    let mut diskmap=[0;512];dev.read_exact(plan.bitmap,&mut diskmap)?;
    let bit=0x80>>(plan.block%8);
    let i=(plan.block/8) as usize;
    if diskmap[i]&bit!=0{return Err(Error::Corrupt)}
    diskmap[i]|=bit;
    let mut catalog=[0;512];
    let lba=plan.fork/512;
    dev.read_exact(lba*512,&mut catalog)?;
    let f=(plan.fork%512) as usize;
    if catalog[f..f+80].iter().any(|&x|x!=0){return Err(Error::Unsupported)}
    catalog[f..f+8].copy_from_slice(&(payload.len() as u64).to_be_bytes());
    catalog[f+12..f+16].copy_from_slice(&1u32.to_be_bytes());
    catalog[f+16..f+20].copy_from_slice(&plan.block.to_be_bytes());
    catalog[f+20..f+24].copy_from_slice(&1u32.to_be_bytes());
    let mut data=[0;512];
    data[..payload.len()].copy_from_slice(payload);
    // Prepare every byte before marking dirty; never publish an unallocated
    // extent or expose old bytes where the fixture supplies no new payload.
    h[4..8].copy_from_slice(&(attr&!CLEAN).to_be_bytes());
    dev.write_sector(HEADER,&h)?;dev.flush()?;
    dev.write_sector(u64::from(plan.block),&data)?;dev.flush()?;
    dev.write_sector(plan.bitmap/512,&diskmap)?;dev.flush()?;
    dev.write_sector(lba,&catalog)?;dev.flush()?;
    h[4..8].copy_from_slice(&attr.to_be_bytes());
    h[8..12].copy_from_slice(b"KtE6");
    h[48..52].copy_from_slice(&free.to_be_bytes());
    h[52..56].copy_from_slice(&plan.block.to_be_bytes());
    h[68..72].copy_from_slice(&writes.to_be_bytes());
    dev.write_sector(HEADER,&h)?;dev.flush()?;
    Ok(plan.block)
}
