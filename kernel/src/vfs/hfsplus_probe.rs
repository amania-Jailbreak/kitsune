//! Read-only boot-time demonstration, not a VFS mount.
//! SPDX-License-Identifier: MIT OR Apache-2.0
use super::hfsplus::{Device,Error};
#[cfg(not(feature = "experimental-hfsplus-root"))]
use super::hfsplus::{Volume,NODE_SCRATCH};
use crate::drivers::virtio_blk::{Disk,SECTOR};

// Boot CPU owns this exclusively; do not put the node buffer on the stack.
#[cfg(not(feature = "experimental-hfsplus-root"))]
static mut SCRATCH:[u8; NODE_SCRATCH]=[0;NODE_SCRATCH];
pub(super) struct Reader<'a>(pub(super) &'a mut Disk);
impl Device for Reader<'_>{
    fn len(&self)->u64 { self.0.capacity().saturating_mul(SECTOR as u64) }
    fn read_exact(&mut self, mut pos:u64, mut dst:&mut [u8])->Result<(),Error>{
        if pos.checked_add(dst.len() as u64).filter(|n|*n<=self.len()).is_none(){return Err(Error::Io)}
        let mut buf=[0;SECTOR];
        while !dst.is_empty(){
            let from=(pos%SECTOR as u64) as usize;
            let size=(SECTOR-from).min(dst.len());
            self.0.read_sector(pos/SECTOR as u64,&mut buf).map_err(|_|Error::Io)?;
            dst[..size].copy_from_slice(&buf[from..from+size]);
            dst=&mut dst[size..];
            pos+=size as u64;
        }
        Ok(())
    }
}
#[cfg(not(feature = "experimental-hfsplus-root"))]
pub(crate) fn probe_hfsplus(disk:&mut Disk)->bool{
    let mut hdr=[0;SECTOR];
    if disk.capacity()<3 || disk.read_sector(2,&mut hdr).is_err() || &hdr[..2]!=b"H+" {return false}
    let mut d=Reader(disk);
    let result=(|| {
        let v=Volume::open(&mut d)?;
        let scratch=unsafe {&mut *core::ptr::addr_of_mut!(SCRATCH)};
        let mut files=0usize;
        let mut selected=None;
        v.entries(&mut d,scratch,2,|e|{
            files+=1;
            // Known original test file; do not read arbitrary root file content.
            if !e.is_directory && e.name_utf16be==[0x72,0xd0] && e.parent==2 {
                selected=Some(e.id);
            }
        })?;
        crate::println!("[hfsplus] HFS-1: PASS root catalog entries={}",files);
        if let Some(id)=selected{
            let mut out=[0;5];
            let n=v.read_file(&mut d,scratch,id,510,&mut out)?;
            let ok=n==out.len() && &out==b"KKTSU";
            crate::println!("[hfsplus] HFS-2: {} deterministic fragmented read",if ok {"PASS"} else {"FAIL"});
        }
        Ok::<_,Error>(())
    })();
    if let Err(e)=result {crate::println!("[hfsplus] read-only probe: REJECTED {:?}",e);}
    true
}
