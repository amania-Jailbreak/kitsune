//! Audit only, never install a root or run a writer on a journaled volume.
use super::{hfsplus::journal,hfsplus_probe::Reader};
use crate::drivers::virtio_blk::Disk;
pub(crate) fn run(d:&mut Disk)->bool{
    let mut h=[0;512];
    if d.read_sector(2,&mut h).is_err()||&h[..2]!=b"H+"
        || u32::from_be_bytes(h[4..8].try_into().unwrap())&(1<<13)==0{return false}
    match journal::inspect(&mut Reader(d)){
        Ok(plan)=>crate::println!("[hfs-journal-audit] VALID-PLAN lists={} tx={} proposed={} dirty={}; no writes, mount refused",
            plan.lists,plan.transactions,plan.steps().len(),!plan.disk_clean_flag),
        Err(e)=>crate::println!("[hfs-journal-audit] REFUSED {:?}; no writes, mount refused",e),
    }
    true
}
