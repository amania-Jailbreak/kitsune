//! QEMU-only disposable replay enrollment; a successful replay is not a mount.
use super::{hfsplus::{Error,journal_replay::{self,Durable,ResultState}},hfsplus_probe::Reader};
use crate::drivers::virtio_blk::Disk;
impl Durable for Reader<'_>{
    fn put_sector(&mut self,lba:u64,bytes:&[u8;512])->Result<(),Error>{
        self.0.write_sector_test(lba,bytes).map_err(|_|Error::Io)
    }
    fn flush_stable(&mut self)->Result<(),Error>{
        self.0.flush_test().map_err(|_|Error::Io)
    }
}

pub(crate) fn run(d:&mut Disk)->bool{
    let mut h=[0;512];
    if d.read_sector(2,&mut h).is_err()|| &h[..2]!=b"H+" ||
       u32::from_be_bytes(h[4..8].try_into().unwrap())&(1<<13)==0{return false}
    let outcome=if d.can_flush_writes(){journal_replay::replay_disposable(&mut Reader(d))}
        else{Err(Error::Unsupported)};
    match outcome {
        Ok(ResultState::Checkpointed)=>crate::println!("[hfs-journal-replay] CHECKPOINT PASS; mount refused"),
        Ok(ResultState::AlreadyCheckpointed)=>crate::println!("[hfs-journal-replay] ALREADY-CHECKPOINTED; no writes, mount refused"),
        Err(e)=>crate::println!("[hfs-journal-replay] REFUSED {:?}; mount refused",e),
    }
    true
}
