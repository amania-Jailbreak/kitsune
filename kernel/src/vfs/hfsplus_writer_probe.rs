//! Opt-in QEMU smoke test; only the byte-exact enrolled fixture can be changed.
use super::{hfsplus::{Device,Error,NODE_SCRATCH},hfsplus_probe::Reader,hfsplus_writer::{self,WriteDevice}};
use crate::drivers::virtio_blk::Disk;
static mut SCRATCH:[u8;NODE_SCRATCH]=[0;NODE_SCRATCH];
impl WriteDevice for Reader<'_>{
    fn write_sector(&mut self,sector:u64,buf:&[u8;512])->Result<(),Error>{
        self.0.write_sector_test(sector,buf).map_err(|_|Error::Io)
    }
    fn flush(&mut self)->Result<(),Error>{self.0.flush_test().map_err(|_|Error::Io)}
}
pub(crate) fn run(disk:&mut Disk)->bool{
    let mut d=Reader(disk);
    let mut b=[0;512];
    if d.read_exact(0,&mut b).is_err()||!b.starts_with(hfsplus_writer::MARKER){return false}
    let result=if d.0.can_flush_writes(){
        let scratch=unsafe{&mut *core::ptr::addr_of_mut!(SCRATCH)};
        #[cfg(feature="experimental-hfsplus-alloc-test")]
        {
            let denied=hfsplus_writer::enrolled_first_block(&mut d,scratch,17,&[0;513]);
            crate::println!("[hfs-writer] ALLOC-BOUND: {}",if denied==Err(Error::Unsupported){"PASS"}else{"FAIL"});
            if denied!=Err(Error::Unsupported){Err(Error::Corrupt)}
            else{
                let r=hfsplus_writer::enrolled_first_block(&mut d,scratch,17,b"Kitsune HFS+ block persisted");
                if let Ok(b)=r{crate::println!("[hfs-writer] ALLOC-COMMIT: PASS block={}",b);}
                r.map(|_|())
            }
        }
        #[cfg(all(feature="experimental-hfsplus-unlink-test",not(feature="experimental-hfsplus-alloc-test")))]
        {
            let res=hfsplus_writer::enrolled_empty_edit(&mut d,scratch,2,b"empty.txt",super::hfsplus::Edit::Unlink);
            if res==Ok(17){crate::println!("[hfs-writer] EMPTY-UNLINK: PASS");}
            res.map(|_|())
        }
        #[cfg(all(feature="experimental-hfsplus-create-test",not(any(feature="experimental-hfsplus-unlink-test",feature="experimental-hfsplus-alloc-test"))))]
        {
            let res=hfsplus_writer::enrolled_empty_edit(&mut d,scratch,2,b"empty.txt",super::hfsplus::Edit::Create);
            if res==Ok(17){crate::println!("[hfs-writer] EMPTY-CREATE: PASS");}
            res.map(|_|())
        }
        #[cfg(all(feature="experimental-hfsplus-rename-test",not(any(feature="experimental-hfsplus-create-test",feature="experimental-hfsplus-unlink-test",feature="experimental-hfsplus-alloc-test"))))]
        {
            let denied=hfsplus_writer::enrolled_rename(&mut d,scratch,16,b"unbounded-longer-name.txt");
            crate::println!("[hfs-writer] RENAME-BOUND: {}",if denied==Err(Error::Unsupported){"PASS"}else{"FAIL"});
            if denied==Err(Error::Unsupported){hfsplus_writer::enrolled_rename(&mut d,scratch,16,b"renamed0.txt")}
            else{Err(Error::Corrupt)}
        }
        #[cfg(all(feature="experimental-hfsplus-truncate-test",not(any(feature="experimental-hfsplus-rename-test",feature="experimental-hfsplus-create-test",feature="experimental-hfsplus-unlink-test",feature="experimental-hfsplus-alloc-test"))))]
        {
            let denied=hfsplus_writer::enrolled_resize(&mut d,scratch,16,1025);
            crate::println!("[hfs-writer] RESIZE-BOUND: {}",if denied==Err(Error::Unsupported){"PASS"}else{"FAIL"});
            if denied==Err(Error::Unsupported){hfsplus_writer::enrolled_resize(&mut d,scratch,16,510)}
            else{Err(Error::Corrupt)}
        }
        #[cfg(not(any(feature="experimental-hfsplus-truncate-test",feature="experimental-hfsplus-rename-test",feature="experimental-hfsplus-create-test",feature="experimental-hfsplus-unlink-test",feature="experimental-hfsplus-alloc-test")))]
        hfsplus_writer::fixture_overwrite(&mut d,scratch)
    }else{Err(Error::Unsupported)};
    match result{
        Ok(())=>crate::println!("[hfs-writer] COMMIT PASS (actual virtio write and FLUSH)"),
        Err(e)=>crate::println!("[hfs-writer] REFUSED {:?}",e),
    }
    true
}
