//! Opt-in VFS root for immutable, small, ASCII-only fixture media.
use super::{hfsplus::{Error,Volume,NODE_SCRATCH},hfsplus_probe::Reader,tree::{self,Entry,Found,Kind,Loc,Name,Obj},spec};
use crate::{abi::errno,drivers::virtio_blk::Disk};

const MAX:usize=64;
#[derive(Clone, Copy)]
struct Node { id:u32, parent:u32, size:u64, mode:u16, name:Name, dir:bool }
const ZERO:Node=Node{id:0,parent:0,size:0,mode:0,name:Name::new(),dir:false};
static mut NODES:[Node;MAX]=[ZERO;MAX];
static mut ROOT_STATE:Option<(Volume,Disk)>=None;
static mut SCRATCH:[u8;NODE_SCRATCH]=[0;NODE_SCRATCH];

#[cfg(feature="experimental-hfsplus-vfs-write-test")]
#[derive(Clone,Copy,PartialEq,Eq)]
enum WritePhase { Disabled, Ready, Spent, Poison }
#[cfg(feature="experimental-hfsplus-vfs-write-test")]
static mut PHASE:WritePhase=WritePhase::Disabled;
#[cfg(feature="experimental-hfsplus-vfs-write-test")]
fn phase()->WritePhase{unsafe{*core::ptr::addr_of!(PHASE)}}
#[cfg(feature="experimental-hfsplus-vfs-write-test")]
fn phase_set(p:WritePhase){unsafe{*core::ptr::addr_of_mut!(PHASE)=p}}
#[cfg(feature="experimental-hfsplus-vfs-write-test")]
pub fn can_write(id:u32)->bool{
    id==16&&phase()==WritePhase::Ready&&node(id).is_some_and(|n|!n.dir&&n.mode&0o200!=0)
}
#[cfg(feature="experimental-hfsplus-vfs-write-test")]
pub fn write(id:u32,pos:u64,data:&[u8])->Result<usize,i32>{
    if phase()==WritePhase::Poison{return Err(errno::EIO)}
    if !can_write(id){return Err(errno::EROFS)}
    if data.is_empty(){return Ok(0)}
    let (v,d)=unsafe{(&mut *core::ptr::addr_of_mut!(ROOT_STATE)).as_mut()}.ok_or(errno::EIO)?;
    let scratch=unsafe{&mut *core::ptr::addr_of_mut!(SCRATCH)};
    let mut dev=Reader(d);
    match v.plan_overwrite(&mut dev,scratch,id,pos,data.len(),None){
        Ok(_)=>(),
        Err(Error::Unsupported)=>return Err(errno::EINVAL),
        Err(_)=>{phase_set(WritePhase::Poison);return Err(errno::EIO)}
    }
    // The only disk handle remains owned by the root for both reads and writes.
    // No additional writer may enter once an I/O transaction has started.
    phase_set(WritePhase::Poison);
    match super::hfsplus_writer::enrolled_vfs_overwrite(&mut dev,scratch,id,pos,data){
        Ok(())=>{phase_set(WritePhase::Spent);Ok(data.len())}
        Err(_)=>Err(errno::EIO)
    }
}

// Only the masked boot CPU touches this state. No immutable reference to
// ROOT_STATE is retained across transport calls.
pub fn mounted()->bool{unsafe {(*core::ptr::addr_of!(ROOT_STATE)).is_some()}}
fn nodes()->&'static [Node;MAX]{unsafe{&*core::ptr::addr_of!(NODES)}}
fn node(id:u32)->Option<Node>{nodes().iter().copied().find(|x|x.id==id && id!=0)}
pub fn kind(id:u32)->Kind{if node(id).is_some_and(|x|x.dir){Kind::Dir}else{Kind::File}}
pub fn parent(id:u32)->u32{if id==2{2}else{node(id).map_or(2,|x|x.parent)}}
pub fn permissions(id:u32)->u16{node(id).map_or(0,|x|x.mode & 0o7777)}
pub fn size(id:u32)->u64{node(id).map_or(0,|x|x.size)}
pub fn lookup(id:u32, name:&[u8])->Found{
    nodes().iter().find(|x|x.id!=0&&x.parent==id&&x.name.as_bytes().eq_ignore_ascii_case(name))
        .map_or(Found::Missing,|x|Found::Obj(Obj::at(Loc::Hfs(x.id))))
}
pub fn entry(id:u32,want:usize)->Option<Entry>{
    let x=nodes().iter().filter(|x|x.id!=0&&x.parent==id).nth(want)?;
    Some(Entry{name:x.name,obj:Obj::at(Loc::Hfs(x.id)),ino:u64::from(x.id)})
}
pub fn read(id:u32,off:u64,out:&mut [u8])->Result<usize,i32>{
    #[cfg(feature="experimental-hfsplus-vfs-write-test")]
    if phase()==WritePhase::Poison{return Err(errno::EIO)}
    let (v,d)=unsafe{(&mut *core::ptr::addr_of_mut!(ROOT_STATE)).as_mut()}.ok_or(errno::EIO)?;
    let scratch=unsafe{&mut *core::ptr::addr_of_mut!(SCRATCH)};
    v.read_file(&mut Reader(d),scratch,id,off,out).map_err(|e|match e{
        Error::Unsupported=>errno::ENOTSUP,_=>errno::EIO,
    })
}
pub fn path(mut id:u32,out:&mut [u8;spec::PATH_MAX])->Option<usize>{
    let mut chain=[0u32;MAX];
    let mut n=0;
    while id!=2{
        *chain.get_mut(n)?=id;n+=1;id=node(id)?.parent;
    }
    let mut len=0;
    for i in (0..n).rev(){
        let x=node(chain[i])?;
        if len+1+x.name.len()>=out.len(){return None}
        out[len]=b'/';len+=1;
        out[len..len+x.name.len()].copy_from_slice(x.name.as_bytes());len+=x.name.len();
    }
    if len==0{out[0]=b'/';len=1}
    Some(len)
}

fn prepare(disk:&mut Disk, allow_write:bool)->Result<Volume,Error>{
    if !disk.is_read_only()&&!allow_write{return Err(Error::Unsupported)}
    let mut d=Reader(disk);
    let v=Volume::open(&mut d)?;
    let scratch=unsafe{&mut *core::ptr::addr_of_mut!(SCRATCH)};
    let table=unsafe{&mut *core::ptr::addr_of_mut!(NODES)};
    let mut used=0;
    v.all_entries(&mut d,scratch,|e|{
        if e.special || e.size>i64::MAX as u64 || (!e.is_directory && e.mode & 0xf000!=0x8000) {
            return Err(Error::Unsupported)
        }
        let mut name=Name::new();
        for unit in e.name_utf16be.chunks_exact(2) {
            // For this first mount, do not pretend ASCII folding implements HFS+ Unicode.
            if unit[0]!=0 || !(unit[1].is_ascii_alphanumeric()||b"._-".contains(&unit[1])) || !name.push(unit[1]){
                return Err(Error::Unsupported)
            }
        }
        if matches!(name.as_bytes(),b"." | b"..") {return Err(Error::Corrupt)}
        if table[..used].iter().any(|x|x.id==e.id ||(x.parent==e.parent&&x.name.as_bytes().eq_ignore_ascii_case(name.as_bytes()))){
            return Err(Error::Corrupt)
        }
        *table.get_mut(used).ok_or(Error::Unsupported)?=Node{id:e.id,parent:e.parent,size:e.size,mode:e.mode,name,dir:e.is_directory};
        used+=1;
        Ok(())
    })?;
    for x in &table[..used]{
        let mut p=x.id;
        let mut depth=0;
        while p!=2{
            if depth>=used{return Err(Error::Corrupt)}
            let parent=table[..used].iter().find(|n|n.id==p).ok_or(Error::Corrupt)?.parent;
            if !table[..used].iter().any(|n|n.id==parent&&n.dir){return Err(Error::Corrupt)}
            depth+=1;p=parent;
        }
        if !x.dir { v.read_file(&mut d,scratch,x.id,0,&mut [])?; }
    }
    Ok(v)
}

pub fn mount_at_boot(mut disk:Disk){
    let mut sector0=[0;512];
    let writer_image=disk.read_sector(0,&mut sector0).is_ok()
        && sector0.starts_with(b"KITSUNE-HFS+-DISPOSABLE-WRITER-v1");
    let mut volume_header=[0;512];
    let empty_edit=writer_image&&disk.read_sector(2,&mut volume_header).is_ok()
        && matches!(&volume_header[8..12],b"KtE4"|b"KtE5"|b"KtE6");
    let allocated=empty_edit&&&volume_header[8..12]==b"KtE6";
    let empty_added=empty_edit&&(&volume_header[8..12]==b"KtE4"||allocated);
    let vfs_written=writer_image&&&volume_header[8..12]==b"KtV1";
    #[cfg(feature="experimental-hfsplus-vfs-write-test")]
    let allow_write=disk.can_flush_writes()
        && super::hfsplus_writer::check_enrollment(&mut Reader(&mut disk)).is_ok();
    #[cfg(not(feature="experimental-hfsplus-vfs-write-test"))]
    let allow_write=false;
    let v=match prepare(&mut disk,allow_write){
        Ok(v)=>v,
        Err(e)=>{crate::println!("[hfs-root] REFUSED {:?}; recovery tree retained",e);return}
    };
    unsafe{*core::ptr::addr_of_mut!(ROOT_STATE)=Some((v,disk));}
    super::set_cwd(tree::root());
    if allow_write {crate::println!("[hfs-root] mounted / (single enrolled test write)");}
    else{crate::println!("[hfs-root] mounted / read-only");}
    // Exercise the ordinary open and descriptor read path, not a direct parser.
    let renamed=writer_image && matches!(lookup(2,b"renamed0.txt"),Found::Obj(_));
    let ordinary_name=if renamed {b"/renamed0.txt"}else{b"/sentinel.txt"};
    let opened=super::ops::open_path(ordinary_name,tree::root(),0);
    let mut pass=false;
    if !opened.error{
        let fd=opened.value as i32;
        let mut got=[0;5];
        if vfs_written{
            pass=super::read_at(fd,510,&mut got)==Ok(5)&&got==*b"KKVFS";
            crate::println!("[hfs-root] EL0-WRITE-REBOOT: {}",if pass {"PASS"}else{"FAIL"});
        }else if allow_write {
            pass=super::read_at(fd,510,&mut got)==Ok(5)&&got==*b"KKTSU";
        }else if empty_edit{
            let empty=super::ops::open_path(b"/empty.txt",tree::root(),0);
            let retained=super::object(fd).is_some_and(|o|o.loc==Loc::Hfs(16))
                && super::read_at(fd,510,&mut got)==Ok(5)&&got==*b"KKTSU";
            pass=retained&&if empty_added&&!empty.error{
                let new=empty.value as i32;
                let id=super::object(new).is_some_and(|o|o.loc==Loc::Hfs(17));
                let pass=id&&if allocated{
                    let expect=b"Kitsune HFS+ block persisted";
                    let mut actual=[0u8;32];
                    super::size(new)==Ok(expect.len() as u64)&&super::read(new,&mut actual)==Ok(expect.len())
                        && &actual[..expect.len()]==expect
                }else{super::size(new)==Ok(0)&&super::read(new,&mut got)==Ok(0)};
                let _=super::close(new);pass
            }else{!empty_added&&empty.error&&empty.value==errno::ENOENT as u64};
            if allocated{crate::println!("[hfs-root] ALLOC-REBOOT: {}",if pass {"PASS"}else{"FAIL"});}
            else{crate::println!("[hfs-root] EMPTY-{}-REBOOT: {}",if empty_added {"CREATE"} else {"UNLINK"},if pass {"PASS"}else{"FAIL"});}
        }else if renamed{
            let old=super::ops::open_path(b"/sentinel.txt",tree::root(),0);
            pass=super::object(fd).is_some_and(|o|o.loc==Loc::Hfs(16))
                && super::read_at(fd,510,&mut got)==Ok(5)&&got==*b"KKTSU"
                &&old.error&&old.value==errno::ENOENT as u64;
            crate::println!("[hfs-root] RENAME-REBOOT: {}",if pass {"PASS"}else{"FAIL"});
        }else if writer_image && super::size(fd)==Ok(510){
            pass=super::read_at(fd,508,&mut got)==Ok(2)&&(&got[..2]==b"KK")
                &&super::read_at(fd,510,&mut got)==Ok(0);
            crate::println!("[hfs-root] RESIZE-REBOOT: {}",if pass {"PASS"}else{"FAIL"});
        }else{
            pass=super::read_at(fd,510,&mut got)==Ok(5)&&got==if writer_image{*b"KKFOX"}else{*b"KKTSU"};
            if writer_image {
                let mode=super::object(fd).and_then(|obj|if let Loc::Hfs(id)=obj.loc{Some(permissions(id))}else{None});
                crate::println!("[hfs-root] WRITER-MODE: {}",if mode==Some(0o600) {"PASS"}else{"FAIL"});
                crate::println!("[hfs-root] WRITER-REBOOT: {}",if pass {"PASS"}else{"FAIL"});
            }
        }
        let _=super::close(fd);
    }
    let missing=super::ops::open_path(b"/missing-from-hfs",tree::root(),0);
    let denied=super::ops::open_path(ordinary_name,tree::root(),1);
    let directory=super::ops::open_path(b"/",tree::root(),0);
    if !directory.error {
        let fd=directory.value as i32;
        let dots=super::next_entry(fd).ok().flatten().is_some_and(|x|x.name.as_bytes()==b".")
            && super::next_entry(fd).ok().flatten().is_some_and(|x|x.name.as_bytes()==b"..");
        // A bootable root also has /etc and /sbin, not just fixture files.
        let (mut sentinel_count,mut empty_count,mut eof)=(0,0,false);
        for _ in 0..=MAX {
            match super::next_entry(fd) {
                Ok(Some(entry)) => {
                    sentinel_count += usize::from(entry.name.as_bytes()==&ordinary_name[1..]);
                    empty_count += usize::from(entry.name.as_bytes()==b"empty.txt");
                }
                Ok(None) => {eof=true;break;}
                Err(_) => break,
            }
        }
        let listed=dots&&eof&&sentinel_count==1&&(!empty_added||empty_count==1);
        crate::println!("[hfs-root] VFS-DIR: {}",if listed {"PASS"} else {"FAIL"});
        let _=super::close(fd);
    }
    crate::println!("[hfs-root] VFS-READ: {}",if pass {"PASS"} else {"FAIL"});
    crate::println!("[hfs-root] VFS-REFUSE: {}",if missing.error&&missing.value==errno::ENOENT as u64&&denied.error&&denied.value==errno::EROFS as u64 {"PASS"} else {"FAIL"});
    #[cfg(feature="experimental-hfsplus-vfs-write-test")]
    {
        phase_set(if allow_write{WritePhase::Ready}else{WritePhase::Disabled});
        unsafe {super::hfsplus_vfs_el0::run(allow_write);}
        // No later boot payload has a mutation capability, even if probe setup failed.
        if phase()==WritePhase::Ready{phase_set(WritePhase::Disabled);}
    }

}
