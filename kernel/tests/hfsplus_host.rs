#[path = "../src/vfs/hfsplus.rs"]
mod hfsplus;
use hfsplus::{Device,Error,Volume,NODE_SCRATCH};
struct Image(Vec<u8>);
impl Device for Image {
    fn len(&self)->u64 {self.0.len() as u64}
    fn read_exact(&mut self,pos:u64,dst:&mut[u8])->Result<(),Error>{
        let p=pos as usize;
        dst.copy_from_slice(self.0.get(p..p+dst.len()).ok_or(Error::Io)?);
        Ok(())
    }
}
fn s(b:&mut[u8],p:usize,n:u16){b[p..p+2].copy_from_slice(&n.to_be_bytes());}
fn w(b:&mut[u8],p:usize,n:u32){b[p..p+4].copy_from_slice(&n.to_be_bytes());}
fn q(b:&mut[u8],p:usize,n:u64){b[p..p+8].copy_from_slice(&n.to_be_bytes());}
fn fork(b:&mut[u8],n:u64,ext:&[(u32,u32)]){
    q(b,0,n);w(b,12,ext.iter().map(|e|e.1).sum());
    for (i,&(start,count)) in ext.iter().enumerate(){w(b,16+i*8,start);w(b,20+i*8,count);}
}
fn rec(parent:u32,name:&str, data: &[u8])->Vec<u8>{
    let n:Vec<_>=name.encode_utf16().collect();
    let mut b=vec![0;8+2*n.len()];
    s(&mut b,0,6+2*n.len() as u16);w(&mut b,2,parent);s(&mut b,6,n.len() as u16);
    for(i,v) in n.into_iter().enumerate(){s(&mut b,8+i*2,v)}
    b.extend_from_slice(data);b
}
fn thread(parent:u32,name:&str,kind:u16)->Vec<u8>{
    let n:Vec<_>=name.encode_utf16().collect();
    let mut b=vec![0;10+n.len()*2];
    s(&mut b,0,kind);w(&mut b,4,parent);s(&mut b,8,n.len() as u16);
    for(i,v) in n.into_iter().enumerate(){s(&mut b,10+i*2,v)}
    b
}
fn node(b:&mut[u8],kind:u8,height:u8,records:&[&[u8]]){
    b[8]=kind;b[9]=height;s(b,10,records.len() as u16);
    let mut p=14;
    for (i,r) in records.iter().enumerate(){
        s(b,b.len()-2*(i+1),p as u16);
        b[p..p+r.len()].copy_from_slice(r);p+=r.len();
    }
    s(b,b.len()-2*(records.len()+1),p as u16);
}
fn fixture_with_name(name:&str)->Image{
    let mut b=vec![0;512*128];
    let mut hdr=[0u8;512];
    hdr[..2].copy_from_slice(b"H+");s(&mut hdr,2,4);w(&mut hdr,4,1<<8);
    w(&mut hdr,32,1);w(&mut hdr,40,512);w(&mut hdr,44,128);w(&mut hdr,48,103);
    w(&mut hdr,64,17);
    fork(&mut hdr[112..192],16,&[(3,1)]);
    fork(&mut hdr[192..272],512,&[(20,1)]);
    fork(&mut hdr[272..352],8192,&[(4,16)]);
    b[1024..1536].copy_from_slice(&hdr);
    b[512*126..512*127].copy_from_slice(&hdr);
    for i in (0..21).chain([24,30,126,127]){b[512*3+i/8]|=0x80>>(i%8);}
    let mut empty_overflow=[0;106];
    s(&mut empty_overflow,18,512);s(&mut empty_overflow,20,10);
    w(&mut empty_overflow,22,1);w(&mut empty_overflow,38,2);
    let mut overflow_map=[0;256];overflow_map[0]=0x80;
    node(&mut b[20*512..21*512],1,0,&[&empty_overflow,&[0;128],&overflow_map]);
    let mut tree=[0;106];s(&mut tree,0,1);w(&mut tree,2,1);w(&mut tree,6,4);
    w(&mut tree,10,1);w(&mut tree,14,1);s(&mut tree,18,4096);s(&mut tree,20,516);
    w(&mut tree,22,2);w(&mut tree,38,6);
    let mut map=vec![0;4096-14-106-128-8];map[0]=0xc0;
    node(&mut b[4*512..12*512],1,0,&[&tree,&[0;128],&map]);
    let mut root=[0;88];s(&mut root,0,1);w(&mut root,4,1);w(&mut root,8,2);s(&mut root,42,0o40755);
    let mut file=[0;248];s(&mut file,0,2);s(&mut file,2,2);w(&mut file,8,16);s(&mut file,42,0o100644);
    fork(&mut file[88..168],515,&[(24,1),(30,1)]);
    node(&mut b[12*512..20*512],255,1,&[
        &rec(1,"Kitsune",&root),&rec(2,"",&thread(1,"Kitsune",3)),
        &rec(2,name,&file),&rec(16,"",&thread(2,name,4))
    ]);
    b[24*512..25*512].fill(b'K');b[30*512..30*512+3].copy_from_slice(b"TSU");
    Image(b)
}
fn fixture()->Image{fixture_with_name("狐")}
#[test]fn root_and_fragmented_read(){
    let mut i=fixture();let v=Volume::open(&mut i).ok().unwrap();let mut s=[0;NODE_SCRATCH];
    let mut n=0;
    v.entries(&mut i,&mut s,2,|e|{
        n+=1;assert!(!e.is_directory);assert_eq!(e.id,16);assert_eq!(e.mode,0o100644);assert_eq!(e.name_utf16be,&[0x72,0xd0]);
    }).unwrap();
    assert_eq!(n,1);
    let mut buf=[0;16];
    assert_eq!(v.read_file(&mut i,&mut s,16,510,&mut buf),Ok(5));
    assert_eq!(&buf[..5],b"KKTSU");
    assert_eq!(v.read_file(&mut i,&mut s,16,99999,&mut buf),Ok(0));
}
#[test]fn missing_allocation(){
    let mut i=fixture();i.0[3*512+30/8]&=!(0x80>>(30%8));
    let v=Volume::open(&mut i).ok().unwrap();
    assert_eq!(v.read_file(&mut i,&mut [0;NODE_SCRATCH],16,0,&mut [0;600]),Err(Error::Corrupt));
}
#[test]fn reject_metadata_damage(){
    let mut i=fixture();i.0[12*512+4094]=255;
    let v=Volume::open(&mut i).ok().unwrap();
    assert_eq!(v.entries(&mut i,&mut [0;NODE_SCRATCH],2,|_|{}),Err(Error::Corrupt));
    let mut i=fixture();w(&mut i.0,1024+4,(1<<8)|(1<<13));
    assert!(matches!(Volume::open(&mut i),Err(Error::Unsupported)));
    let mut i=fixture();w(&mut i.0,1024+44,129);
    assert!(matches!(Volume::open(&mut i),Err(Error::Corrupt)));
}

#[test]
fn export_fixture_if_requested() {
    if let Some(path)=std::env::var_os("KITSUNE_HFS_FIXTURE"){std::fs::write(path,fixture().0).unwrap()}
    if let Some(path)=std::env::var_os("KITSUNE_HFS_ROOT_FIXTURE"){std::fs::write(path,fixture_with_name("sentinel.txt").0).unwrap()}
}

#[test]fn reject_reserved_allocation_and_overlap(){
    let mut i=fixture();i.0[3*512] &= 0x7f;
    assert!(matches!(Volume::open(&mut i),Err(Error::Corrupt)));
    let mut i=fixture();w(&mut i.0,1024+192+16,4);
    assert!(matches!(Volume::open(&mut i),Err(Error::Corrupt)));
}

#[path="../src/vfs/hfsplus_writer.rs"]
mod hfsplus_writer;
use hfsplus_writer::{fixture_overwrite,WriteDevice};

fn writer_image()->Image{
    let mut f=fixture_with_name("sentinel.txt");
    f.0[..hfsplus_writer::MARKER.len()].copy_from_slice(hfsplus_writer::MARKER);
    f
}
struct FaultDisk { live:Image, stable:Image, events:Vec<(bool,u64)>, fail_at:Option<usize> }
impl FaultDisk {
    fn new(fail_at:Option<usize>)->Self{
        Self{live:writer_image(),stable:writer_image(),events:Vec::new(),fail_at}
    }
    fn step(&mut self,x:(bool,u64))->Result<(),Error>{
        let n=self.events.len();
        self.events.push(x);
        if self.fail_at==Some(n){Err(Error::Io)}else{Ok(())}
    }
}
impl Device for FaultDisk{
    fn len(&self)->u64{self.live.len()}
    fn read_exact(&mut self,offset:u64,out:&mut[u8])->Result<(),Error>{self.live.read_exact(offset,out)}
}
impl WriteDevice for FaultDisk{
    fn write_sector(&mut self,n:u64,buf:&[u8;512])->Result<(),Error>{
        self.step((false,n))?;
        let p=n as usize*512;
        self.live.0[p..p+512].copy_from_slice(buf);
        Ok(())
    }
    fn flush(&mut self)->Result<(),Error>{
        self.step((true,0))?;
        self.stable.0.copy_from_slice(&self.live.0);
        Ok(())
    }
}
#[test]fn writer_orders_and_refuses_faults(){
    let mut s=[0;NODE_SCRATCH];
    let expected=[(false,2),(true,0),(false,30),(true,0),(false,12),(true,0),(false,2),(true,0)];
    for f in 0..expected.len(){
        let mut d=FaultDisk::new(Some(f));
        assert_eq!(fixture_overwrite(&mut d,&mut s),Err(Error::Io));
        assert_eq!(&d.events[..],&expected[..=f]);
        if f<=1 {assert_eq!(d.stable.0,writer_image().0);}
        else {assert!(matches!(Volume::open(&mut d.stable),Err(Error::Unsupported)));}
    }
    let mut d=FaultDisk::new(None);
    fixture_overwrite(&mut d,&mut s).unwrap();
    assert_eq!(d.events,expected);
    assert_eq!(fixture_overwrite(&mut d,&mut s),Err(Error::Unsupported)); // exact enrollment, no replay
    let v=Volume::open(&mut d.stable).ok().unwrap();
    let mut out=[0;5];
    assert_eq!(v.read_file(&mut d.stable,&mut s,16,510,&mut out),Ok(5));
    assert_eq!(out,*b"KKFOX");
    v.entries(&mut d.stable,&mut s,2,|e|assert_eq!(e.mode,0o100600)).unwrap();
    let mut d=FaultDisk::new(None);
    hfsplus_writer::enrolled_overwrite(&mut d,&mut s,16,99,b"example",Some(0o640)).unwrap();
    let v=Volume::open(&mut d.stable).ok().unwrap();
    assert_eq!(v.read_file(&mut d.stable,&mut s,16,99,&mut [0;7]),Ok(7));
    let mut data=[0;7];
    v.read_file(&mut d.stable,&mut s,16,99,&mut data).unwrap();
    assert_eq!(&data,b"example");
    let mut d=FaultDisk::new(None);
    assert_eq!(hfsplus_writer::enrolled_overwrite(&mut d,&mut s,16,510,b"abc",None),Err(Error::Unsupported));
    assert!(d.events.is_empty());
    let mut d=FaultDisk::new(None);d.live.0[511]^=1;
    assert_eq!(fixture_overwrite(&mut d,&mut s),Err(Error::Unsupported));
    assert!(d.events.is_empty());
    if let Some(p)=std::env::var_os("KITSUNE_HFS_WRITER_FIXTURE"){std::fs::write(p,writer_image().0).unwrap();}
}

#[test]
fn resize_within_allocation_preserves_bitmap_and_fails_closed(){
    use hfsplus_writer::enrolled_resize;
    let mut s=[0;NODE_SCRATCH];
    let wanted=[(false,2),(true,0),(false,24),(false,30),(true,0),(false,12),(true,0),(false,2),(true,0)];
    for n in 0..wanted.len(){
        let mut d=FaultDisk::new(Some(n));
        assert_eq!(enrolled_resize(&mut d,&mut s,16,510),Err(Error::Io));
        assert_eq!(&d.events[..],&wanted[..=n]);
        if n<=1 {assert!(d.stable.0==writer_image().0);}
        else {assert!(matches!(Volume::open(&mut d.stable),Err(Error::Unsupported)));}
    }
    let mut d=FaultDisk::new(None);
    assert_eq!(enrolled_resize(&mut d,&mut s,16,1025),Err(Error::Unsupported));
    assert!(d.events.is_empty());
    enrolled_resize(&mut d,&mut s,16,510).unwrap();
    assert_eq!(d.events,wanted);
    let v=Volume::open(&mut d.stable).ok().unwrap();
    v.entries(&mut d.stable,&mut s,2,|e|assert_eq!(e.size,510)).unwrap();
    let mut got=[0;6];
    assert_eq!(v.read_file(&mut d.stable,&mut s,16,508,&mut got),Ok(2));
    assert_eq!(&got[..2],b"KK");
    assert_eq!(&d.stable.0[24*512+510..25*512],&[0;2]);
    assert_eq!(&d.stable.0[30*512..30*512+3],&[0;3]);
    assert_eq!(&d.stable.0[3*512..4*512],&writer_image().0[3*512..4*512]);
    assert_eq!(&d.stable.0[126*512..127*512],&writer_image().0[126*512..127*512]);
    let mut d=FaultDisk::new(None);
    enrolled_resize(&mut d,&mut s,16,1024).unwrap();
    let v=Volume::open(&mut d.stable).ok().unwrap();
    v.entries(&mut d.stable,&mut s,2,|e|assert_eq!(e.size,1024)).unwrap();
    let mut extension=[7;509];
    assert_eq!(v.read_file(&mut d.stable,&mut s,16,515,&mut extension),Ok(509));
    assert!(extension.iter().all(|&b|b==0));
}

#[test]
fn rename_preserves_cnid_and_refuses_interruption(){
    use hfsplus_writer::enrolled_rename;
    let mut s=[0;NODE_SCRATCH];
    let order=[(false,2),(true,0),(false,12),(true,0),(false,2),(true,0)];
    let mut d=FaultDisk::new(None);
    assert_eq!(enrolled_rename(&mut d,&mut s,16,b"too-long-to-fit"),Err(Error::Unsupported));
    assert!(d.events.is_empty());
    enrolled_rename(&mut d,&mut s,16,b"renamed0.txt").unwrap();
    assert_eq!(d.events,order);
    let v=Volume::open(&mut d.stable).ok().unwrap();
    let mut seen=0;
    v.entries(&mut d.stable,&mut s,2,|e|{
        let name:Vec<u8>=e.name_utf16be.chunks_exact(2).map(|p|p[1]).collect();
        assert_eq!(&name,b"renamed0.txt");
        assert_eq!(e.id,16);assert_eq!(e.size,515);seen+=1;
    }).unwrap();
    assert_eq!(seen,1);
    let mut buf=[0;5];
    assert_eq!(v.read_file(&mut d.stable,&mut s,16,510,&mut buf),Ok(5));
    assert_eq!(buf,*b"KKTSU");
    assert!(v.plan_rename(&mut d.stable,&mut s,16,b"sentinel.txt").is_ok());
    for n in 0..order.len(){
        let mut d=FaultDisk::new(Some(n));
        assert_eq!(enrolled_rename(&mut d,&mut s,16,b"renamed0.txt"),Err(Error::Io));
        assert_eq!(&d.events[..],&order[..=n]);
        if n<=1 {assert!(d.stable.0==writer_image().0);}
        else {assert!(matches!(Volume::open(&mut d.stable),Err(Error::Unsupported)));}
    }
}

#[test]
fn rename_guard_rejects_neighbor_order_collision_and_wrong_thread(){
    let mut i=fixture_with_name("sentinel.txt");
    let mut s=[0;NODE_SCRATCH];
    let mut root=[0;88];s16(&mut root,0,1);w(&mut root,4,2);w(&mut root,8,2);s16(&mut root,42,0o40755);
    let mut sibling=root;s16(&mut sibling,42,0o40700);w(&mut sibling,4,0);w(&mut sibling,8,17);
    let mut file=[0;248];s16(&mut file,0,2);s16(&mut file,2,2);w(&mut file,8,16);s16(&mut file,42,0o100644);
    fork(&mut file[88..168],515,&[(24,1),(30,1)]);
    w(&mut i.0,4*512+20,6);
    let records=[
        rec(1,"Kitsune",&root),rec(2,"",&thread(1,"Kitsune",3)),
        rec(2,"middle00.txt",&sibling),rec(2,"sentinel.txt",&file),
        rec(16,"",&thread(2,"sentinel.txt",4)),rec(17,"",&thread(2,"middle00.txt",3)),
    ];
    let refs:Vec<_>=records.iter().map(Vec::as_slice).collect();
    node(&mut i.0[12*512..20*512],255,1,&refs);
    let v=Volume::open(&mut i).ok().unwrap();
    assert!(v.plan_rename(&mut i,&mut s,16,b"renamed0.txt").is_ok());
    assert!(matches!(v.plan_rename(&mut i,&mut s,16,b"MIDDLE00.TXT"),Err(Error::Unsupported)));
    assert!(matches!(v.plan_rename(&mut i,&mut s,16,b"alphabet.txt"),Err(Error::Unsupported)));
    let needle:Vec<_>="sentinel.txt".encode_utf16().flat_map(u16::to_be_bytes).collect();
    let last=i.0.windows(needle.len()).rposition(|b|b==needle).unwrap();
    i.0[last+1]=b'x';
    assert!(matches!(v.plan_rename(&mut i,&mut s,16,b"renamed0.txt"),Err(Error::Corrupt)));
}
fn s16(b:&mut[u8],p:usize,n:u16){b[p..p+2].copy_from_slice(&n.to_be_bytes());}

#[test]
fn original_empty_create_and_unlink_with_faults(){
    use hfsplus::{Edit,EDIT_NODE};
    use hfsplus_writer::enrolled_empty_edit;
    let mut s=[0;NODE_SCRATCH];
    let mut d=FaultDisk::new(None);
    let expected=[(false,2),(true,0),(false,12),(false,13),(false,19),(false,4),(true,0),(false,2),(true,0)];
    assert_eq!(enrolled_empty_edit(&mut d,&mut s,2,b"empty.txt",Edit::Create),Ok(17));
    assert_eq!(d.events,expected);
    let bytes=d.stable.0.clone();
    let v=Volume::open(&mut d.stable).ok().unwrap();
    let mut ids=Vec::new();
    v.entries(&mut d.stable,&mut s,2,|e|ids.push((e.id,e.size))).unwrap();
    assert_eq!(ids,vec![(17,0),(16,515)]);
    assert_eq!(v.read_file(&mut d.stable,&mut s,17,0,&mut [0;1]),Ok(0));
    let mut output=[0;EDIT_NODE];
    assert!(matches!(v.edit_empty_leaf(&mut d.stable,&mut s,&mut output,2,b"EMPTY.TXT",Edit::Create),Err(Error::Unsupported)));
    assert!(matches!(v.edit_empty_leaf(&mut d.stable,&mut s,&mut output,2,b"sentinel.txt",Edit::Unlink),Err(Error::Unsupported)));
    assert!(matches!(v.edit_empty_leaf(&mut d.stable,&mut s,&mut output,3,b"empty.txt",Edit::Unlink),Err(Error::Corrupt)));
    let mut un=FaultDisk{live:Image(bytes.clone()),stable:Image(bytes.clone()),events:Vec::new(),fail_at:None};
    assert_eq!(enrolled_empty_edit(&mut un,&mut s,2,b"empty.txt",Edit::Unlink),Ok(17));
    assert_eq!(un.events,expected);
    let v=Volume::open(&mut un.stable).ok().unwrap();
    let mut ids=Vec::new();
    v.entries(&mut un.stable,&mut s,2,|e|ids.push((e.id,e.size))).unwrap();
    assert_eq!(ids,vec![(16,515)]);
    assert_eq!(&un.stable.0[3*512..4*512],&writer_image().0[3*512..4*512]);
    assert_eq!(&un.stable.0[1024+64..1024+68],&18u32.to_be_bytes());
    for n in 0..expected.len() {
        let mut d=FaultDisk::new(Some(n));
        let mut un=FaultDisk{live:Image(bytes.clone()),stable:Image(bytes.clone()),events:Vec::new(),fail_at:Some(n)};
        for (d,edit,start) in [(&mut d,Edit::Create,writer_image().0),(&mut un,Edit::Unlink,bytes.clone())]{
            assert_eq!(enrolled_empty_edit(d,&mut s,2,b"empty.txt",edit),Err(Error::Io));
            assert_eq!(&d.events[..],&expected[..=n]);
            if n<=1{assert!(d.stable.0==start);}
            else{assert!(matches!(Volume::open(&mut d.stable),Err(Error::Unsupported)));}
        }
    }
}

#[test]
fn full_catalog_leaf_requires_split_and_is_refused(){
    use hfsplus::{Edit,EDIT_NODE};
    let mut i=fixture_with_name("sentinel.txt");
    w(&mut i.0,1024+32,7);
    w(&mut i.0,1024+64,23);
    w(&mut i.0,4*512+20,16);
    let mut root=[0;88];s16(&mut root,0,1);w(&mut root,4,7);w(&mut root,8,2);
    s16(&mut root,42,0o40755);
    let mut records=vec![rec(1,"Kitsune",&root),rec(2,"",&thread(1,"Kitsune",3))];
    let names:Vec<_>=(0..7).map(|n|format!("a{n}{}","x".repeat(61))).collect();
    for (n,name) in names.iter().enumerate(){
        let mut body=[0;248];s16(&mut body,0,2);s16(&mut body,2,2);
        w(&mut body,8,16+n as u32);s16(&mut body,42,0o100644);
        records.push(rec(2,name,&body));
    }
    for (n,name) in names.iter().enumerate(){
        records.push(rec(16+n as u32,"",&thread(2,name,4)));
    }
    let rs:Vec<_>=records.iter().map(Vec::as_slice).collect();
    node(&mut i.0[12*512..20*512],255,1,&rs);
    let v=Volume::open(&mut i).ok().unwrap();
    let mut s=[0;NODE_SCRATCH];
    let mut b=[0;EDIT_NODE];
    let mut seen=0;
    v.entries(&mut i,&mut s,2,|_|seen+=1).unwrap();
    assert_eq!(seen,7);
    assert!(matches!(v.edit_empty_leaf(&mut i,&mut s,&mut b,2,b"empty.txt",Edit::Create),Err(Error::Unsupported)));
}

#[test]
fn allocate_first_block_owned_once_and_fail_closed(){
    use hfsplus::Edit;
    use hfsplus_writer::{enrolled_empty_edit,enrolled_first_block};
    let mut s=[0;NODE_SCRATCH];
    let mut initial=FaultDisk::new(None);
    enrolled_empty_edit(&mut initial,&mut s,2,b"empty.txt",Edit::Create).unwrap();
    let base=initial.stable.0.clone();
    let original=||FaultDisk{live:Image(base.clone()),stable:Image(base.clone()),events:Vec::new(),fail_at:None};
    let mut d=original();
    let v=Volume::open(&mut d.stable).ok().unwrap();
    let plan=v.plan_first_block(&mut d.stable,&mut s,17).ok().unwrap();
    assert_eq!((plan.block,plan.bitmap,plan.free_before),(21,3*512,103));
    let msg=b"Kitsune HFS+ block persisted";
    assert_eq!(enrolled_first_block(&mut d,&mut s,17,&[0;513]),Err(Error::Unsupported));
    assert!(d.events.is_empty());
    assert_eq!(enrolled_first_block(&mut d,&mut s,17,msg),Ok(21));
    let expect=[(false,2),(true,0),(false,21),(true,0),(false,3),(true,0),(false,12),(true,0),(false,2),(true,0)];
    assert_eq!(d.events,expect);
    let v=Volume::open(&mut d.stable).ok().unwrap();
    let mut out=[0;32];
    assert_eq!(v.read_file(&mut d.stable,&mut s,17,0,&mut out),Ok(msg.len()));
    assert_eq!(&out[..msg.len()],msg);
    assert!(d.stable.0[21*512+msg.len()..22*512].iter().all(|&b|b==0));
    assert_eq!(d.stable.0[3*512+21/8]^base[3*512+21/8],0x80>>(21%8));
    for n in 0..expect.len(){
        let mut broken=original();broken.fail_at=Some(n);
        assert_eq!(enrolled_first_block(&mut broken,&mut s,17,msg),Err(Error::Io));
        assert_eq!(&broken.events[..],&expect[..=n]);
        if n<=1{assert!(broken.stable.0==base);}
        else{assert!(matches!(Volume::open(&mut broken.stable),Err(Error::Unsupported)));}
    }
    let mut no_count=Image(base.clone());
    w(&mut no_count.0,1024+48,102);
    let v=Volume::open(&mut no_count).ok().unwrap();
    assert!(matches!(v.plan_first_block(&mut no_count,&mut s,17),Err(Error::Corrupt)));
    let mut orphaned=Image(base.clone());
    orphaned.0[3*512+21/8]|=0x80>>(21%8);
    w(&mut orphaned.0,1024+48,102);
    let v=Volume::open(&mut orphaned).ok().unwrap();
    assert!(matches!(v.plan_first_block(&mut orphaned,&mut s,17),Err(Error::Corrupt)));
    let mut reserved=Image(base);
    reserved.0[3*512]&=0x7f;
    assert!(matches!(Volume::open(&mut reserved),Err(Error::Corrupt)));
}

#[test]
fn journal_reference_plans_without_touching_input(){
    use hfsplus::journal::{self,InspectError};
    let Some(dir)=std::env::var_os("KITSUNE_HFS_JOURNAL_DIR")else{return};
    let dir=std::path::PathBuf::from(dir);
    let payload=|name:&str|std::fs::read(dir.join(name)).unwrap();
    let clean=payload("clean-after.hfsplus");
    let clean_result=journal::inspect(&mut Image(clean.clone())).unwrap();
    assert!(clean_result.disk_clean_flag);
    assert!(clean_result.steps().is_empty());
    assert_eq!(clean_result.transactions,0);
    for name in ["pending-be.hfsplus","pending-le-wrap.hfsplus","pending-le-payload-wrap.hfsplus"]{
        let before=payload(name);
        let mut view=Image(before.clone());
        assert!(matches!(Volume::open(&mut view),Err(Error::Unsupported)));
        let proposal=journal::inspect(&mut view).unwrap();
        assert!(!proposal.disk_clean_flag);
        assert_eq!(proposal.transactions,1);
        assert_eq!(proposal.lists,1);
        assert_eq!(proposal.steps().len(),1);
        let step=proposal.steps()[0];
        let source=step.source as usize;
        let dst=step.destination as usize;
        let bytes=step.len as usize;
        // Independently produced old/home and clean-after after-images must
        // differ exactly where the proposal reads the committed metadata from.
        assert_ne!(&before[dst..dst+bytes],&clean[dst..dst+bytes]);
        let first=(proposal.ring_end as usize-source).min(bytes);
        let mut gathered=before[source..source+first].to_vec();
        if first<bytes{
            let floor=proposal.ring_floor as usize;
            gathered.extend_from_slice(&before[floor..floor+bytes-first]);
        }
        assert_eq!(gathered,&clean[dst..dst+bytes]);
        assert!(view.0==before); // The parser cannot mutate even the in-memory memory device.
    }
    for (name,want) in [
        ("bad-checksum.hfsplus",InspectError::Corrupt),
        ("bad-list-checksum.hfsplus",InspectError::Corrupt),
        ("partial-tx.hfsplus",InspectError::Corrupt),
        ("duplicate-target.hfsplus",InspectError::Corrupt),
        ("self-target.hfsplus",InspectError::Corrupt),
        ("unallocated-journal.hfsplus",InspectError::Corrupt),
        ("unknown-jib.hfsplus",InspectError::Unsupported),
        ("non-metadata-target.hfsplus",InspectError::Unsupported),
    ]{
        let before=payload(name);
        let mut subject=Image(before.clone());
        assert_eq!(journal::inspect(&mut subject).unwrap_err(),want,"{name}");
        assert!(subject.0==before);
    }
    let mut new_profile=Image(payload("pending-be.hfsplus"));
    new_profile.0[32*512+44]=1;
    assert_eq!(journal::inspect(&mut new_profile).unwrap_err(),InspectError::Unsupported);
}

impl hfsplus::journal_replay::Durable for FaultDisk{
    fn put_sector(&mut self,lba:u64,bytes:&[u8;512])->Result<(),Error>{
        WriteDevice::write_sector(self,lba,bytes)
    }
    fn flush_stable(&mut self)->Result<(),Error>{WriteDevice::flush(self)}
}

#[test]
fn exact_journal_replay_orders_flush_and_is_idempotent(){
    use hfsplus::journal;
    use hfsplus::journal_replay::{replay_disposable,ResultState};
    let Some(dir)=std::env::var_os("KITSUNE_HFS_JOURNAL_DIR")else{return};
    let dir=std::path::PathBuf::from(dir);
    let get=|n:&str|std::fs::read(dir.join(n)).unwrap();
    let original=get("pending-be.hfsplus");
    let home=get("replay-home-only.hfsplus");
    let done=get("replay-finished.hfsplus");
    let init=|bytes:&[u8],fail_at|FaultDisk{live:Image(bytes.to_vec()),stable:Image(bytes.to_vec()),events:Vec::new(),fail_at};
    let p=journal::inspect(&mut Image(original.clone())).unwrap();
    let order=[(false,p.steps()[0].destination/512),(true,0),(false,(p.ring_floor-512)/512),(true,0)];
    let mut disk=init(&original,None);
    assert_eq!(replay_disposable(&mut disk),Ok(ResultState::Checkpointed));
    assert_eq!(disk.events,order);
    assert!(disk.stable.0==done);
    assert_eq!(replay_disposable(&mut disk),Ok(ResultState::AlreadyCheckpointed));
    assert_eq!(disk.events,order);
    assert!(disk.stable.0==done);
    let p=journal::inspect(&mut Image(done.clone())).unwrap();
    assert_eq!(p.transactions,0);
    assert!(!p.disk_clean_flag);
    assert!(matches!(Volume::open(&mut Image(done.clone())),Err(Error::Unsupported)));
    for n in 0..order.len(){
        let mut failing=init(&original,Some(n));
        assert_eq!(replay_disposable(&mut failing),Err(Error::Io));
        assert_eq!(&failing.events[..],&order[..=n]);
        assert!(failing.stable.0==if n<2{&original}else{&home}.as_slice());
        let mut restarted=init(&failing.stable.0,None);
        assert_eq!(replay_disposable(&mut restarted),Ok(ResultState::Checkpointed));
        assert!(restarted.stable.0==done);
    }
    // An impossible/unknown hybrid (checkpoint but old home), a torn home
    // sector, and a structurally valid but non-enrolled journal are refused.
    let mut premature=init(&original,None);
    let j=32*512;
    premature.live.0[j..j+512].copy_from_slice(&done[j..j+512]);
    assert_eq!(replay_disposable(&mut premature),Err(Error::Unsupported));
    assert!(premature.events.is_empty());
    let mut torn=init(&home,None);
    torn.live.0[13*512]^=1;
    assert_eq!(replay_disposable(&mut torn),Err(Error::Unsupported));
    assert!(torn.events.is_empty());
    let mut unapproved=init(&get("pending-le-wrap.hfsplus"),None);
    assert_eq!(replay_disposable(&mut unapproved),Err(Error::Unsupported));
    assert!(unapproved.events.is_empty());
}
