//! Single-root-leaf catalog insertion/removal for empty regular files.
//! Source: Apple TN1150, Catalog File and B-Tree chapters.
use super::{bytes,record,u16b,u32b,Device,Error,Volume,NODE_SCRATCH};
pub const EDIT_NODE:usize=4096;
const MAX:usize=32;

pub enum Edit { Create, Unlink }
pub struct EditPlan{
    pub leaf:u64,pub tree_records:u64,pub new_records:u32,
    pub files:u32,pub next_id:u32,pub id:u32,
}

fn p16(b:&mut[u8],p:usize,v:u16){b[p..p+2].copy_from_slice(&v.to_be_bytes());}
fn p32(b:&mut[u8],p:usize,v:u32){b[p..p+4].copy_from_slice(&v.to_be_bytes());}
fn allowed(v:u8)->bool{v.is_ascii_alphanumeric()||b"._-".contains(&v)}
fn is_test_name(name:&[u8])->bool{
    name.len()<=126 && name.chunks_exact(2).all(|v|v[0]==0&&allowed(v[1]))
}
fn cmp(a:(u32,&[u8]),b:(u32,&[u8]))->core::cmp::Ordering{
    a.0.cmp(&b.0).then_with(||a.1.chunks_exact(2).map(|p|p[1].to_ascii_lowercase())
        .cmp(b.1.chunks_exact(2).map(|p|p[1].to_ascii_lowercase())))
}
struct R<'a>{body:&'a[u8],parent:u32,name:&'a[u8],kind:u16}
fn decode(r:&[u8])->Result<R<'_>,Error>{
    let k=usize::from(u16b(r,0)?);
    let n=usize::from(u16b(r,6)?);
    let parent=u32b(r,2)?;
    if k!=6+2*n||parent==0{return Err(Error::Corrupt)}
    let name=bytes(r,8,2*n)?;
    if !is_test_name(name){return Err(Error::Unsupported)}
    if name==[0,b'.']||name==[0,b'.',0,b'.']{return Err(Error::Corrupt)}
    let body=r.get(2+k..).ok_or(Error::Corrupt)?;
    let kind=u16b(body,0)?;
    match kind {
        1|2 if !name.is_empty() && body.len()==if kind==1{88}else{248} => (),
        3|4 if name.is_empty()=>{
            let n=usize::from(u16b(body,8)?);
            if n==0||body.len()!=10+2*n||!is_test_name(&body[10..]) {return Err(Error::Corrupt)}
        }
        _=>return Err(Error::Corrupt),
    }
    Ok(R{body,parent,name,kind})
}

struct Builder<'a>{b:&'a mut[u8;EDIT_NODE],at:usize,n:usize,want:usize}
impl Builder<'_>{
    fn append(&mut self,r:&[u8])->Result<usize,Error>{
        if self.n>=self.want||r.len()%2!=0{return Err(Error::Corrupt)}
        let end=self.at+r.len();
        if end>EDIT_NODE-2*(self.want+1){return Err(Error::Unsupported)}
        p16(self.b,EDIT_NODE-2*(self.n+1),self.at as u16);
        self.b[self.at..end].copy_from_slice(r);
        self.n+=1;
        let start=self.at;
        self.at=end;
        Ok(start)
    }
    fn finish(self)->Result<(),Error>{
        if self.n!=self.want{return Err(Error::Corrupt)}
        p16(self.b,10,self.n as u16);
        p16(self.b,EDIT_NODE-2*(self.n+1),self.at as u16);
        Ok(())
    }
}

impl Volume {
    pub fn edit_empty_leaf(&self,dev:&mut impl Device,scratch:&mut[u8;NODE_SCRATCH],
                           new:&mut[u8;EDIT_NODE],parent:u32,name:&[u8],edit:Edit)
                           ->Result<EditPlan,Error>{
        if name.is_empty()||name.len()>63||!name.iter().all(|b|allowed(*b))||matches!(name,b"."|b".."){
            return Err(Error::Unsupported)
        }
        let create=matches!(edit,Edit::Create);
        let mut h=[0u8;512];
        dev.read_exact(1024,&mut h)?;
        let count=u32b(&h,32)?;
        let next=u32b(&h,64)?;
        // Do not reuse CNIDs on this disposable profile, even after unlink.
        if u32b(&h,4)?&(1<<12)!=0 || next<17{return Err(Error::Unsupported)}
        self.scan(dev,scratch,|_,_|Ok(()))?;
        self.geo.read(dev,&self.catalog,0,&mut scratch[..512])?;
        let old=u32b(scratch,20)? as usize;
        let root=u32b(scratch,16)?;
        if old>MAX||u16b(scratch,14)?!=1||u16b(scratch,32)?!=EDIT_NODE as u16||
            u32b(scratch,24)?!=root||u32b(scratch,28)?!=root{
            return Err(Error::Unsupported)
        }
        let node=&mut scratch[..EDIT_NODE];
        let off=u64::from(root)*EDIT_NODE as u64;
        self.geo.read(dev,&self.catalog,off,node)?;
        if u32b(node,0)?!=0||u32b(node,4)?!=0||usize::from(u16b(node,10)?)!=old{
            return Err(Error::Corrupt)
        }
        let mut utf=[0;126];
        for (p,&v) in utf.chunks_exact_mut(2).zip(name){p[1]=v;}
        let key=(parent,&utf[..name.len()*2]);
        let mut files=0u32;
        let mut folders=0u32;
        let mut previous=None;
        let mut found_parent=None;
        let mut existing=None;
        let mut child_count=0u32;
        for i in 0..old{
            let a=decode(record(node,old,i)?)?;
            let current=(a.parent,a.name);
            if previous.is_some_and(|p|!cmp(p,current).is_lt()){return Err(Error::Corrupt)}
            previous=Some(current);
            if matches!(a.kind,1|2){
                let id=u32b(a.body,8)?;
                if id<2||id>=next{return Err(Error::Corrupt)}
                if a.kind==2{files+=1}else{folders+=1}
                if a.parent==parent{child_count+=1}
                if id==parent{
                    if a.kind!=1||found_parent.replace(u32b(a.body,4)?).is_some(){return Err(Error::Corrupt)}
                }
                if cmp(key,current).is_eq(){
                    if create{return Err(Error::Unsupported)}
                    if a.kind!=2||a.body[88..248].iter().any(|&v|v!=0)||u16b(a.body,2)?&1!=0||
                       u16b(a.body,42)?&0xf000!=0x8000||a.body[41]&0x20!=0||&a.body[48..56]==b"hlnkhfs+"{return Err(Error::Unsupported)}
                    existing=Some((id,a.name));
                }
                let mut threads=0;
                for j in 0..old{
                    let t=decode(record(node,old,j)?)?;
                    if t.parent==id&&t.name.is_empty(){
                        if t.kind!=a.kind+2||u32b(t.body,4)?!=a.parent||&t.body[10..]!=a.name{return Err(Error::Corrupt)}
                        threads+=1;
                    }
                    if i!=j&&matches!(t.kind,1|2)&&u32b(t.body,8)?==id{return Err(Error::Corrupt)}
                }
                if threads!=1{return Err(Error::Corrupt)}
            }
        }
        if files!=count||folders.checked_sub(1)!=Some(u32b(&h,36)?)||found_parent!=Some(child_count)||
            (files+folders)*2!=old as u32{return Err(Error::Corrupt)}
        let id=if create{next}else{existing.ok_or(Error::Unsupported)?.0};
        let count=if create{count.checked_add(1)}else{count.checked_sub(1)}.ok_or(Error::Corrupt)?;
        let valence=if create{child_count.checked_add(1)}else{child_count.checked_sub(1)}.ok_or(Error::Corrupt)?;
        let new_num=if create{old+2}else{old-2};
        if new_num>MAX{return Err(Error::Unsupported)}
        new.fill(0);
        new[..14].copy_from_slice(&node[..14]);
        let mut b=Builder{b:new,at:14,n:0,want:new_num};
        let mut fr=[0u8;382];
        let name_len=key.1.len();
        p16(&mut fr,0,(6+name_len) as u16);p32(&mut fr,2,parent);
        p16(&mut fr,6,name.len() as u16);fr[8..8+name_len].copy_from_slice(key.1);
        let body=8+name_len;
        p16(&mut fr,body,2);p16(&mut fr,body+2,2);p32(&mut fr,body+8,id);
        p16(&mut fr,body+42,0o100644);
        let mut th=[0u8;144];
        p16(&mut th,0,6);p32(&mut th,2,id);p16(&mut th,8,4);
        p32(&mut th,12,parent);p16(&mut th,16,name.len() as u16);
        th[18..18+name_len].copy_from_slice(key.1);
        let mut insert_file=create;
        let mut insert_thread=create;
        for i in 0..old{
            let r=record(node,old,i)?;
            let a=decode(r)?;
            let current=(a.parent,a.name);
            if !create&&(cmp(key,current).is_eq()||(a.parent==id&&a.kind==4)){continue}
            if insert_file&&cmp(key,current).is_lt(){ b.append(&fr[..body+248])?;insert_file=false;}
            if insert_thread&&cmp((id,b""),current).is_lt(){b.append(&th[..18+name_len])?;insert_thread=false;}
            let at=b.append(r)?;
            if a.kind==1&&u32b(a.body,8)?==parent{p32(b.b,at+8+a.name.len()+4,valence);}
        }
        if insert_file{b.append(&fr[..body+248])?;}
        if insert_thread{b.append(&th[..18+name_len])?;}
        b.finish()?;
        let leaf=self.geo.physical_span(&self.catalog,off,EDIT_NODE as u64)?;
        let tree_records=self.geo.physical_span(&self.catalog,20,4)?;
        if leaf%512!=0||tree_records%512>508{return Err(Error::Unsupported)}
        Ok(EditPlan{leaf,tree_records,new_records:new_num as u32,files:count,
            next_id:if create{next.checked_add(1).ok_or(Error::Corrupt)?}else{next},id})
    }
}
