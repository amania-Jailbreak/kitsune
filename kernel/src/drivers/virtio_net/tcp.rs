//! One active IPv4 TCP connection, original bounded RFC 9293 subset.
//! Stop-and-wait writes, in-order receive, no listening or retransmission.
use super::{admin::{self, Interface}, bounded, udp, Nic, FRAME};
use crate::abi::errno;
use crate::drivers::virtio_rng::{self, Failure};
use crate::mm::uaccess::{range_has, Access};
use crate::syscall::{has_bsd, register_bsd, SyscallResult};
use crate::vfs;
use udp::{Address, get16, put16, sum};

const MAX: usize = 512;
const SYN: u8 = 2;
const ACK: u8 = 16;
const RST: u8 = 4;
const PSH: u8 = 8;
const FIN: u8 = 1;

struct Slot { held: bool, flow: Option<Flow>, failure: Option<i32>, connect_error: bool, pending: Option<Pending>, socket_error: Option<i32>, connect_ready: bool }
static mut SLOT: Slot = Slot { held: false, flow: None, failure: None, connect_error:false, pending:None, socket_error:None, connect_ready:false };
fn slot() -> &'static mut Slot {
    // Networking and descriptor operations are serialized by the single boot
    // CPU's syscall path. No timer/packet IRQ manipulates this state.
    unsafe { &mut *core::ptr::addr_of_mut!(SLOT) }
}
pub(super) fn enabled() -> bool { admin::enabled() && option_env!("KITSUNE_TCP_ACTIVE") == Some("1") }
pub(crate) fn allows(n: u32) -> bool { enabled() && matches!(n,98|118|134) }
pub(crate) fn install() {
    if enabled() {
        assert!(!has_bsd(98) && !has_bsd(134));
        register_bsd(98,connect);
        register_bsd(118,getsockopt);
        register_bsd(134,shutdown);
    }
}
pub(super) fn create() -> Result<i32,i32> {
    if slot().held { return Err(errno::ENOBUFS); }
    let fd=vfs::open_tcp()?;
    slot().held=true;
    Ok(fd)
}
fn fd_ok(fd: u64) -> Result<(),i32> {
    let fd=fd as i32;
    if vfs::tcp_endpoint(fd) { return Ok(()); }
    if vfs::udp_endpoint(fd).is_some() { return Err(errno::EOPNOTSUPP); }
    Err(if vfs::is_open(fd) { errno::ENOTSOCK } else { errno::EBADF })
}
pub(crate) fn release() {
    let s=slot();
    if let Some(f)=s.flow.take() {
        // Explicit shutdown(1) does the bounded FIN path. Closing an active
        // or half-finished flow without completing it aborts, best effort.
        if s.failure.is_none() && !(f.write_fin && f.peer_fin && f.una==f.nxt) {
            let _=admin::with_interface(|d| {
                f.route(d)?;
                f.emit(&mut d.nic,RST|ACK,f.nxt,&[])
            });
        }
    }
    *s=Slot { held:false,flow:None,failure:None, connect_error:false, pending:None, socket_error:None, connect_ready:false };
}

struct Flow {
    local: Address,
    remote: Address,
    next_hop: [u8;4],
    remote_mac: [u8;6],
    una: u32,
    nxt: u32,
    rcv: u32,
    win: usize,
    peer_mss: usize,
    write_fin: bool,
    peer_fin: bool,
    data: [u8;MAX],
    count: usize,
    flight_started: Option<u64>,
}
struct Segment<'a> { seq:u32, ack:u32, flags:u8, window:u16, mss:Option<u16>, body:&'a [u8] }
fn dword(d:&[u8],i:usize)->u32 { u32::from_be_bytes(d[i..i+4].try_into().expect("TCP bounds checked")) }
fn dput(d:&mut [u8],i:usize,v:u32){d[i..i+4].copy_from_slice(&v.to_be_bytes());}
fn pseudo(src:[u8;4],dst:[u8;4],n:usize)->u32 {
    [get16(&src,0),get16(&src,2),get16(&dst,0),get16(&dst,2)].into_iter().map(u32::from).sum::<u32>()+6+n as u32
}
impl Flow {
    fn route(&self,d:&Interface)->Result<(),i32>{
        let (ip,hop)=d.next_hop(self.remote.ip)?;
        if ip!=self.local.ip || hop!=self.next_hop { return Err(errno::ENETRESET); }
        Ok(())
    }
    fn emit(&self,nic:&mut Nic,flags:u8,seq:u32,body:&[u8])->Result<(),i32>{
        let h=if flags==SYN {24} else {20};
        let l=h+body.len();
        let mut f=[0;FRAME];
        udp::ethernet(&mut f,nic.mac,self.remote_mac,0x0800);
        f[14]=0x45; f[22]=64; f[23]=6;
        put16(&mut f,16,(20+l) as u16);
        put16(&mut f,20,0x4000);
        f[26..30].copy_from_slice(&self.local.ip);
        f[30..34].copy_from_slice(&self.remote.ip);
        let ck=sum(&f[14..34],0);put16(&mut f,24,ck);
        let t=&mut f[34..34+l];
        put16(t,0,self.local.port);put16(t,2,self.remote.port);
        dput(t,4,seq);dput(t,8,if flags&ACK!=0 {self.rcv} else {0});
        t[12]=((h/4) as u8)<<4;t[13]=flags;
        put16(t,14,(MAX-self.count) as u16);
        if h==24 {t[20..24].copy_from_slice(&[2,4,2,0]);}
        t[h..].copy_from_slice(body);
        let ck=sum(t,pseudo(self.local.ip,self.remote.ip,l));put16(t,16,ck);
        nic.tx(&f[..60.max(34+l)]).map_err(admin::device_error)
    }
    fn segment<'a>(&self,nic:&Nic,f:&'a [u8])->Option<Segment<'a>> {
        if f.len()<54||f[..6]!=nic.mac||f[6..12]!=self.remote_mac||get16(f,12)!=0x0800||
           f[14]!=0x45||f[22]==0||f[23]!=6||get16(f,20)&!0x4000!=0||
           f[26..30]!=self.remote.ip||f[30..34]!=self.local.ip||sum(&f[14..34],0)!=0 {return None;}
        let n=get16(f,16) as usize;
        if n<40||14+n>f.len(){return None;}
        let t=&f[34..14+n];let h=(t[12]>>4) as usize*4;
        if h<20||h>t.len()||t[12]&15!=0||t[13]&!(SYN|ACK|RST|PSH|FIN)!=0||
           get16(t,0)!=self.remote.port||get16(t,2)!=self.local.port||
           sum(t,pseudo(self.remote.ip,self.local.ip,t.len()))!=0 {return None;}
        let mut mss=None;let mut i=20;
        while i<h {
            let kind=t[i]; i+=1;
            if kind==0 {break;}
            if kind==1 {continue;}
            let n=*t.get(i)?;
            if n<2||i+n as usize-1>h {return None;}
            if kind==2 {
                if n!=4||mss.is_some()||t[13]&SYN==0{return None;}
                let v=get16(t,i+1);if v==0{return None;}mss=Some(v);
            }
            i+=n as usize-1;
        }
        Some(Segment {seq:dword(t,4),ack:dword(t,8),flags:t[13],window:get16(t,14),mss,body:&t[h..]})
    }
    fn established_rx(&mut self,nic:&mut Nic,s:Segment<'_>)->Result<(),i32>{
        // Strict stop-and-wait: acknowledge only the current in-flight byte
        // range, and accept data/FIN only at precisely RCV.NXT.
        if s.seq!=self.rcv {return Ok(());}
        if s.flags&RST!=0 {
            if s.body.is_empty() && matches!(s.flags,RST|20) &&
               (s.flags&ACK==0||s.ack==self.una||s.ack==self.nxt) {return Err(errno::ECONNRESET);}
            return Ok(());
        }
        if s.flags&ACK==0||s.flags&SYN!=0||
           (s.ack!=self.una&&s.ack!=self.nxt)||
           s.body.len()>MAX-self.count ||
           self.peer_fin && (!s.body.is_empty()||s.flags&FIN!=0)
        {return Ok(());}
        self.una=s.ack;
        if self.una==self.nxt{self.flight_started=None;}
        self.win=s.window as usize;
        let n=s.body.len();
        if n!=0 {
            self.data[self.count..self.count+n].copy_from_slice(s.body);
            self.count+=n;self.rcv=self.rcv.wrapping_add(n as u32);
        }
        if s.flags&FIN!=0 {self.peer_fin=true;self.rcv=self.rcv.wrapping_add(1);}
        if n!=0||s.flags&FIN!=0 {self.emit(nic,ACK,self.nxt,&[])?;}
        Ok(())
    }
    fn pump(&mut self,nic:&mut Nic,frame:&mut [u8;FRAME])->Result<(),i32>{
        if let Some(n)=nic.rx(frame).map_err(admin::device_error)? {
            if let Some(s)=self.segment(nic,&frame[..n]) {
                self.established_rx(nic,s)?;
            } else {
                udp::ingest(self.local.ip,nic.mac,&frame[..n]);
            }
        }
        Ok(())
    }
    fn scan(&mut self,nic:&mut Nic)->Result<(),i32>{
        let mut frame=[0;FRAME];
        for _ in 0..8{self.pump(nic,&mut frame)?;}
        if self.flight_started.is_some_and(expired){return Err(errno::ETIMEDOUT)}
        Ok(())
    }
    fn wait(&mut self,nic:&mut Nic,ready:impl Fn(&Self)->bool)->Result<bool,i32>{
        if ready(self) {return Ok(true);}
        let mut error=None; let mut frame=[0;FRAME];
        let ready=bounded(|| {
            error=self.pump(nic,&mut frame).err();
            error.is_some()||ready(self)
        });
        if let Some(e)=error {return Err(e);}
        Ok(ready)
    }
}

fn connect(a:&[u64;8])->SyscallResult {
    udp::done((|| {
        fd_ok(a[0])?;
        if slot().pending.is_some(){return Err(errno::EALREADY)}
        if slot().flow.is_some() {return Err(errno::EISCONN);}
        let remote=udp::address(a[1],a[2])?;
        if remote.port==0 {return Err(errno::EINVAL);}
        let mut random=[0;6];
        virtio_rng::fill_exact(&mut random).map_err(|e|
            if e==Failure::Unavailable{errno::ENODEV}else{errno::EIO})?;
        let port=49152+(get16(&random,4)&16383);
        let isn=dword(&random,0);
        virtio_rng::erase(&mut random);
        if vfs::tcp_nonblocking(a[0] as i32) {
            let pending=admin::with_interface(|d|{
                let (ip,hop)=d.next_hop(remote.ip)?;
                d.link()?;
                d.arp_start(hop)?;
                Ok(Pending{flow:Flow{local:Address{ip,port},remote,next_hop:hop,remote_mac:[0;6],
                    una:isn,nxt:isn.wrapping_add(1),rcv:0,win:0,peer_mss:536,
                    write_fin:false,peer_fin:false,data:[0;MAX],count:0,flight_started:None},
                    syn:false,start:crate::arch::cpu::cntpct_el0()})
            })?;
            let s=slot();
            s.pending=Some(pending);s.connect_error=false;s.socket_error=None;s.connect_ready=false;
            return Err(errno::EINPROGRESS)
        }
        let flow=admin::with_interface(|d| {
            let (ip,hop)=d.next_hop(remote.ip)?;
            let mac=d.resolve(hop).map_err(|e|if e==errno::ETIMEDOUT{errno::EHOSTUNREACH}else{e})?;
            d.link()?;
            let mut f=Flow { local:Address{ip,port},remote,next_hop:hop,remote_mac:mac,
                una:isn,nxt:isn.wrapping_add(1),rcv:0,win:0,peer_mss:536,
                write_fin:false,peer_fin:false,data:[0;MAX],count:0,flight_started:None };
            f.emit(&mut d.nic,SYN,isn,&[])?;
            let mut frame=[0;FRAME];let mut failure=None;let mut accepted=false;
            bounded(||{
                match d.nic.rx(&mut frame) {
                    Ok(Some(n)) => {
                        if let Some(seg)=f.segment(&d.nic,&frame[..n]) {
                            if seg.ack==f.nxt&&seg.body.is_empty(){
                                if seg.flags==RST|ACK{failure=Some(errno::ECONNREFUSED);}
                                else if seg.flags==SYN|ACK {
                                    f.rcv=seg.seq.wrapping_add(1);f.una=f.nxt;
                                    f.win=seg.window as usize;
                                    f.peer_mss=seg.mss.unwrap_or(536) as usize;
                                    accepted=true;
                                }
                            }
                        } else {udp::ingest(f.local.ip,d.nic.mac,&frame[..n]);}
                    }
                    Ok(None)=>{},
                    Err(e)=>failure=Some(admin::device_error(e)),
                }
                accepted||failure.is_some()
            });
            if let Some(e)=failure{return Err(e);}
            if !accepted{return Err(errno::ETIMEDOUT);}
            f.route(d)?;
            f.emit(&mut d.nic,ACK,f.nxt,&[])?;
            Ok(f)
        });
        match flow {
            Ok(flow)=>{slot().flow=Some(flow);slot().connect_error=false;slot().socket_error=None;}
            Err(error)=>{
                slot().connect_error=true;slot().socket_error=Some(error);
                return Err(error);
            }
        }
        Ok(0)
    })())
}
fn use_flow<T>(handle:impl FnOnce(&mut Flow,&mut Interface)->Result<T,i32>)->Result<T,i32>{
    let s=slot();
    if let Some(e)=s.failure {return Err(e);}
    if s.pending.is_some(){return Err(errno::EAGAIN)}
    let f=s.flow.as_mut().ok_or(errno::ENOTCONN)?;
    let r=admin::with_interface(|d|{f.route(d)?;handle(f,d)});
    if matches!(r,Err(errno::ECONNRESET|errno::ENETRESET|errno::EIO|errno::ETIMEDOUT)){
        s.failure=r.as_ref().err().copied();s.socket_error=s.failure;
    }
    r
}
pub(crate) fn write(addr:u64,count:u64,nonblock:bool)->SyscallResult {
    udp::done(use_flow(|f,d| {
        if f.write_fin {return Err(errno::EPIPE);}
        if count==0 {return Ok(0);}
        if nonblock {
            f.scan(&mut d.nic)?;
            if f.una!=f.nxt||f.win==0{return Err(errno::EAGAIN)}
        } else if f.una!=f.nxt && !f.wait(&mut d.nic,|f|f.una==f.nxt)?{
            return Err(errno::ETIMEDOUT)
        }
        if f.win==0&&!f.wait(&mut d.nic,|f|f.win!=0)?{return Err(errno::EAGAIN);}
        let n=count.min(MAX.min(f.win).min(f.peer_mss) as u64) as usize;
        let mut data=[0;MAX];
        if !admin::read(addr,&mut data[..n]){return Err(errno::EFAULT);}
        f.route(d)?;
        let start=f.nxt;f.nxt=f.nxt.wrapping_add(n as u32);
        f.emit(&mut d.nic,ACK|PSH,start,&data[..n])?;
        if nonblock {
            f.flight_started=Some(crate::arch::cpu::cntpct_el0());
        } else if !f.wait(&mut d.nic,|f|f.una==f.nxt)? {return Err(errno::ETIMEDOUT);}
        Ok(n as u64)
    }))
}
pub(crate) fn read(addr:u64,count:u64,nonblock:bool)->SyscallResult {
    udp::done(use_flow(|f,d| {
        if count==0 {return Ok(0);}
        let cap=count.min(MAX as u64);
        if !range_has(addr,cap,Access::ReadWrite){return Err(errno::EFAULT);}
        if nonblock{
            f.scan(&mut d.nic)?;
            if f.count==0&&!f.peer_fin{return Err(errno::EAGAIN)}
        } else if !f.wait(&mut d.nic,|f|f.count!=0||f.peer_fin)?{return Err(errno::EAGAIN);}
        f.route(d)?;
        let n=f.count.min(cap as usize);
        if n==0 {return Ok(0);}
        if !admin::write(addr,&f.data[..n]){return Err(errno::EFAULT);}
        f.data.copy_within(n..f.count,0);f.count-=n;
        // Data were delivered; don't contradict successful copy if a window
        // update send fails. The next operation observes the NIC failure.
        let _=f.emit(&mut d.nic,ACK,f.nxt,&[]);
        Ok(n as u64)
    }))
}
fn shutdown(a:&[u64;8])->SyscallResult {
    udp::done((|| {
        fd_ok(a[0])?;
        if a[1] as i32!=1{return Err(errno::EOPNOTSUPP);}
        use_flow(|f,d| {
            if !f.write_fin && f.una!=f.nxt && !f.wait(&mut d.nic,|f|f.una==f.nxt)? {
                return Err(errno::ETIMEDOUT);
            }
            if !f.write_fin {
                f.write_fin=true;
                let seq=f.nxt;f.nxt=f.nxt.wrapping_add(1);
                f.emit(&mut d.nic,FIN|ACK,seq,&[])?;
            }
            if !f.wait(&mut d.nic,|f|f.una==f.nxt)?{return Err(errno::ETIMEDOUT);}
            Ok(0)
        })
    })())
}

// Scan a bounded batch already available to the polled virtio device. This
// shares the receive/ACK path with read/write; it never waits for a datagram.
pub(crate) fn poll(events:u16)->Result<u16,i32>{
    if !enabled() || !slot().held {return Err(errno::ENOTSUP)}
    drive_pending();
    if slot().failure.is_some(){return Ok(0x8)} // POLLERR
    if slot().flow.is_none(){return Ok(if slot().connect_error {0x8} else {0})}
    let connect_ready=slot().connect_ready;
    let result=use_flow(|f,d| {
        f.scan(&mut d.nic)?;
        let mut ready=0;
        if f.count!=0||f.peer_fin {ready|=events&0x41;} // data or read EOF
        if connect_ready || !f.write_fin && f.una==f.nxt && f.win!=0 {ready|=events&0x4;}
        if f.peer_fin&&f.write_fin&&f.una==f.nxt{ready|=0x10;}
        Ok(ready)
    });
    if slot().failure.is_some(){Ok(0x8)}else{result}
}

struct Pending { flow:Flow, syn:bool, start:u64 }
fn expired(start:u64)->bool{
    crate::arch::cpu::cntpct_el0().wrapping_sub(start)>=crate::arch::cpu::ticks_per_ms().saturating_mul(500)
}
// The application drives readiness with poll; a single call scans a bounded
// batch of device completions and never waits on a peer.
fn drive_pending(){
    let Some(mut p)=slot().pending.take() else{return};
    let r=admin::with_interface(|d| {
        p.flow.route(d)?;
        if expired(p.start){return Err(if p.syn{errno::ETIMEDOUT}else{errno::EHOSTUNREACH})}
        if !p.syn {
            for _ in 0..8 {
                if let Some(mac)=d.arp_step(p.flow.next_hop)? {
                    p.flow.remote_mac=mac;
                    p.flow.emit(&mut d.nic,SYN,p.flow.una,&[])?;
                    p.syn=true;p.start=crate::arch::cpu::cntpct_el0();
                    break;
                }
            }
            return Ok(false)
        }
        let mut frame=[0;FRAME];
        for _ in 0..8{
            let Some(n)=d.nic.rx(&mut frame).map_err(admin::device_error)? else{break};
            let Some(seg)=p.flow.segment(&d.nic,&frame[..n]) else{
                udp::ingest(p.flow.local.ip,d.nic.mac,&frame[..n]);continue
            };
            if seg.ack!=p.flow.nxt||!seg.body.is_empty(){continue}
            if seg.flags==RST|ACK{return Err(errno::ECONNREFUSED)}
            if seg.flags!=SYN|ACK{continue}
            p.flow.rcv=seg.seq.wrapping_add(1);p.flow.una=p.flow.nxt;
            p.flow.win=seg.window as usize;p.flow.peer_mss=seg.mss.unwrap_or(536) as usize;
            p.flow.emit(&mut d.nic,ACK,p.flow.nxt,&[])?;
            return Ok(true)
        }
        Ok(false)
    });
    let s=slot();
    match r {
        Ok(true)=>{s.flow=Some(p.flow);s.connect_ready=true;}
        Ok(false)=>s.pending=Some(p),
        Err(e)=>{s.connect_error=true;s.socket_error=Some(e)}
    }
}
// Darwin SOL_SOCKET/SO_ERROR publishes an int with a 32-bit socklen_t.
fn getsockopt(a:&[u64;8])->SyscallResult{
    udp::done((||{
        fd_ok(a[0])?;
        if a[1] as i32!=0xffff || a[2] as i32!=0x1007{return Err(errno::ENOPROTOOPT)}
        let mut size=[0;4];
        if !range_has(a[4],4,Access::ReadWrite) || !admin::read(a[4],&mut size) ||
           !range_has(a[3],4,Access::ReadWrite){return Err(errno::EFAULT)}
        if u32::from_le_bytes(size)<4 || a[3].abs_diff(a[4])<4{return Err(errno::EINVAL)}
        drive_pending();
        if slot().pending.is_some(){return Err(errno::EINPROGRESS)}
        let error=slot().socket_error.unwrap_or(0);
        if !admin::write(a[3],&error.to_le_bytes())||!admin::write(a[4],&4u32.to_le_bytes()){
            return Err(errno::EFAULT)
        }
        slot().socket_error=None;slot().connect_ready=false;
        Ok(0)
    })())
}
