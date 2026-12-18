//! Original bounded IPv4 datagram sockets over the opt-in en0 NIC.
//! One connected route and optional default gateway. No retransmission or fragmentation.
use super::{admin, FRAME};
use crate::abi::errno;
use crate::mm::uaccess::{range_has, Access};
use crate::syscall::{has_bsd, register_bsd, SyscallResult};
use crate::vfs;
const MAX: usize = 8;
const MAX_DATA: usize = 1472;
const DONTWAIT: u64 = 0x80;
const IP4: u16 = 0x0800;
const ARP: u16 = 0x0806;

#[derive(Clone, Copy)]
pub(super) struct Address { pub(super) ip: [u8; 4], pub(super) port: u16 }
const ANY: Address = Address { ip: [0; 4], port: 0 };
#[derive(Clone, Copy)]
struct Socket { live: bool, local: Address, source: Address, data: [u8; MAX_DATA], count: Option<usize> }
const EMPTY: Socket = Socket { live: false, local: ANY, source: ANY, data: [0; MAX_DATA], count: None };
static mut SOCKETS: [Socket; MAX] = [EMPTY; MAX];

fn sockets() -> &'static mut [Socket; MAX] {
    // All descriptor, UDP and hardware owners execute on the serial boot CPU
    // and no IRQ handler touches them. Never retain a borrow across NIC polling.
    unsafe { &mut *core::ptr::addr_of_mut!(SOCKETS) }
}
pub(super) fn clear_received() { for s in sockets() { s.count = None; } }
pub(crate) fn release(slot: u8) { sockets()[slot as usize] = EMPTY; }
pub(crate) fn allows(n: u32) -> bool { admin::enabled() && matches!(n, 29 | 32 | 97 | 104 | 133) }
pub(crate) fn install() {
    if !admin::enabled() { return; }
    assert!([29,32,97,104,133].into_iter().all(|n| !has_bsd(n)));
    register_bsd(29, recvfrom);
    register_bsd(32, getsockname);
    register_bsd(97, socket);
    register_bsd(104, bind);
    register_bsd(133, sendto);
}
pub(super) fn done(r: Result<u64,i32>) -> SyscallResult { match r { Ok(n) => SyscallResult::ok(n), Err(e) => SyscallResult::err(e) } }
fn socket(a: &[u64;8]) -> SyscallResult {
    done((|| {
        if a[0] as i32 != 2 { return Err(errno::EAFNOSUPPORT); }
        if a[1] as i32 == 1 && super::tcp::enabled() {
            if !matches!(a[2] as i32, 0 | 6) { return Err(errno::EPROTONOSUPPORT); }
            return super::tcp::create().map(|fd| fd as u64);
        }
        if a[1] as i32 != 2 { return Err(errno::ESOCKTNOSUPPORT); }
        if !matches!(a[2] as i32, 0 | 17) { return Err(errno::EPROTONOSUPPORT); }
        let i = sockets().iter().position(|s| !s.live).ok_or(errno::ENFILE)?;
        let fd = vfs::open_udp(i as u8)?;
        sockets()[i].live = true;
        Ok(fd as u64)
    })())
}
fn slot(fd: u64) -> Result<usize,i32> {
    let fd = fd as i32;
    vfs::udp_endpoint(fd).map(usize::from).ok_or_else(||
        if vfs::is_open(fd) { errno::ENOTSOCK } else { errno::EBADF })
}
pub(super) fn get16(x: &[u8], i: usize) -> u16 { u16::from_be_bytes([x[i],x[i+1]]) }
pub(super) fn put16(x: &mut [u8], i: usize, v: u16) { x[i..i+2].copy_from_slice(&v.to_be_bytes()); }
pub(super) fn address(addr: u64, n: u64) -> Result<Address,i32> {
    if n != 16 { return Err(errno::EINVAL); }
    let mut b = [0;16];
    if !admin::read(addr,&mut b) { return Err(errno::EFAULT); }
    if b[0] != 16 { return Err(errno::EINVAL); }
    if b[1] != 2 { return Err(errno::EAFNOSUPPORT); }
    Ok(Address { ip: [b[4],b[5],b[6],b[7]], port: get16(&b,2) })
}
fn choose(port: u16) -> Result<u16,i32> {
    let taken = |p| sockets().iter().any(|s| s.live && s.local.port == p);
    if port != 0 {
        // Fail closed until the dynamic effective-credential API is integrated.
        if port < 1024 { return Err(errno::EACCES); }
        return if taken(port) { Err(errno::EADDRINUSE) } else { Ok(port) };
    }
    // At most MAX total live slots, so MAX+1 candidates guarantees a free port.
    (49152..49153+MAX as u16).find(|&p| !taken(p)).ok_or(errno::EADDRINUSE)
}
fn bind(a: &[u64;8]) -> SyscallResult {
    done((|| {
        let i = slot(a[0])?;
        if sockets()[i].local.port != 0 { return Err(errno::EINVAL); }
        let mut x = address(a[1],a[2])?;
        if x.ip != [0;4] && admin::with_interface(|d| d.address()).ok() != Some(x.ip) {
            return Err(errno::EADDRNOTAVAIL);
        }
        x.port = choose(x.port)?;
        sockets()[i].local = x;
        Ok(0)
    })())
}
fn encode(a: Address) -> [u8;16] {
    let mut b=[0;16]; b[0]=16; b[1]=2; put16(&mut b,2,a.port); b[4..8].copy_from_slice(&a.ip); b
}
fn overlap(a: u64, n: u64, b: u64, m: u64) -> bool {
    n != 0 && m != 0 && a < b.saturating_add(m) && b < a.saturating_add(n)
}
fn out_address(out: u64, len: u64, data: u64, data_n: u64) -> Result<usize,i32> {
    let mut d=[0;4];
    if !admin::read(len,&mut d) || !range_has(len,4,Access::ReadWrite) { return Err(errno::EFAULT); }
    let n=(u32::from_le_bytes(d) as usize).min(16);
    if out==0 || !range_has(out,n as u64,Access::ReadWrite) ||
       overlap(out,n as u64,len,4) || overlap(out,n as u64,data,data_n) || overlap(len,4,data,data_n) {
        return Err(errno::EFAULT);
    }
    Ok(n)
}
fn put_address(out: u64, len: u64, x: Address, n: usize) -> Result<(),i32> {
    if !admin::write(out,&encode(x)[..n]) || !admin::write(len,&(n as u32).to_le_bytes()) {
        return Err(errno::EFAULT);
    }
    Ok(())
}
fn getsockname(a: &[u64;8]) -> SyscallResult {
    done((|| { let i=slot(a[0])?; let n=out_address(a[1],a[2],0,0)?;
               put_address(a[1],a[2],sockets()[i].local,n)?; Ok(0) })())
}

pub(super) fn sum(x: &[u8], mut v: u32) -> u16 {
    for c in x.chunks(2) { v += u16::from_be_bytes([c[0],*c.get(1).unwrap_or(&0)]) as u32; }
    while v > 65535 { v=(v & 65535)+(v >> 16); }
    !(v as u16)
}
fn pseudo(src: [u8;4], dst: [u8;4], n: usize) -> u32 {
    [get16(&src,0),get16(&src,2),get16(&dst,0),get16(&dst,2)].into_iter().map(u32::from).sum::<u32>()+17+n as u32
}
pub(super) fn ethernet(f: &mut [u8],src:[u8;6],dst:[u8;6],typ:u16) {
    f[..6].copy_from_slice(&dst); f[6..12].copy_from_slice(&src); put16(f,12,typ);
}
fn sendto(a: &[u64;8]) -> SyscallResult {
    if vfs::tcp_endpoint(a[0] as i32) {
        // Darwin MSG_NOSIGNAL selects the bounded TCP transport's actual
        // no-SIGPIPE behavior; do not accept arbitrary option flags.
        if !matches!(a[3] as u32, 0 | 0x80000) || a[4] != 0 || a[5] != 0 {
            return SyscallResult::err(errno::EOPNOTSUPP);
        }
        return crate::syscall::bsd::h_write(a);
    }
    done((|| {
        let i=slot(a[0])?;
        if a[3]!=0 { return Err(errno::EOPNOTSUPP); }
        if a[4]==0 { return Err(errno::EDESTADDRREQ); }
        if a[2]>MAX_DATA as u64 { return Err(errno::EMSGSIZE); }
        let dst=address(a[4],a[5])?;
        if dst.port==0 { return Err(errno::EINVAL); }
        let n=a[2] as usize;
        let mut f=[0;FRAME];
        if n!=0 && !admin::read(a[1],&mut f[42..42+n]) { return Err(errno::EFAULT); }
        let mut local=sockets()[i].local;
        admin::with_interface(|d| {
            let (ip,next_hop)=d.next_hop(dst.ip)?;
            if local.ip != [0;4] && local.ip != ip { return Err(errno::EADDRNOTAVAIL); }
            if local.port==0 {
                local.port=choose(0)?;
                sockets()[i].local=local;
            }
            let mac=d.resolve(next_hop).map_err(|e|
                if e==errno::ETIMEDOUT { errno::EHOSTUNREACH } else { e })?;
            d.link()?; // DHCP lease may expire during bounded ARP.
            ethernet(&mut f,d.nic.mac,mac,IP4);
            f[14]=0x45; put16(&mut f,16,(28+n) as u16); f[22]=64; f[23]=17;
            f[26..30].copy_from_slice(&ip); f[30..34].copy_from_slice(&dst.ip);
            let c=sum(&f[14..34],0); put16(&mut f,24,c);
            put16(&mut f,34,local.port); put16(&mut f,36,dst.port); put16(&mut f,38,(8+n) as u16);
            let c=sum(&f[34..42+n],pseudo(ip,dst.ip,8+n)); put16(&mut f,40,if c==0 { 65535 } else { c });
            d.nic.tx(&f[..60.max(42+n)]).map_err(admin::device_error)
        })?;
        Ok(n as u64)
    })())
}

// Called both during ARP resolution and from receive polling. A UDP frame is
// consumed only after the Ethernet, IPv4 and UDP headers are validated.
pub(super) fn ingest(local:[u8;4], mac:[u8;6], f:&[u8]) -> bool {
    if f.len() < 14 || get16(f,12)!=IP4 { return false; }
    if f.len()<42 || f[..6]!=mac || f[6]&1!=0 || f[6..12]==[0;6] ||
       f[14]!=0x45 || f[22]==0 || f[23]!=17 || get16(f,20)&!0x4000!=0 || f[30..34]!=local ||
       sum(&f[14..34],0)!=0 { return true; }
    let ip_n=get16(f,16) as usize;
    let udp_n=get16(f,38) as usize;
    if ip_n!=20+udp_n || !(8..=8+MAX_DATA).contains(&udp_n) || 14+ip_n>f.len() { return true; }
    let src=Address { ip:[f[26],f[27],f[28],f[29]], port:get16(f,34) };
    let port=get16(f,36);
    if !admin::unicast(src.ip) || src.ip==local || src.port==0 || port==0 { return true; }
    // RFC 768 permits zero checksum for IPv4 UDP, not for IPv6.
    if get16(f,40)!=0 && sum(&f[34..34+udp_n],pseudo(src.ip,local,udp_n))!=0 { return true; }
    if let Some(s)=sockets().iter_mut().find(|s| s.live && s.local.port==port &&
        (s.local.ip==[0;4] || s.local.ip==local)) {
        if s.count.is_none() {
            s.source=src; s.data[..udp_n-8].copy_from_slice(&f[42..34+udp_n]); s.count=Some(udp_n-8);
        }
    }
    true
}
fn pump(d: &mut admin::Interface, ip: [u8;4], frame: &mut [u8;FRAME]) -> Result<bool,i32> {
    let Some(n)=d.nic.rx(frame).map_err(admin::device_error)? else { return Ok(false); };
    let mac=d.nic.mac;
    let f=&frame[..n];
    if !ingest(ip,mac,f) && n>=42 && get16(f,12)==ARP &&
        (f[..6]==[255;6] || f[..6]==mac) && f[14..22]==[0,1,8,0,6,4,0,1] &&
        f[38..42]==ip && f[6..12]==f[22..28] && f[6]&1==0 && f[6..12]!=[0;6] {
        let peer=[f[28],f[29],f[30],f[31]];
        if d.neighbor(peer).is_ok() {
            let other=<[u8;6]>::try_from(&f[6..12]).unwrap();
            let mut a=[0;60]; ethernet(&mut a,mac,other,ARP);
            a[14..22].copy_from_slice(&[0,1,8,0,6,4,0,2]);
            a[22..28].copy_from_slice(&mac); a[28..32].copy_from_slice(&ip);
            a[32..38].copy_from_slice(&other); a[38..42].copy_from_slice(&peer);
            d.nic.tx(&a).map_err(admin::device_error)?;
        }
    }
    Ok(true)
}
fn recvfrom(a: &[u64;8]) -> SyscallResult {
    if vfs::tcp_endpoint(a[0] as i32) {
        if a[3] != 0 || a[4] != 0 || a[5] != 0 {
            return SyscallResult::err(errno::EOPNOTSUPP);
        }
        return crate::syscall::bsd::h_read(a);
    }
    done((|| {
        let i=slot(a[0])?;
        if a[3]&!DONTWAIT!=0 { return Err(errno::EOPNOTSUPP); }
        let cap=a[2].min(MAX_DATA as u64);
        if cap!=0 && !range_has(a[1],cap,Access::ReadWrite) { return Err(errno::EFAULT); }
        let peer_n=if a[4]!=0 { Some(out_address(a[4],a[5],a[1],cap)?) } else { None };
        let local=sockets()[i].local;
        if local.port==0 { return Err(errno::EAGAIN); }
        admin::with_interface(|d| {
            let ip=d.link()?;
            if local.ip!=[0;4] && local.ip!=ip { return Err(errno::EADDRNOTAVAIL); }
            if sockets()[i].count.is_none() {
                let mut f=[0;FRAME];
                if a[3]&DONTWAIT!=0 {
                    for _ in 0..MAX {
                        if !pump(d,ip,&mut f)? || sockets()[i].count.is_some() { break; }
                    }
                } else {
                    let mut error=None;
                    super::bounded(|| {
                        if let Err(e)=pump(d,ip,&mut f) { error=Some(e); }
                        error.is_some() || sockets()[i].count.is_some()
                    });
                    if let Some(e)=error { return Err(e); }
                }
            }
            d.link()?; // Close the lease-expiry race before releasing a datagram.
            Ok(())
        })?;
        let s=&mut sockets()[i];
        let n=s.count.ok_or(errno::EAGAIN)?.min(cap as usize);
        if n!=0 && !admin::write(a[1],&s.data[..n]) { return Err(errno::EFAULT); }
        if let Some(peer_n)=peer_n { put_address(a[4],a[5],s.source,peer_n)?; }
        s.count=None;
        Ok(n as u64)
    })())
}
