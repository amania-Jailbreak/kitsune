//! Single-board interface management via project-private named sysctl nodes.
//! EL1 boot and the single-CPU trap path are the only owners; no IRQ accesses the NIC.
use super::{dhcp, Error, Nic, FRAME};
use crate::abi::errno;
use crate::mm::{uaccess::{range_has, Access}, vm};
use crate::syscall::{proc, SyscallResult};

static mut INTERFACE: Option<Interface> = None;
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Config { up: bool, ip: [u8; 4], prefix: u8 }
pub(super) struct Interface { pub(super) nic: Nic, config: Option<Config>, gateway: Option<[u8; 4]>, lease: Option<dhcp::Lease> }

pub(crate) fn enabled() -> bool { option_env!("KITSUNE_NET_ADMIN") == Some("1") }
pub(super) fn attach(nic: Nic) {
    // Called once by exclusive boot discovery; static DMA and NIC live until halt.
    unsafe { *core::ptr::addr_of_mut!(INTERFACE) = Some(Interface { nic, config: None, gateway: None, lease: None }); }
}

fn authorized() -> bool {
    // This base has only boot-provisioned identity (uids otherwise all report zero).
    // Restrict control to the trusted configured init process, not its children
    // or any ordinary payload. Replace the UID accessor with effective UID when available.
    proc::is_system_initialization() && proc::current_pid() == 1 && proc::euid() == 0
}

pub(super) fn read(addr: u64, data: &mut [u8]) -> bool {
    range_has(addr, data.len() as u64, Access::Read) &&
        unsafe { vm::read_user(addr, data) } == Some(data.len())
}
pub(super) fn write(addr: u64, data: &[u8]) -> bool {
    range_has(addr, data.len() as u64, Access::ReadWrite) &&
        unsafe { vm::write_user(addr, data) } == Some(data.len())
}
fn error(n: i32) -> SyscallResult { SyscallResult::err(n) }

pub(super) fn unicast(ip: [u8; 4]) -> bool { (1..224).contains(&ip[0]) && ip[0] != 127 }
fn route(ip: [u8; 4], prefix: u8) -> Option<(u32, u32)> {
    if !unicast(ip) || !(1..=30).contains(&prefix) { return None; }
    let mask = u32::MAX << (32 - prefix);
    let n = u32::from_be_bytes(ip);
    let net = n & mask;
    (n != net && n != net | !mask).then_some((net, mask))
}

pub(crate) fn sysctl(name: &str, args: &[u64; 8]) -> Option<SyscallResult> {
    let arp = name == "kitsune.net.en0.arp";
    let gateway = name == "kitsune.net.en0.default_gateway";
    let dhcp = name == "kitsune.net.en0.dhcp";
    if !arp && !gateway && !dhcp && name != "kitsune.net.en0" { return None; }
    let [_, _, out, len, new, n, ..] = *args;
    if !enabled() || dhcp && !dhcp::enabled() { return Some(error(errno::ENOENT)); }

    let writing = new != 0 || n != 0;
    if (writing || arp) && !authorized() { return Some(error(errno::EPERM)); }
    // No combined write/read: a failed user copy must not leave unintended effects.
    if writing && (out != 0 || len != 0 || new == 0) || arp && !writing {
        return Some(error(errno::EINVAL));
    }
    let nic = unsafe { (&mut *core::ptr::addr_of_mut!(INTERFACE)).as_mut() };
    let Some(i) = nic else { return Some(error(errno::ENODEV)); };
    if !i.nic.live() { return Some(error(errno::EIO)); }
    i.expire();

    Some(if dhcp {
        match i.dhcp_ctl(out, len, new, n, writing) {
            Ok(()) => SyscallResult::ok(0),
            Err(e) => error(e),
        }
    } else if gateway {
        match i.gateway_ctl(out, len, new, n, writing) {
            Ok(()) => SyscallResult::ok(0),
            Err(e) => error(e),
        }
    } else if arp {
        if n != 4 { return Some(error(errno::EINVAL)); }
        let mut peer = [0; 4];
        if !read(new, &mut peer) { return Some(error(errno::EFAULT)); }
        i.arp(peer)
    } else if writing {
        if n != 8 { return Some(error(errno::EINVAL)); }
        let mut x = [0; 8];
        if !read(new, &mut x) { return Some(error(errno::EFAULT)); }
        let ip = [x[4], x[5], x[6], x[7]];
        if x[0] != 1 || x[1] > 1 || x[3] != 0 || route(ip, x[2]).is_none() {
            return Some(error(errno::EINVAL));
        }
        i.configure(Some(Config { up: x[1] == 1, ip, prefix: x[2] }));
        SyscallResult::ok(0)
    } else {
        if !range_has(len, 8, Access::ReadWrite) { return Some(error(errno::EFAULT)); }
        let mut size = [0; 8];
        if !read(len, &mut size) { return Some(error(errno::EFAULT)); }
        if out != 0 && u64::from_le_bytes(size) < 20 { return Some(error(errno::ENOMEM)); }
        let Ok((mac, carrier)) = i.nic.config() else { return Some(error(errno::EIO)); };
        let mut state = [0; 20];
        state[0] = 1;
        state[2] = match carrier { None => 0, Some(false) => 1, Some(true) => 2 };
        state[8..14].copy_from_slice(&mac);
        state[14..16].copy_from_slice(&1500u16.to_le_bytes());
        if let Some(c) = i.config {
            state[1] = u8::from(c.up);
            state[3] = c.prefix;
            state[4..8].copy_from_slice(&c.ip);
            let (net, _) = route(c.ip, c.prefix).expect("validated interface configuration");
            state[16..20].copy_from_slice(&net.to_be_bytes());
        }
        if out != 0 && (!range_has(out, 20, Access::ReadWrite)
            || out < len.saturating_add(8) && len < out.saturating_add(20))
        { return Some(error(errno::EFAULT)); }
        if out != 0 && !write(out, &state) || !write(len, &20u64.to_le_bytes()) {
            return Some(error(errno::EFAULT));
        }
        SyscallResult::ok(0)
    })
}

pub(super) fn with_interface<T>(f: impl FnOnce(&mut Interface) -> Result<T, i32>) -> Result<T, i32> {
    // No teardown/rebinding and no nested access under the single-CPU trap owner.
    let i = unsafe { (&mut *core::ptr::addr_of_mut!(INTERFACE)).as_mut() }.ok_or(errno::ENODEV)?;
    if !i.nic.live() { return Err(errno::EIO); }
    i.expire();
    f(i)
}

impl Interface {
    pub(super) fn address(&self) -> Result<[u8; 4], i32> {
        self.config.map(|c| c.ip).ok_or(errno::EADDRNOTAVAIL)
    }
    pub(super) fn link(&self) -> Result<[u8; 4], i32> {
        let c = self.config.filter(|c| c.up).ok_or(errno::ENETDOWN)?;
        if self.lease.is_some_and(|l| l.remaining() == 0) { return Err(errno::ENETDOWN); }
        if self.nic.config().map_err(device_error)?.1 == Some(false) { return Err(errno::ENETDOWN); }
        Ok(c.ip)
    }
    fn configure(&mut self, config: Option<Config>) {
        if self.config != config {
            self.gateway = None;
            self.lease = None;
            super::udp::clear_received();
            self.config = config;
        }
    }

    fn expire(&mut self) {
        if self.lease.is_some_and(|l| l.remaining() == 0) {
            self.configure(None);
        }
    }

    fn dhcp_ctl(&mut self, out: u64, len: u64, input: u64, n: u64, writing: bool) -> Result<(), i32> {
        if !writing {
            let mut status = [0; 16];
            if let Some(lease) = self.lease {
                status[0] = 1;
                status[4..8].copy_from_slice(&lease.server);
                status[8..12].copy_from_slice(&lease.remaining().to_le_bytes());
                status[12..16].copy_from_slice(&lease.ip);
            }
            return publish(out, len, &status);
        }
        if n != 4 { return Err(errno::EINVAL); }
        let mut server = [0; 4];
        if !read(input, &mut server) { return Err(errno::EFAULT); }
        if !unicast(server) { return Err(errno::EINVAL); }
        if self.nic.config().map_err(device_error)?.1 == Some(false) { return Err(errno::ENETDOWN); }
        let choice = dhcp::acquire(&mut self.nic, server)?;
        if choice.remaining() == 0 { return Err(errno::ETIMEDOUT); }
        let new = Config { up: true, ip: choice.ip, prefix: choice.prefix };
        // Lease validated both before REQUEST and at ACK; commit atomically.
        super::udp::clear_received();
        self.config = Some(new);
        self.gateway = choice.gateway;
        self.lease = Some(choice);
        Ok(())
    }

    fn on_link(c: Config, target: [u8; 4]) -> bool {
        let (net, mask) = route(c.ip, c.prefix).expect("validated interface configuration");
        let d = u32::from_be_bytes(target);
        unicast(target) && target != c.ip && d & mask == net && d != net && d != net | !mask
    }

    pub(super) fn neighbor(&self, target: [u8; 4]) -> Result<[u8; 4], i32> {
        let local = self.link()?;
        if !Self::on_link(self.config.expect("link returns a configured interface"), target) {
            return Err(errno::ENETUNREACH);
        }
        Ok(local)
    }

    pub(super) fn next_hop(&self, target: [u8; 4]) -> Result<([u8; 4], [u8; 4]), i32> {
        let local = self.link()?;
        let c = self.config.expect("link returns a configured interface");
        if Self::on_link(c, target) { return Ok((local, target)); }
        let (net, mask) = route(c.ip, c.prefix).expect("validated interface configuration");
        // Do not pass same-subnet network/broadcast/self, multicast, loopback or
        // IPv4 link-local destinations to the default gateway.
        if !unicast(target) || u32::from_be_bytes(target) & mask == net
            || target[..2] == [169, 254]
        {
            return Err(errno::ENETUNREACH);
        }
        let gateway = self.gateway.filter(|&g| Self::on_link(c, g)).ok_or(errno::ENETUNREACH)?;
        Ok((local, gateway))
    }

    fn gateway_ctl(&mut self, out: u64, len: u64, input: u64, n: u64, writing: bool) -> Result<(), i32> {
        if writing {
            if n != 4 { return Err(errno::EINVAL); }
            let mut b = [0; 4];
            if !read(input, &mut b) { return Err(errno::EFAULT); }
            let proposed = if b == [0; 4] {
                None
            } else {
                let c = self.config.filter(|c| c.up).ok_or(errno::ENETDOWN)?;
                if !Self::on_link(c, b) { return Err(errno::ENETUNREACH); }
                Some(b)
            };
            if self.gateway != proposed {
                self.gateway = proposed;
                super::udp::clear_received();
            }
            return Ok(());
        }
        publish(out, len, &self.gateway.unwrap_or([0; 4]))
    }

    fn arp(&mut self, target: [u8; 4]) -> SyscallResult {
        match self.resolve(target) {
            Ok(_) => SyscallResult::ok(0),
            Err(e) => error(e),
        }
    }
    pub(super) fn resolve(&mut self, target: [u8; 4]) -> Result<[u8; 6], i32> {
        self.arp_start(target)?;
        let mut result=Ok(None);
        super::bounded(|| {
            result=self.arp_step(target);
            !matches!(result,Ok(None))
        });
        result?.ok_or(errno::ETIMEDOUT)
    }
    pub(super) fn arp_start(&mut self,target:[u8;4])->Result<(),i32>{
        let local = self.neighbor(target)?;
        let mac = self.nic.mac;
        let mut arp = [0; 60];
        arp[..6].fill(0xff);
        arp[6..12].copy_from_slice(&mac);
        arp[12..22].copy_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
        arp[22..28].copy_from_slice(&mac);
        arp[28..32].copy_from_slice(&local);
        arp[38..42].copy_from_slice(&target);
        self.nic.tx(&arp).map_err(device_error)?;
        Ok(())
    }
    pub(super) fn arp_step(&mut self,target:[u8;4])->Result<Option<[u8;6]>,i32>{
        let local=self.neighbor(target)?;
        let mac=self.nic.mac;
        let mut frame=[0;FRAME];
        let Some(len)=self.nic.rx(&mut frame).map_err(device_error)? else{return Ok(None)};
        if super::udp::ingest(local,mac,&frame[..len]){return Ok(None)}
        Ok((len>=42&&frame[..6]==mac&&frame[12..22]==[8,6,0,1,8,0,6,4,0,2]&&
            frame[28..32]==target&&frame[32..38]==mac&&frame[38..42]==local&&
            frame[6..12]==frame[22..28]&&frame[6..12]!=[0;6]&&frame[6]&1==0)
            .then(|| <[u8;6]>::try_from(&frame[6..12]).unwrap()))
    }
}

/// Common old/oldlenp publication for fixed-size network management records.
fn publish(out: u64, len: u64, data: &[u8]) -> Result<(), i32> {
    let n = data.len() as u64;
    let mut size = [0; 8];
    if !range_has(len, 8, Access::ReadWrite) || !read(len, &mut size) { return Err(errno::EFAULT); }
    if out != 0 {
        if u64::from_le_bytes(size) < n { return Err(errno::ENOMEM); }
        if !range_has(out, n, Access::ReadWrite) ||
            out < len.saturating_add(8) && len < out.saturating_add(n)
        { return Err(errno::EFAULT); }
        if !write(out, data) { return Err(errno::EFAULT); }
    }
    if !write(len, &n.to_le_bytes()) { return Err(errno::EFAULT); }
    Ok(())
}

/// Validate a direct-link lease using the same rules as manual ifreq/route.
pub(super) fn lease_prefix(ip: [u8; 4], mask: u32, server: [u8; 4], gateway: Option<[u8; 4]>) -> Option<u8> {
    let prefix = mask.leading_ones() as u8;
    let (_, proper) = route(ip, prefix)?;
    let c = Config { up: true, ip, prefix };
    (proper == mask && Interface::on_link(c, server)
        && gateway.is_none_or(|g| Interface::on_link(c, g))).then_some(prefix)
}

pub(super) fn device_error(e: Error) -> i32 {
    match e {
        Error::Timeout => errno::ETIMEDOUT,
        _ => errno::EIO,
    }
}

// Standard 64-bit Darwin IPv4 ifreq subset. Facts: exported arm64 ioctl
// command values, interface flags, and public ifreq/ifaliasreq layout.
const FLAGS: u64 = 0xc020_6911;
const ADDR: u64 = 0xc020_6921;
const MASK: u64 = 0xc020_6925;
const MTU: u64 = 0xc020_6933;
const BRD: u64 = 0xc020_6923;
const SET_FLAGS: u64 = 0x8020_6910;
const ADD_ADDR: u64 = 0x8040_691a;
const DEL_ADDR: u64 = 0x8020_6919;
const UP: u16 = 1;
const FIXED_FLAGS: u16 = 2 | 0x40 | 0x800; // BROADCAST, RUNNING, SIMPLEX

fn ipv4(bytes: &[u8]) -> Result<[u8; 4], i32> {
    if bytes[0] != 16 || bytes[2..4] != [0; 2] { return Err(errno::EINVAL); }
    if bytes[1] != 2 { return Err(errno::EAFNOSUPPORT); }
    Ok(bytes[4..8].try_into().expect("IPv4 width"))
}

fn sockaddr(bytes: &mut [u8], ip: [u8; 4]) {
    bytes[0] = 16;
    bytes[1] = 2;
    bytes[4..8].copy_from_slice(&ip);
}

pub(crate) fn ioctl(req: u64, addr: u64) -> SyscallResult {
    let mut bytes = [0; 64];
    let mutate = matches!(req, SET_FLAGS | ADD_ADDR | DEL_ADDR);
    if !mutate && !matches!(req, FLAGS | ADDR | MASK | MTU | BRD) {
        return error(errno::ENOTTY);
    }
    if mutate && !authorized() { return error(errno::EPERM); }
    let n = if req == ADD_ADDR { 64 } else { 32 };
    if !read(addr, &mut bytes[..n]) { return error(errno::EFAULT); }
    if &bytes[..4] != b"en0\0" { return error(errno::ENXIO); }
    if !mutate && !range_has(addr, n as u64, Access::ReadWrite) {
        return error(errno::EFAULT);
    }

    let result = with_interface(|i| {
        let flags = FIXED_FLAGS | if i.config.is_some_and(|c| c.up) { UP } else { 0 };
        match req {
            ADD_ADDR => {
                let ip = ipv4(&bytes[16..32])?;
                let mask = u32::from_be_bytes(ipv4(&bytes[48..64])?);
                let prefix = mask.leading_ones() as u8;
                let (network, required_mask) = route(ip, prefix).ok_or(errno::EINVAL)?;
                if mask != required_mask { return Err(errno::EINVAL); }
                if bytes[32..48] != [0; 16] &&
                    u32::from_be_bytes(ipv4(&bytes[32..48])?) != (network | !mask)
                {
                    return Err(errno::EINVAL);
                }
                // One primary IPv4 address, not a silent replacement for multi-address aliasing.
                if i.config.is_some_and(|c| c.ip != ip) { return Err(errno::EADDRINUSE); }
                i.configure(Some(Config { up: flags & UP != 0, ip, prefix }));
            }
            DEL_ADDR => {
                let ip = ipv4(&bytes[16..32])?;
                if !i.config.is_some_and(|c| c.ip == ip) { return Err(errno::EADDRNOTAVAIL); }
                i.configure(None);
            }
            SET_FLAGS => {
                let new_flags = u16::from_le_bytes([bytes[16], bytes[17]]);
                if new_flags & !UP != flags & !UP { return Err(errno::EOPNOTSUPP); }
                let mut c = i.config.ok_or(errno::EADDRNOTAVAIL)?;
                c.up = new_flags & UP != 0;
                i.configure(Some(c));
            }
            _ => {
                bytes[16..32].fill(0);
                match req {
                    FLAGS => bytes[16..18].copy_from_slice(&flags.to_le_bytes()),
                    MTU => bytes[16..20].copy_from_slice(&1500i32.to_le_bytes()),
                    ADDR | MASK | BRD => {
                        let c = i.config.ok_or(errno::EADDRNOTAVAIL)?;
                        let (network, mask) = route(c.ip, c.prefix).ok_or(errno::EIO)?;
                        let ip = match req {
                            ADDR => c.ip,
                            MASK => mask.to_be_bytes(),
                            _ => (network | !mask).to_be_bytes(),
                        };
                        sockaddr(&mut bytes[16..32], ip);
                    }
                    _ => unreachable!(),
                }
                if !write(addr, &bytes[..n]) { return Err(errno::EFAULT); }
            }
        }
        Ok(())
    });
    match result { Ok(()) => SyscallResult::ok(0), Err(e) => error(e) }
}
