//! Bounded direct-link DHCPv4 client for an explicitly nominated server.
//! RFC 2131 and RFC 2132. No relay, renewal, DHCPDECLINE or fallback address.
use super::{admin, bounded, Nic, FRAME};
use crate::abi::errno;
use crate::arch::cpu::{cntpct_el0, read_cntfrq_el0};
use crate::drivers::virtio_rng::{self, Failure};

const FIXED: usize = 240;
const MIN_TX: usize = 300;
const COOKIE: [u8; 4] = [99, 130, 83, 99];
const ANY: [u8; 4] = [0; 4];
const BROADCAST: [u8; 4] = [255; 4];
const CLIENT: u16 = 68;
const SERVER: u16 = 67;
const MAX_LEASE_SECONDS: u32 = 604_800;

#[derive(Clone, Copy)]
pub(super) struct Lease {
    pub server: [u8; 4],
    pub ip: [u8; 4],
    pub prefix: u8,
    pub gateway: Option<[u8; 4]>,
    since: u64,
    ticks_per_sec: u64,
    ticks: u64,
}
impl Lease {
    pub(super) fn remaining(self) -> u32 {
        let ticks = self.ticks.saturating_sub(cntpct_el0().wrapping_sub(self.since));
        ticks.div_ceil(self.ticks_per_sec) as u32
    }
}
#[derive(Clone, Copy, Eq, PartialEq)]
struct Address { ip: [u8; 4], prefix: u8, gateway: Option<[u8; 4]> }
struct Offer { addr: Address, seconds: u32, sender: [u8; 6] }

pub(super) fn enabled() -> bool { option_env!("KITSUNE_DHCPV4") == Some("1") }

fn word(x: &[u8], i: usize) -> u16 { u16::from_be_bytes([x[i], x[i + 1]]) }
fn put(x: &mut [u8], i: usize, n: u16) { x[i..i + 2].copy_from_slice(&n.to_be_bytes()); }
fn dword(x: &[u8]) -> u32 { u32::from_be_bytes(x.try_into().expect("validated DHCP option width")) }
fn ip4(x: &[u8]) -> [u8; 4] { x.try_into().expect("validated IPv4 width") }
fn checksum(x: &[u8], mut sum: u32) -> u16 {
    for pair in x.chunks(2) { sum += u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]) as u32; }
    while sum > 65535 { sum = (sum & 65535) + (sum >> 16); }
    !(sum as u16)
}
fn pseudo(src: [u8; 4], dst: [u8; 4], len: usize) -> u32 {
    [word(&src, 0), word(&src, 2), word(&dst, 0), word(&dst, 2)]
        .into_iter().map(u32::from).sum::<u32>() + 17 + len as u32
}

fn transmit(nic: &mut Nic, xid: [u8; 4], select: Option<([u8; 4], [u8; 4])>) -> Result<(), i32> {
    let mut f = [0; 42 + MIN_TX];
    f[..6].fill(255);
    f[6..12].copy_from_slice(&nic.mac);
    put(&mut f, 12, 0x0800);
    f[14] = 0x45;
    put(&mut f, 16, (28 + MIN_TX) as u16);
    f[22] = 64; f[23] = 17;
    f[30..34].copy_from_slice(&BROADCAST);
    let cs = checksum(&f[14..34], 0);
    put(&mut f, 24, cs);
    put(&mut f, 34, CLIENT); put(&mut f, 36, SERVER);
    put(&mut f, 38, (8 + MIN_TX) as u16);
    let b = &mut f[42..];
    b[..3].copy_from_slice(&[1, 1, 6]); // BOOTREQUEST, Ethernet, MAC length
    b[4..8].copy_from_slice(&xid);
    put(b, 10, 0x8000); // unconfigured client requires a broadcast reply
    b[28..34].copy_from_slice(&nic.mac);
    b[236..240].copy_from_slice(&COOKIE);
    let mut at = FIXED;
    let kind = if select.is_some() { 3 } else { 1 };
    b[at..at+3].copy_from_slice(&[53, 1, kind]); at += 3;
    b[at..at+9].copy_from_slice(&[61, 7, 1, nic.mac[0], nic.mac[1], nic.mac[2],
        nic.mac[3], nic.mac[4], nic.mac[5]]); at += 9;
    if let Some((ip, server)) = select {
        b[at..at+2].copy_from_slice(&[50, 4]); b[at+2..at+6].copy_from_slice(&ip); at += 6;
        b[at..at+2].copy_from_slice(&[54, 4]); b[at+2..at+6].copy_from_slice(&server); at += 6;
    }
    b[at..at+5].copy_from_slice(&[55, 3, 1, 3, 51]); at += 5;
    b[at] = 255;
    let cs = checksum(&f[34..], pseudo(ANY, BROADCAST, 8 + MIN_TX));
    put(&mut f, 40, if cs == 0 { 65535 } else { cs });
    nic.tx(&f).map_err(admin::device_error)
}

enum Reply { Offer(Offer), Ack(Offer), Nak([u8; 6]) }

fn receive(f: &[u8], mac: [u8; 6], xid: [u8; 4], server: [u8; 4]) -> Option<Reply> {
    if f.len() < 42 + FIXED || f[..6] != [255; 6] || f[6] & 1 != 0
        || f[6..12] == [0; 6] || word(f, 12) != 0x0800 || f[14] != 0x45
        || f[22] == 0 || f[23] != 17 || word(f, 20) & !0x4000 != 0
        || f[26..30] != server || f[30..34] != BROADCAST || checksum(&f[14..34], 0) != 0
    { return None; }
    let n = word(f, 38) as usize;
    if n < 8 + FIXED || word(f, 16) as usize != 20 + n || 34 + n > f.len()
        || word(f, 34) != SERVER || word(f, 36) != CLIENT
        || word(f, 40) != 0 && checksum(&f[34..34+n], pseudo(server, BROADCAST, n)) != 0
    { return None; }
    let b = &f[42..34+n];
    if b[..4] != [2, 1, 6, 0] || b[4..8] != xid || b[24..28] != ANY || b[28..34] != mac
        || b[236..240] != COOKIE
    { return None; }
    let sender = f[6..12].try_into().ok()?;
    let (mut kind, mut id, mut mask, mut gateway, mut seconds) = (None, None, None, None, None);
    let mut client_id = false;
    let mut p = FIXED;
    let mut end = false;
    while p < b.len() {
        let t = b[p]; p += 1;
        if t == 0 { continue; }
        if t == 255 { end = true; break; }
        let len = *b.get(p)? as usize; p += 1;
        let v = b.get(p..p + len)?; p += len;
        match t {
            53 if len == 1 && kind.is_none() => kind = Some(v[0]),
            54 if len == 4 && id.is_none() => id = Some(ip4(v)),
            1 if len == 4 && mask.is_none() => mask = Some(dword(v)),
            3 if len == 4 && gateway.is_none() => gateway = Some(ip4(v)),
            51 if len == 4 && seconds.is_none() => seconds = Some(dword(v)),
            61 if len == 7 && !client_id && v[0] == 1 && v[1..] == mac => client_id = true,
            // In this minimal profile no overloaded option storage or duplicate
            // critical TLVs is accepted. Unknown bounded TLVs may be skipped.
            1 | 3 | 51 | 52 | 53 | 54 | 61 => return None,
            _ => {},
        }
    }
    if !end || id != Some(server) { return None; }
    let kind = kind?;
    if kind == 6 { return (b[16..20] == ANY).then_some(Reply::Nak(sender)); }
    let ip = ip4(&b[16..20]);
    let prefix = admin::lease_prefix(ip, mask?, server, gateway)?;
    let seconds = seconds?;
    if !(1..=MAX_LEASE_SECONDS).contains(&seconds) { return None; }
    let offer = Offer { addr: Address { ip, prefix, gateway }, seconds, sender };
    match kind { 2 => Some(Reply::Offer(offer)), 5 => Some(Reply::Ack(offer)), _ => None }
}

fn wait<T>(
    nic: &mut Nic, xid: [u8; 4], server: [u8; 4], mut phase: impl FnMut(Reply) -> Option<T>
) -> Result<T, i32> {
    let mut frame = [0; FRAME];
    let mut seen = Ok(None);
    bounded(|| {
        seen = nic.rx(&mut frame).map(|n|
            n.and_then(|n| receive(&frame[..n], nic.mac, xid, server)).and_then(&mut phase));
        !matches!(seen, Ok(None))
    });
    seen.map_err(admin::device_error)?.ok_or(errno::ETIMEDOUT)
}

pub(super) fn acquire(nic: &mut Nic, server: [u8; 4]) -> Result<Lease, i32> {
    let freq = read_cntfrq_el0();
    if freq == 0 { return Err(errno::EIO); }
    let mut xid = [0; 4];
    virtio_rng::fill_exact(&mut xid).map_err(|e|
        if e == Failure::Unavailable { errno::ENODEV } else { errno::EIO })?;
    transmit(nic, xid, None)?;
    let offer = wait(nic, xid, server, |r| match r { Reply::Offer(x) => Some(x), _ => None })?;
    let since = cntpct_el0(); // Lease elapsed time starts before transmission of REQUEST.
    transmit(nic, xid, Some((offer.addr.ip, server)))?;
    let ack = wait(nic, xid, server, |r| match r {
        Reply::Ack(x) if x.addr == offer.addr && x.sender == offer.sender => Some(Ok(x)),
        Reply::Nak(sender) if sender == offer.sender => Some(Err(errno::EADDRNOTAVAIL)),
        _ => None,
    })??;
    let ticks = freq.checked_mul(u64::from(ack.seconds)).ok_or(errno::EIO)?;
    Ok(Lease { server, ip: ack.addr.ip, prefix: ack.addr.prefix, gateway: ack.addr.gateway,
        since, ticks_per_sec: freq, ticks })
}
