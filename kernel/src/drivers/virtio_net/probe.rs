//! Explicit opt-in fixture only; not a general-purpose IP stack.
use super::{bounded, Error, Nic, FRAME};
const IP: [u8; 4] = [192, 0, 2, 2];
const PEER: [u8; 4] = [192, 0, 2, 1];
const SRC: u16 = 49152;
const DST: u16 = 49153;
const PING: &[u8] = b"kitsune-udp-ping";
const PONG: &[u8] = b"kitsune-udp-pong";

fn get16(x: &[u8], i: usize) -> u16 { u16::from_be_bytes([x[i], x[i + 1]]) }
fn put16(x: &mut [u8], i: usize, word: u16) { x[i..i + 2].copy_from_slice(&word.to_be_bytes()); }
fn checksum(x: &[u8], mut sum: u32) -> u16 {
    for chunk in x.chunks(2) { sum += u16::from_be_bytes([chunk[0], *chunk.get(1).unwrap_or(&0)]) as u32; }
    while sum > 65535 { sum = (sum & 65535) + (sum >> 16); }
    !(sum as u16)
}
fn pseudo() -> u32 {
    u32::from(get16(&IP, 0)) + u32::from(get16(&IP, 2)) +
    u32::from(get16(&PEER, 0)) + u32::from(get16(&PEER, 2)) + 17
}
fn eth(f: &mut [u8], dst: [u8; 6], src: [u8; 6], typ: u16) {
    f[..6].copy_from_slice(&dst);
    f[6..12].copy_from_slice(&src);
    put16(f, 12, typ);
}
fn receive<T>(nic: &mut Nic, mut decode: impl FnMut(&[u8]) -> Option<T>) -> Result<T, Error> {
    let mut buffer = [0; FRAME];
    let mut value = Ok(None);
    bounded(|| {
        value = nic.rx(&mut buffer).map(|n| n.and_then(|n| decode(&buffer[..n])));
        !matches!(value, Ok(None))
    });
    value?.ok_or(Error::Timeout)
}

pub(super) fn exchange(nic: &mut Nic) -> Result<(), Error> {
    let mac = nic.mac;
    let mut arp = [0; 60];
    eth(&mut arp, [0xff; 6], mac, 0x0806);
    arp[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
    arp[22..28].copy_from_slice(&mac);
    arp[28..32].copy_from_slice(&IP);
    arp[38..42].copy_from_slice(&PEER);
    nic.tx(&arp)?;
    let other = receive(nic, |f| {
        if f.len() < 42 || f[..6] != mac || f[12..22] != [8, 6, 0, 1, 8, 0, 6, 4, 0, 2] ||
            f[28..32] != PEER || f[32..38] != mac || f[38..42] != IP ||
            f[6..12] != f[22..28] || f[6] & 1 != 0 || f[6..12] == [0; 6] { return None; }
        <[u8; 6]>::try_from(&f[6..12]).ok()
    })?;
    crate::println!("[net] ARP reply peer={:02x?}", other);

    const UDP_LEN: usize = 8 + PING.len();
    let mut f = [0; 60];
    eth(&mut f, other, mac, 0x0800);
    f[14] = 0x45;
    put16(&mut f, 16, (20 + UDP_LEN) as u16);
    f[22] = 64;
    f[23] = 17;
    f[26..30].copy_from_slice(&IP);
    f[30..34].copy_from_slice(&PEER);
    let ipcheck = checksum(&f[14..34], 0);
    put16(&mut f, 24, ipcheck);
    put16(&mut f, 34, SRC);
    put16(&mut f, 36, DST);
    put16(&mut f, 38, UDP_LEN as u16);
    f[42..42 + PING.len()].copy_from_slice(PING);
    let udpcheck = checksum(&f[34..34 + UDP_LEN], pseudo() + UDP_LEN as u32);
    put16(&mut f, 40, if udpcheck == 0 { 65535 } else { udpcheck });
    nic.tx(&f)?;
    receive(nic, |f| {
        if f.len() < 42 || f[..6] != mac || f[6..12] != other ||
            get16(f, 12) != 0x0800 || f[14] != 0x45 || f[22] == 0 || f[23] != 17 ||
            get16(f, 20) & !0x4000 != 0 || f[26..30] != PEER || f[30..34] != IP ||
            checksum(&f[14..34], 0) != 0 { return None; }
        let ip_len = get16(f, 16) as usize;
        let udp_len = get16(f, 38) as usize;
        if ip_len != 20 + udp_len || udp_len != 8 + PONG.len() || 14 + ip_len > f.len() ||
            get16(f, 34) != DST || get16(f, 36) != SRC || get16(f, 40) == 0 ||
            checksum(&f[34..34 + udp_len], pseudo() + udp_len as u32) != 0 ||
            &f[42..34 + udp_len] != PONG { return None; }
        Some(())
    })
}
