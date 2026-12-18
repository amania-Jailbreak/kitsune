//! Read-only QEMU virt PCI root-bus discovery; not a PCI driver.
//! Licence: MIT OR Apache-2.0.

use core::{ptr::read_volatile, slice};
use crate::mm::module;

const FDT: usize = 0x4000_0000;
const FDT_LIMIT: usize = 0x80000; // Never read into the kernel image.
const ECAM: u64 = 0x3f00_0000;
const WINDOW: u64 = 0x0100_0000;
const BUS_BYTES: u64 = 0x0010_0000;

fn number(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

fn string(b: &[u8], at: usize) -> Option<&[u8]> {
    let tail = b.get(at..)?;
    tail.get(..tail.iter().position(|&x| x == 0)?)
}

/// Accept exactly one direct-child PCI host with root 2-cell addresses/sizes,
/// the selected QEMU low ECAM layout and buses 0..15. Never use DTB-controlled
/// offsets as independent MMIO addresses.
fn match_layout(b: &[u8]) -> Option<bool> {
    if number(b, 0)? != 0xd00d_feed || number(b, 20)? < 17 { return None; }
    let s = number(b, 8)? as usize;
    let names = number(b, 12)? as usize;
    let strings = b.get(names..names.checked_add(number(b, 32)? as usize)?)?;
    let tree = b.get(s..s.checked_add(number(b, 36)? as usize)?)?;
    let mut at = 0;
    let mut depth = 0usize;
    let mut root_addr = None;
    let mut root_size = None;
    let mut compatible = false;
    let mut reg = None;
    let mut bus = None;
    let mut hosts = 0;
    let mut address = None;
    let mut size = None;
    let mut range_valid = false;
    let mut resource = false;
    loop {
        let op = number(tree, at)?;
        at += 4;
        match op {
            1 => {
                let name = string(tree, at)?;
                if depth == 0 && (at != 4 || !name.is_empty()) { return None; }
                at = (at.checked_add(name.len() + 4)?) & !3;
                depth = depth.checked_add(1)?;
                if depth == 2 {
                    compatible = false; reg = None; bus = None;
                    address = None; size = None; range_valid = false;
                }
            }
            2 => {
                if depth == 2 && compatible {
                    hosts += 1;
                    if reg != Some((ECAM, WINDOW)) || bus != Some((0, 15)) { return None; }
                    resource = address == Some(3) && size == Some(2) && range_valid;
                }
                depth = depth.checked_sub(1)?;
            }
            3 => {
                let len = number(tree, at)? as usize;
                let name = string(strings, number(tree, at + 4)? as usize)?;
                at += 8;
                let value = tree.get(at..at.checked_add(len)?)?;
                at = at.checked_add(len + 3)? & !3;
                match (depth, name) {
                    (1, b"#address-cells") if len == 4 => root_addr = number(value, 0),
                    (1, b"#size-cells") if len == 4 => root_size = number(value, 0),
                    (2, b"compatible") => {
                        compatible = value.last() == Some(&0)
                            && value.split(|&x| x == 0).any(|x| x == b"pci-host-ecam-generic");
                    }
                    (2, b"reg") if len == 16 => {
                        let cell64 = |i| Some((u64::from(number(value, i)?) << 32)
                            | u64::from(number(value, i + 4)?));
                        reg = Some((cell64(0)?, cell64(8)?));
                    }
                    (2, b"bus-range") if len == 8 => bus = Some((number(value, 0)?, number(value, 4)?)),
                    (2, b"#address-cells") if len == 4 => address = number(value, 0),
                    (2, b"#size-cells") if len == 4 => size = number(value, 0),
                    (2, b"ranges") if len % 28 == 0 => {
                        let mut low = 0;
                        let mut exact = false;
                        for range in value.chunks_exact(28) {
                            if number(range, 0)? == 0x0200_0000 {
                                low += 1;
                                exact = number(range, 4)? == 0 && number(range, 8)? == 0x1000_0000
                                    && number(range, 12)? == 0 && number(range, 16)? == 0x1000_0000
                                    && number(range, 20)? == 0 && number(range, 24)? == 0x2eff_0000;
                            }
                        }
                        range_valid = low == 1 && exact;
                    }
                    _ => {}
                }
            }
            4 => {}
            9 => return (depth == 0 && hosts == 1 && root_addr == Some(2) && root_size == Some(2)).then_some(resource),
            _ => return None,
        }
    }
}

fn read_dtb() -> Option<&'static [u8]> {
    // AArch64 QEMU virt ELF/bare-metal boot places the DTB at start of RAM.
    // This prefix and bounded blob lie wholly within mapped kernel RAM.
    let header = unsafe { slice::from_raw_parts(FDT as *const u8, 40) };
    if number(header, 0)? != 0xd00d_feed { return None; }
    let len = number(header, 4)? as usize;
    if len < 40 { return None; }
    // QEMU can report a padded one-MiB totalsize; only the bounded prefix
    // before the ELF image is trusted. Structure and strings must fit it.
    Some(unsafe { slice::from_raw_parts(FDT as *const u8, len.min(FDT_LIMIT)) })
}

pub fn probe() {
    let Some(_verified_resource) = read_dtb().and_then(match_layout) else {
        let magic = u32::from_be(unsafe { read_volatile(FDT as *const u32) });
        crate::println!("[pci-discovery] unsupported DTB/ECAM profile (FDT magic {:#010x}); no MMIO access", magic);
        return;
    };
    let Some(va) = (unsafe { module::ioremap_readonly(ECAM, BUS_BYTES) }) else {
        crate::println!("[pci-discovery] FAIL: cannot map bus 0 read-only");
        return;
    };
    crate::println!("[pci-discovery] DTB ECAM={:#x}+{:#x}; bus 0 mapped EL1 RO", ECAM, WINDOW);
    let mut seen = 0;
    let mut rtl = 0;
    let mut _root_host = false;
    let mut _fixture = false;
    for device in 0..32 {
        let mut max_function = 1;
        for function in 0..8 {
            if function >= max_function { break; }
            let base = va + (device << 15) + (function << 12);
            let read = |offset| u32::from_le(unsafe { read_volatile((base + offset) as *const u32) });
            let ids = read(0);
            if ids as u16 == 0xffff { continue; }
            let class = read(8) >> 8;
            let header = (read(12) >> 16) as u8;
            if function == 0 && header & 0x80 != 0 { max_function = 8; }
            seen += 1;
            if ids == 0x8139_10ec && class >> 8 == 0x0200 { rtl += 1; }
            if device == 0 && function == 0 && ids == 0x0008_1b36 && class == 0x060000 && header == 0 {
                _root_host = true;
            }
            if device == 2 && function == 0 && ids == 0x8139_10ec && class == 0x020000 && header == 0 {
                _fixture = true;
            }
            crate::println!("[pci-discovery] 00:{:02x}.{} {:04x}:{:04x} class={:06x} hdr={:02x}",
                device, function, ids as u16, ids >> 16, class, header);
        }
    }
    let unmapped = unsafe { module::iounmap(va, BUS_BYTES) };
    crate::println!("[pci-discovery] bus0 functions={} rtl8139={} unmap={}", seen, rtl, unmapped);
    #[cfg(feature = "rtl8139-resource-probe")]
    if _verified_resource && _root_host && _fixture && seen == 2 && unmapped {
        super::rtl8139_resource::verify(ECAM + (2 << 15));
    } else {
        crate::println!("[rtl8139-resource] refused window/topology; no config write");
    }
}
