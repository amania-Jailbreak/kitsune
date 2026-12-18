//! Known QEMU fixture only. This is not a general allocator or NIC driver.
//! Licence: MIT OR Apache-2.0.

use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, Ordering};
use crate::mm::{desc::PAGE_SIZE, module};

const BAR_PAGE: u64 = 0x1000_0000; // First page of the verified PCI memory range.
const PAGE: u64 = PAGE_SIZE as u64;
const DECODE: u16 = 0b111; // I/O, memory, bus master.
const MEMORY: u16 = 0b010;
const FIXTURE_MAC: [u8; 6] = [2, 0x4b, 0x49, 0x54, 0x53, 0x55];
static RESERVED: AtomicBool = AtomicBool::new(false);

pub(super) fn verify(config: u64) {
    if RESERVED.swap(true, Ordering::Acquire) { return; }
    // Only the vetted slot's single ECAM page gets a temporary RW mapping.
    let result = unsafe {
        match module::ioremap(config, PAGE) {
            Some(c) => {
                check(c);
                module::iounmap(c, PAGE)
            }
            None => false,
        }
    };
    RESERVED.store(false, Ordering::Release);
    crate::println!("[rtl8139-resource] config-unmap={} reservation-released=true", result);
}

unsafe fn check(c: u64) {
    let read32 = |off| u32::from_le(read_volatile((c + off) as *const u32));
    let command = || u16::from_le(read_volatile((c + 4) as *const u16));
    let write_command = |bits: u16| write_volatile((c + 4) as *mut u16, bits.to_le());
    let write_bar = |value: u32| write_volatile((c + 0x14) as *mut u32, value.to_le());
    let old_command = command();
    let old_bar = read32(0x14);
    if read32(0) != 0x8139_10ec || read32(8) != 0x0200_0020 || old_command & DECODE != 0
        || old_bar != 0 || read32(0x10) != 1
        || (0x18..=0x24).step_by(4).any(|off| read32(off) != 0) || read32(0x30) != 0
    {
        crate::println!("[rtl8139-resource] refused active/incompatible config; no config write");
        return;
    }
    let Some(view) = module::ioremap_readonly(BAR_PAGE, PAGE) else {
        crate::println!("[rtl8139-resource] refused device mapping; no config write");
        return;
    };
    // BAR1 is fixed-size 0x100 on this exact emulator function; never probe
    // size by writing all ones. No device data register is written.
    write_bar(BAR_PAGE as u32);
    let mut matched = false;
    if read32(0x14) == BAR_PAGE as u32 {
        write_command(old_command | MEMORY);
        if command() == old_command | MEMORY {
            let mac: [u8; 6] = core::array::from_fn(|i| read_volatile((view + i as u64) as *const u8));
            let txconfig = u32::from_le(read_volatile((view + 0x40) as *const u32));
            matched = mac == FIXTURE_MAC && txconfig != u32::MAX && txconfig != 0;
            crate::println!("[rtl8139-resource] MAC={:02x?} TxConfig={:#010x} fixture-match={} mem-only=true",
                mac, txconfig, matched);
        }
    }
    // Cleanup for success and all readback failures. Use a command halfword:
    // a dword could clear write-one-to-clear bits in the adjacent PCI status.
    write_command(old_command);
    write_bar(old_bar);
    let restored = command() == old_command && read32(0x14) == old_bar;
    let unmapped = module::iounmap(view, PAGE);
    crate::println!("[rtl8139-resource] {} restored={} device-unmap={} command={:#06x} BAR1={:#010x}",
        if matched && restored && unmapped { "PASS" } else { "FAILED" },
        restored, unmapped, command(), read32(0x14));
}
