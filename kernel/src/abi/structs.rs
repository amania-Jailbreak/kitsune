//! Exact `#[repr(C)]` ABI structures for arm64 (LP64).
//!
//! Offset/size tables are transcribed from the specs:
//!   abi_structs.jsonl, macho_loader.jsonl, mach_ipc_vm.jsonl.
//! Each struct ends with a `const _: () = assert!(...)` block that pins the
//! size and every documented field offset, so a layout regression is a compile
//! error, not a boot-time surprise.
//!
//! Licence: MIT OR Apache-2.0.

#![allow(non_camel_case_types)]

use core::ffi::{c_char, c_void};

// ===========================================================================
// Basic scalar aliases (arm64 LP64)
// ===========================================================================
pub type natural_t = u32;
pub type mach_msg_timeout_t = natural_t;
pub type mach_vm_address_t = u64;
pub type vm_map_address_t = u64;
pub type user_addr_t = u64;
pub type user_size_t = u64;
pub type user_ssize_t = i64;
pub type off_t = i64;
pub type pid_t = i32;
pub type uid_t = u32;
pub type gid_t = u32;
pub type id_t = u32;
pub type caddr_t = u64; // treated as a user pointer value
pub type mach_port_name_t = u32;

// ===========================================================================
// BSD: stat64  (size 144, align 8)
// ===========================================================================
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Stat64 {
    pub st_dev: u32,      // 0
    pub st_mode: u16,     // 4
    pub st_nlink: u16,    // 6
    pub st_ino: u64,      // 8
    pub st_uid: u32,      // 16
    pub st_gid: u32,      // 20
    pub st_rdev: u32,     // 24
    pub _pad0: u32,       // 28  (align st_atimespec to 8)
    pub st_atimespec: Timespec,    // 32
    pub st_mtimespec: Timespec,    // 48
    pub st_ctimespec: Timespec,    // 64
    pub st_birthtimespec: Timespec,// 80
    pub st_size: i64,     // 96
    pub st_blocks: i64,   // 104
    pub st_blksize: u32,  // 112
    pub st_flags: u32,    // 116
    pub st_gen: u32,      // 120
    pub st_lspare: u32,   // 124
    pub st_qspare: [i64; 2], // 128..(16)
}

const _: () = {
    use core::mem::{offset_of, size_of, align_of};
    assert!(size_of::<Stat64>() == 144);
    assert!(align_of::<Stat64>() == 8);
    assert!(offset_of!(Stat64, st_dev) == 0);
    assert!(offset_of!(Stat64, st_mode) == 4);
    assert!(offset_of!(Stat64, st_nlink) == 6);
    assert!(offset_of!(Stat64, st_ino) == 8);
    assert!(offset_of!(Stat64, st_uid) == 16);
    assert!(offset_of!(Stat64, st_gid) == 20);
    assert!(offset_of!(Stat64, st_rdev) == 24);
    assert!(offset_of!(Stat64, st_atimespec) == 32);
    assert!(offset_of!(Stat64, st_mtimespec) == 48);
    assert!(offset_of!(Stat64, st_ctimespec) == 64);
    assert!(offset_of!(Stat64, st_birthtimespec) == 80);
    assert!(offset_of!(Stat64, st_size) == 96);
    assert!(offset_of!(Stat64, st_blocks) == 104);
    assert!(offset_of!(Stat64, st_blksize) == 112);
    assert!(offset_of!(Stat64, st_flags) == 116);
    assert!(offset_of!(Stat64, st_gen) == 120);
    assert!(offset_of!(Stat64, st_lspare) == 124);
    assert!(offset_of!(Stat64, st_qspare) == 128);
};

// ===========================================================================
// BSD: iovec (size 16, align 8)
// ===========================================================================
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IoVec {
    pub iov_base: u64, // 0
    pub iov_len: u64,  // 8
}
const _: () = {
    use core::mem::{offset_of, size_of, align_of};
    assert!(size_of::<IoVec>() == 16);
    assert!(align_of::<IoVec>() == 8);
    assert!(offset_of!(IoVec, iov_base) == 0);
    assert!(offset_of!(IoVec, iov_len) == 8);
};

// ===========================================================================
// BSD: timespec (size 16, align 8)
// ===========================================================================
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Timespec {
    pub tv_sec: i64,  // 0
    pub tv_nsec: i64, // 8
}
const _: () = {
    use core::mem::{offset_of, size_of, align_of};
    assert!(size_of::<Timespec>() == 16);
    assert!(align_of::<Timespec>() == 8);
    assert!(offset_of!(Timespec, tv_sec) == 0);
    assert!(offset_of!(Timespec, tv_nsec) == 8);
};

// ===========================================================================
// BSD: timeval (size 16, align 8)  — tv_usec is 4 bytes with 4-byte tail pad
// ===========================================================================
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Timeval {
    pub tv_sec: i64,  // 0
    pub tv_usec: i32, // 8
    pub __pad: i32,   // 12
}
const _: () = {
    use core::mem::{offset_of, size_of, align_of};
    assert!(size_of::<Timeval>() == 16);
    assert!(align_of::<Timeval>() == 8);
    assert!(offset_of!(Timeval, tv_sec) == 0);
    assert!(offset_of!(Timeval, tv_usec) == 8);
    assert!(offset_of!(Timeval, __pad) == 12);
};

// ===========================================================================
// Mach IPC: mach_msg_header_t (size 24, align 4)
// ===========================================================================
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MachMsgHeader {
    pub msgh_bits: u32,          // 0
    pub msgh_size: u32,          // 4
    pub msgh_remote_port: u32,   // 8
    pub msgh_local_port: u32,    // 12
    pub msgh_voucher_port: u32,  // 16
    pub msgh_id: u32,            // 20
}
const _: () = {
    use core::mem::{offset_of, size_of, align_of};
    assert!(size_of::<MachMsgHeader>() == 24);
    assert!(align_of::<MachMsgHeader>() == 4);
    assert!(offset_of!(MachMsgHeader, msgh_bits) == 0);
    assert!(offset_of!(MachMsgHeader, msgh_size) == 4);
    assert!(offset_of!(MachMsgHeader, msgh_remote_port) == 8);
    assert!(offset_of!(MachMsgHeader, msgh_local_port) == 12);
    assert!(offset_of!(MachMsgHeader, msgh_voucher_port) == 16);
    assert!(offset_of!(MachMsgHeader, msgh_id) == 20);
};

// ===========================================================================
// Mach IPC: mach_msg_body_t (size 4, align 4)
// ===========================================================================
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MachMsgBody {
    pub msgh_descriptor_count: u32,
}
const _: () = assert!(core::mem::size_of::<MachMsgBody>() == 4);

// ===========================================================================
// Mach IPC: port descriptor (size 12 user / 16 kernel, align 4)
//   name:u32 ; bits = pad2:16 | disposition:8 | type:8 ; (kernel) pad_end:u32
// ===========================================================================
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MachMsgPortDescriptor {
    pub name: u32,        // 0
    /// pad2:16 | disposition:8 | type:8
    pub bits: u32,        // 4
    pub pad_end: u32,     // 8 (kernel padding to 16B rounded layout)
}
const _: () = {
    use core::mem::{offset_of, size_of, align_of};
    assert!(size_of::<MachMsgPortDescriptor>() == 12);
    assert!(align_of::<MachMsgPortDescriptor>() == 4);
    assert!(offset_of!(MachMsgPortDescriptor, name) == 0);
    assert!(offset_of!(MachMsgPortDescriptor, bits) == 4);
    assert!(offset_of!(MachMsgPortDescriptor, pad_end) == 8);
};

impl MachMsgPortDescriptor {
    #[inline]
    pub fn descriptor_type(&self) -> u8 {
        (self.bits >> 24) as u8
    }
    #[inline]
    pub fn disposition(&self) -> u8 {
        (self.bits >> 16) as u8
    }
}

// ===========================================================================
// Mach IPC: OOL descriptor (size 16, align 8)
//   address:u64 ; bits = deallocate:8|copy:8|pad1:8|type:8 ; size:u32
// ===========================================================================
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MachMsgOolDescriptor {
    pub address: u64, // 0
    pub bits: u32,    // 8
    pub size: u32,    // 12
}
const _: () = {
    use core::mem::{offset_of, size_of, align_of};
    assert!(size_of::<MachMsgOolDescriptor>() == 16);
    assert!(align_of::<MachMsgOolDescriptor>() == 8);
    assert!(offset_of!(MachMsgOolDescriptor, address) == 0);
    assert!(offset_of!(MachMsgOolDescriptor, bits) == 8);
    assert!(offset_of!(MachMsgOolDescriptor, size) == 12);
};

impl MachMsgOolDescriptor {
    #[inline]
    pub fn descriptor_type(&self) -> u8 {
        (self.bits >> 24) as u8
    }
    #[inline]
    pub fn deallocate(&self) -> bool {
        (self.bits & 0x1) != 0
    }
    #[inline]
    pub fn copy(&self) -> u8 {
        ((self.bits >> 8) & 0x3) as u8
    }
}

// ===========================================================================
// Mach-O: mach_header_64 (size 32, align 4)
// ===========================================================================
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MachHeader64 {
    pub magic: u32,      // 0
    pub cputype: u32,    // 4
    pub cpusubtype: u32, // 8
    pub filetype: u32,   // 12
    pub ncmds: u32,      // 16
    pub sizeofcmds: u32, // 20
    pub flags: u32,      // 24
    pub reserved: u32,   // 28
}
const _: () = {
    use core::mem::{offset_of, size_of, align_of};
    assert!(size_of::<MachHeader64>() == 32);
    assert!(align_of::<MachHeader64>() == 4);
    assert!(offset_of!(MachHeader64, magic) == 0);
    assert!(offset_of!(MachHeader64, cputype) == 4);
    assert!(offset_of!(MachHeader64, cpusubtype) == 8);
    assert!(offset_of!(MachHeader64, filetype) == 12);
    assert!(offset_of!(MachHeader64, ncmds) == 16);
    assert!(offset_of!(MachHeader64, sizeofcmds) == 20);
    assert!(offset_of!(MachHeader64, flags) == 24);
    assert!(offset_of!(MachHeader64, reserved) == 28);
};

// ===========================================================================
// Mach-O: load_command (size 8, align 4)
// ===========================================================================
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LoadCommand {
    pub cmd: u32,      // 0
    pub cmdsize: u32,  // 4
}
const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<LoadCommand>() == 8);
    assert!(offset_of!(LoadCommand, cmd) == 0);
    assert!(offset_of!(LoadCommand, cmdsize) == 4);
};

// ===========================================================================
// Mach-O: segment_command_64 (size 72, align 8)
// ===========================================================================
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SegmentCommand64 {
    pub cmd: u32,             // 0
    pub cmdsize: u32,         // 4
    pub segname: [u8; 16],    // 8
    pub vmaddr: u64,          // 24
    pub vmsize: u64,          // 32
    pub fileoff: u64,         // 40
    pub filesize: u64,        // 48
    pub maxprot: i32,         // 56
    pub initprot: i32,        // 60
    pub nsects: u32,          // 64
    pub flags: u32,           // 68
}
const _: () = {
    use core::mem::{offset_of, size_of, align_of};
    assert!(size_of::<SegmentCommand64>() == 72);
    assert!(align_of::<SegmentCommand64>() == 8);
    assert!(offset_of!(SegmentCommand64, cmd) == 0);
    assert!(offset_of!(SegmentCommand64, cmdsize) == 4);
    assert!(offset_of!(SegmentCommand64, segname) == 8);
    assert!(offset_of!(SegmentCommand64, vmaddr) == 24);
    assert!(offset_of!(SegmentCommand64, vmsize) == 32);
    assert!(offset_of!(SegmentCommand64, fileoff) == 40);
    assert!(offset_of!(SegmentCommand64, filesize) == 48);
    assert!(offset_of!(SegmentCommand64, maxprot) == 56);
    assert!(offset_of!(SegmentCommand64, initprot) == 60);
    assert!(offset_of!(SegmentCommand64, nsects) == 64);
    assert!(offset_of!(SegmentCommand64, flags) == 68);
};

impl SegmentCommand64 {
    /// Read the NUL-terminated segment name as a `&str` (best-effort).
    pub fn name(&self) -> &str {
        let end = self
            .segname
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.segname.len());
        core::str::from_utf8(&self.segname[..end]).unwrap_or("<invalid>")
    }
}

// ===========================================================================
// Mach-O: section_64 (size 80, align 8)
// ===========================================================================
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Section64 {
    pub sectname: [u8; 16],   // 0
    pub segname: [u8; 16],    // 16
    pub addr: u64,            // 32
    pub size: u64,            // 40
    pub offset: u32,          // 48
    pub align: u32,           // 52
    pub reloff: u32,          // 56
    pub nreloc: u32,          // 60
    pub flags: u32,           // 64
    pub reserved1: u32,       // 68
    pub reserved2: u32,       // 72
    pub reserved3: u32,       // 76
}
const _: () = {
    use core::mem::{offset_of, size_of, align_of};
    assert!(size_of::<Section64>() == 80);
    assert!(align_of::<Section64>() == 8);
    assert!(offset_of!(Section64, sectname) == 0);
    assert!(offset_of!(Section64, segname) == 16);
    assert!(offset_of!(Section64, addr) == 32);
    assert!(offset_of!(Section64, size) == 40);
    assert!(offset_of!(Section64, offset) == 48);
    assert!(offset_of!(Section64, align) == 52);
    assert!(offset_of!(Section64, reloff) == 56);
    assert!(offset_of!(Section64, nreloc) == 60);
    assert!(offset_of!(Section64, flags) == 64);
    assert!(offset_of!(Section64, reserved1) == 68);
    assert!(offset_of!(Section64, reserved2) == 72);
    assert!(offset_of!(Section64, reserved3) == 76);
};

impl Section64 {
    pub fn sectname_str(&self) -> &str {
        let end = self.sectname.iter().position(|&b| b == 0).unwrap_or(16);
        core::str::from_utf8(&self.sectname[..end]).unwrap_or("<invalid>")
    }
    pub fn segname_str(&self) -> &str {
        let end = self.segname.iter().position(|&b| b == 0).unwrap_or(16);
        core::str::from_utf8(&self.segname[..end]).unwrap_or("<invalid>")
    }
    #[inline]
    pub fn section_type(&self) -> u32 {
        self.flags & 0x0000_00ff // SECTION_TYPE_mask
    }
}

// ===========================================================================
// Mach-O: entry_point_command (size 24, align 8)
// ===========================================================================
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EntryPointCommand {
    pub cmd: u32,         // 0
    pub cmdsize: u32,     // 4
    pub entryoff: u64,    // 8
    pub stacksize: u64,   // 16
}
const _: () = {
    use core::mem::{offset_of, size_of, align_of};
    assert!(size_of::<EntryPointCommand>() == 24);
    assert!(align_of::<EntryPointCommand>() == 8);
    assert!(offset_of!(EntryPointCommand, cmd) == 0);
    assert!(offset_of!(EntryPointCommand, cmdsize) == 4);
    assert!(offset_of!(EntryPointCommand, entryoff) == 8);
    assert!(offset_of!(EntryPointCommand, stacksize) == 16);
};

// ===========================================================================
// Mach-O: thread command header (LC_THREAD / LC_UNIXTHREAD: size 16)
// ===========================================================================
#[repr(C)]
#[derive(Clone, Copy)]
pub struct UnixThreadCommand {
    pub cmd: u32,     // 0
    pub cmdsize: u32, // 4
    pub flavor: u32,  // 8   (ARM_THREAD_STATE64 = 6)
    pub count: u32,   // 12  (ARM_THREAD_STATE64_COUNT = 68)
}
const _: () = {
    use core::mem::{offset_of, size_of, align_of};
    assert!(size_of::<UnixThreadCommand>() == 16);
    assert!(align_of::<UnixThreadCommand>() == 4);
    assert!(offset_of!(UnixThreadCommand, cmd) == 0);
    assert!(offset_of!(UnixThreadCommand, cmdsize) == 4);
    assert!(offset_of!(UnixThreadCommand, flavor) == 8);
    assert!(offset_of!(UnixThreadCommand, count) == 12);
};

// ===========================================================================
// arm_thread_state64_t (size 272, align 8) — the LC_UNIXTHREAD payload
// ===========================================================================
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ArmThreadState64 {
    pub x: [u64; 29], // 0..232
    pub fp: u64,      // 232
    pub lr: u64,      // 240
    pub sp: u64,      // 248
    pub pc: u64,      // 256
    pub cpsr: u32,    // 264
    pub _pad: u32,    // 268
}
const _: () = {
    use core::mem::{offset_of, size_of, align_of};
    assert!(size_of::<ArmThreadState64>() == 272);
    assert!(align_of::<ArmThreadState64>() == 8);
    assert!(offset_of!(ArmThreadState64, fp) == 232);
    assert!(offset_of!(ArmThreadState64, lr) == 240);
    assert!(offset_of!(ArmThreadState64, sp) == 248);
    assert!(offset_of!(ArmThreadState64, pc) == 256);
    assert!(offset_of!(ArmThreadState64, cpsr) == 264);
};

// ===========================================================================
// Mach-O: dylinker_command (size 12, align 4; followed by lc_str payload)
// ===========================================================================
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DylinkerCommand {
    pub cmd: u32,      // 0
    pub cmdsize: u32,  // 4
    pub name: u32,     // 8  (lc_str offset from command start)
}
const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<DylinkerCommand>() == 12);
    assert!(offset_of!(DylinkerCommand, cmd) == 0);
    assert!(offset_of!(DylinkerCommand, cmdsize) == 4);
    assert!(offset_of!(DylinkerCommand, name) == 8);
};

// ===========================================================================
// Mach-O: linkedit_data_command (size 16, align 4)
// ===========================================================================
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LinkeditDataCommand {
    pub cmd: u32,      // 0
    pub cmdsize: u32,  // 4
    pub dataoff: u32,  // 8
    pub datasize: u32, // 12
}
const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<LinkeditDataCommand>() == 16);
    assert!(offset_of!(LinkeditDataCommand, cmd) == 0);
    assert!(offset_of!(LinkeditDataCommand, cmdsize) == 4);
    assert!(offset_of!(LinkeditDataCommand, dataoff) == 8);
    assert!(offset_of!(LinkeditDataCommand, datasize) == 12);
};

// ===========================================================================
// Mach-O: dyld chained fixups (header / starts)
// ===========================================================================
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DyldChainedFixupsHeader {
    pub fixups_version: u32,  // 0
    pub starts_offset: u32,   // 4
    pub imports_offset: u32,  // 8
    pub symbols_offset: u32,  // 12
    pub imports_count: u32,   // 16
    pub imports_format: u32,  // 20
    pub symbols_format: u32,  // 24
}
const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<DyldChainedFixupsHeader>() == 28);
    assert!(offset_of!(DyldChainedFixupsHeader, fixups_version) == 0);
    assert!(offset_of!(DyldChainedFixupsHeader, starts_offset) == 4);
    assert!(offset_of!(DyldChainedFixupsHeader, imports_offset) == 8);
    assert!(offset_of!(DyldChainedFixupsHeader, symbols_offset) == 12);
    assert!(offset_of!(DyldChainedFixupsHeader, imports_count) == 16);
    assert!(offset_of!(DyldChainedFixupsHeader, imports_format) == 20);
    assert!(offset_of!(DyldChainedFixupsHeader, symbols_format) == 24);
};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DyldChainedStartsInImage {
    pub seg_count: u32,       // 0
    // seg_info_offset: u32[seg_count] follows
    pub seg_info_offset: u32, // 4 (variable array begins here)
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DyldChainedStartsInSegment {
    pub size: u32,              // 0
    pub page_size: u16,         // 4
    pub pointer_format: u16,    // 6
    pub segment_offset: u64,    // 8
    pub max_valid_pointer: u32, // 16
    pub page_count: u16,        // 20
    pub page_start: u16,        // 22 (variable u16[page_count] begins here)
}
const _: () = {
    use core::mem::{offset_of, size_of, align_of};
    assert!(size_of::<DyldChainedStartsInSegment>() == 24);
    assert!(align_of::<DyldChainedStartsInSegment>() == 8);
    assert!(offset_of!(DyldChainedStartsInSegment, size) == 0);
    assert!(offset_of!(DyldChainedStartsInSegment, page_size) == 4);
    assert!(offset_of!(DyldChainedStartsInSegment, pointer_format) == 6);
    assert!(offset_of!(DyldChainedStartsInSegment, segment_offset) == 8);
    assert!(offset_of!(DyldChainedStartsInSegment, max_valid_pointer) == 16);
    assert!(offset_of!(DyldChainedStartsInSegment, page_count) == 20);
    assert!(offset_of!(DyldChainedStartsInSegment, page_start) == 22);
};

// ---------------------------------------------------------------------------
// Chained-fixup pointer bitfields (arm64e), all 64-bit.
// ---------------------------------------------------------------------------
/// Unauthenticated rebase: target:43 | high8:8 | next:11 | bind:1 | auth:1
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ChainedPtrArm64eRebase {
    pub raw: u64,
}
impl ChainedPtrArm64eRebase {
    #[inline]
    pub fn target(&self) -> u64 {
        self.raw & ((1u64 << 43) - 1)
    }
    #[inline]
    pub fn high8(&self) -> u64 {
        (self.raw >> 43) & 0xFF
    }
    #[inline]
    pub fn next(&self) -> u64 {
        (self.raw >> 51) & 0x7FF
    }
    #[inline]
    pub fn bind(&self) -> bool {
        (self.raw >> 62) & 1 != 0
    }
    #[inline]
    pub fn auth(&self) -> bool {
        (self.raw >> 63) & 1 != 0
    }
}

/// Unauthenticated bind: ordinal:16 | zero:16 | addend:19 | next:11 |
/// bind:1 | auth:1
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ChainedPtrArm64eBind {
    pub raw: u64,
}
impl ChainedPtrArm64eBind {
    pub fn ordinal(&self) -> u32 {
        (self.raw & 0xFFFF) as u32
    }
    pub fn addend(&self) -> i32 {
        // 19-bit signed
        let v = ((self.raw >> 32) & 0x7FFFF) as u32;
        ((v << 13) as i32) >> 13
    }
    pub fn next(&self) -> u64 {
        (self.raw >> 51) & 0x7FF
    }
    pub fn bind(&self) -> bool {
        (self.raw >> 62) & 1 != 0
    }
    pub fn auth(&self) -> bool {
        (self.raw >> 63) & 1 != 0
    }
}

/// Authenticated rebase: target:32 | diversity:16 | addrDiv:1 | key:2 |
/// next:11 | bind:1 | auth:1
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ChainedPtrArm64eAuthRebase {
    pub raw: u64,
}
impl ChainedPtrArm64eAuthRebase {
    pub fn target(&self) -> u64 {
        self.raw & 0xFFFF_FFFF
    }
    pub fn diversity(&self) -> u32 {
        ((self.raw >> 32) & 0xFFFF) as u32
    }
    pub fn addr_div(&self) -> bool {
        (self.raw >> 48) & 1 != 0
    }
    pub fn key(&self) -> u8 {
        ((self.raw >> 49) & 0x3) as u8
    }
    pub fn next(&self) -> u64 {
        (self.raw >> 51) & 0x7FF
    }
    pub fn bind(&self) -> bool {
        (self.raw >> 62) & 1 != 0
    }
    pub fn auth(&self) -> bool {
        (self.raw >> 63) & 1 != 0
    }
}

/// Authenticated bind: ordinal:16 | zero:16 | diversity:16 | addrDiv:1 |
/// key:2 | next:11 | bind:1 | auth:1
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ChainedPtrArm64eAuthBind {
    pub raw: u64,
}
impl ChainedPtrArm64eAuthBind {
    pub fn ordinal(&self) -> u32 {
        (self.raw & 0xFFFF) as u32
    }
    pub fn diversity(&self) -> u32 {
        ((self.raw >> 32) & 0xFFFF) as u32
    }
    pub fn addr_div(&self) -> bool {
        (self.raw >> 48) & 1 != 0
    }
    pub fn key(&self) -> u8 {
        ((self.raw >> 49) & 0x3) as u8
    }
    pub fn next(&self) -> u64 {
        (self.raw >> 51) & 0x7FF
    }
    pub fn bind(&self) -> bool {
        (self.raw >> 62) & 1 != 0
    }
    pub fn auth(&self) -> bool {
        (self.raw >> 63) & 1 != 0
    }
}

// ===========================================================================
// dyld initial process stack layout & entry contract (documented here as a
// helper for future process launch; the record itself is data, not a struct).
// ===========================================================================
/// The three values the kernel places in x0..x2 at arm64 process entry.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProcessEntryArgs {
    pub argc: u64,  // x0
    pub argv: u64,  // x1
    pub envp: u64,  // x2
    pub apple: u64, // x3
}

/// kevent / kqueue field helpers are intentionally left for a later stage;
/// the spec only fixes the syscall numbers, not their structures.

// Silence the unused-alias lint for documented scalar aliases.
#[allow(unused)]
fn _typecheck_aliases() {
    let _: natural_t = 0;
    let _: mach_vm_address_t = 0;
    let _: vm_map_address_t = 0;
    let _: mach_msg_timeout_t = 0;
    let _: *const c_char = core::ptr::null();
    let _: *const c_void = core::ptr::null();
}
