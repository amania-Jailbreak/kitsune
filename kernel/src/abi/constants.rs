//! ABI constants transcribed from the specs.
//!
//! Sources: macho_loader.jsonl, mach_ipc_vm.jsonl, bsd_syscalls_extended.jsonl
//! (flag_set: open_flags, mmap_prot_and_flags, ioctl_encoding),
//! arm64_mmu_exceptions.jsonl.
//!
//! Licence: MIT OR Apache-2.0.

#![allow(dead_code)]

// ---------------------------------------------------------------------------
// Mach-O magic
// ---------------------------------------------------------------------------
pub const MH_MAGIC_64: u32 = 0xfeed_facf;
pub const MH_CIGAM_64: u32 = 0xcffa_edfe;

// CPU types
pub const CPU_TYPE_ARM: u32 = 12;
pub const CPU_ARCH_ABI64: u32 = 0x0100_0000;
pub const CPU_TYPE_ARM64: u32 = 0x0100_000c;
pub const CPU_TYPE_ARM64_32: u32 = 0x0200_000c;

// CPU subtypes
pub const CPU_SUBTYPE_ARM64_ALL: u32 = 0;
pub const CPU_SUBTYPE_ARM64_V8: u32 = 1;
pub const CPU_SUBTYPE_ARM64E: u32 = 2;
pub const CPU_SUBTYPE_MASK: u32 = 0xff00_0000;
pub const CPU_SUBTYPE_ARM64_PTR_AUTH_MASK: u32 = 0x0f00_0000;

// File types
pub const MH_OBJECT: u32 = 1;
pub const MH_EXECUTE: u32 = 2;
pub const MH_FVMLIB: u32 = 3;
pub const MH_CORE: u32 = 4;
pub const MH_PRELOAD: u32 = 5;
pub const MH_DYLIB: u32 = 6;
pub const MH_DYLINKER: u32 = 7;
pub const MH_BUNDLE: u32 = 8;
pub const MH_DYLIB_STUB: u32 = 9;
pub const MH_DSYM: u32 = 10;
pub const MH_KEXT_BUNDLE: u32 = 11;
pub const MH_FILESET: u32 = 12;

// Header flags
pub const MH_NOUNDEFS: u32 = 0x1;
pub const MH_DYLDLINK: u32 = 0x4;
pub const MH_TWOLEVEL: u32 = 0x80;
pub const MH_SUBSECTIONS_VIA_SYMBOLS: u32 = 0x2000;
pub const MH_NO_REEXPORTED_DYLIBS: u32 = 0x10_0000;
pub const MH_PIE: u32 = 0x20_0000;
pub const MH_APP_EXTENSION_SAFE: u32 = 0x0200_0000;
pub const MH_SIM_SUPPORT: u32 = 0x0800_0000;
pub const MH_DYLIB_IN_CACHE: u32 = 0x8000_0000;

// Load commands
pub const LC_SEGMENT: u32 = 0x1;
pub const LC_THREAD: u32 = 0x4;
pub const LC_UNIXTHREAD: u32 = 0x5;
pub const LC_SEGMENT_64: u32 = 0x19;
pub const LC_UUID: u32 = 0x1b;
pub const LC_MAIN: u32 = 0x8000_0028;
pub const LC_REQ_DYLD: u32 = 0x8000_0000;
pub const LC_LOAD_DYLINKER: u32 = 0xe;
pub const LC_ID_DYLINKER: u32 = 0xf;
pub const LC_DYLD_EXPORTS_TRIE: u32 = 0x8000_0033;
pub const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;

// Thread state flavors carried by LC_THREAD / LC_UNIXTHREAD
pub const ARM_THREAD_STATE64: u32 = 6;
/// `arm_thread_state64_t` is 272 bytes, counted in 32-bit words.
pub const ARM_THREAD_STATE64_COUNT: u32 = 68;

// Segment protection
pub const VM_PROT_NONE: i32 = 0x0;
pub const VM_PROT_READ: i32 = 0x1;
pub const VM_PROT_WRITE: i32 = 0x2;
pub const VM_PROT_EXECUTE: i32 = 0x4;

// Segment flags
pub const SG_NORELOC: u32 = 0x4;
pub const SG_PROTECTED_VERSION_1: u32 = 0x8;
pub const SG_READ_ONLY: u32 = 0x10;

// Section type mask
pub const SECTION_TYPE_MASK: u32 = 0x0000_00ff;

// ---------------------------------------------------------------------------
// Mach IPC
// ---------------------------------------------------------------------------
pub mod msgh_bits {
    pub const REMOTE_SHIFT: u32 = 0;
    pub const LOCAL_SHIFT: u32 = 8;
    pub const VOUCHER_SHIFT: u32 = 16;
    pub const COMPLEX_BIT: u32 = 31;

    pub const REMOTE_MASK: u32 = 0x0000_001f;
    pub const LOCAL_MASK: u32 = 0x0000_1f00;
    pub const VOUCHER_MASK: u32 = 0x001f_0000;
    pub const PORTS_MASK: u32 = 0x001f_1f1f;
    pub const COMPLEX: u32 = 0x8000_0000;
    pub const USER: u32 = 0x801f_1f1f;

    #[inline]
    pub const fn make(remote: u32, local: u32, voucher: u32, complex: bool) -> u32 {
        (remote & 0x1f)
            | ((local & 0x1f) << LOCAL_SHIFT)
            | ((voucher & 0x1f) << VOUCHER_SHIFT)
            | if complex { COMPLEX } else { 0 }
    }
}

// Port rights
pub const MACH_PORT_RIGHT_SEND: u32 = 0;
pub const MACH_PORT_RIGHT_RECEIVE: u32 = 1;
pub const MACH_PORT_RIGHT_SEND_ONCE: u32 = 2;
pub const MACH_PORT_RIGHT_PORT_SET: u32 = 3;
pub const MACH_PORT_RIGHT_DEAD_NAME: u32 = 4;
pub const MACH_PORT_RIGHT_NUMBER: u32 = 6;

// Descriptor types
pub const MACH_MSG_PORT_DESCRIPTOR: u8 = 0;
pub const MACH_MSG_OOL_DESCRIPTOR: u8 = 1;
pub const MACH_MSG_OOL_PORTS_DESCRIPTOR: u8 = 2;
pub const MACH_MSG_OOL_VOLATILE_DESCRIPTOR: u8 = 3;

/// Port name encoding: (index << 8) | generation.
#[inline]
pub const fn mach_port_name(index: u32, generation: u8) -> u32 {
    (index << 8) | generation as u32
}

// vm_prot_t
pub const VM_PROT_DEFAULT: i32 = VM_PROT_READ | VM_PROT_WRITE;
pub const VM_PROT_ALL: i32 = VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE;

// vm_inherit_t
pub const VM_INHERIT_SHARE: u32 = 0;
pub const VM_INHERIT_COPY: u32 = 1;
pub const VM_INHERIT_NONE: u32 = 2;
pub const VM_INHERIT_DONATE_COPY: u32 = 3;

// kern_return_t
pub mod kern_return {
    pub const SUCCESS: u32 = 0;
    pub const INVALID_ADDRESS: u32 = 1;
    pub const PROTECTION_FAILURE: u32 = 2;
    pub const NO_SPACE: u32 = 3;
    pub const INVALID_ARGUMENT: u32 = 4;
    pub const FAILURE: u32 = 5;
    pub const RESOURCE_SHORTAGE: u32 = 6;
    pub const NOT_RECEIVER: u32 = 7;
    pub const NO_ACCESS: u32 = 8;
    pub const MEMORY_FAILURE: u32 = 9;
    pub const MEMORY_ERROR: u32 = 10;
    pub const INVALID_TASK: u32 = 16;
    pub const TERMINATED: u32 = 37;
}

// ---------------------------------------------------------------------------
// BSD open(2) / mmap(2) / ioctl flag sets
// ---------------------------------------------------------------------------
pub mod open_flags {
    pub const O_RDONLY: i32 = 0;
    pub const O_WRONLY: i32 = 1;
    pub const O_RDWR: i32 = 2;
    pub const O_ACCMODE: i32 = 3;
    pub const O_NONBLOCK: i32 = 4;
    pub const O_APPEND: i32 = 8;
    pub const O_SHLOCK: i32 = 16;
    pub const O_EXLOCK: i32 = 32;
    pub const O_ASYNC: i32 = 64;
    pub const O_NOFOLLOW: i32 = 256;
    pub const O_CREAT: i32 = 512;
    pub const O_TRUNC: i32 = 1024;
    pub const O_EXCL: i32 = 2048;
    pub const O_NOCTTY: i32 = 131072;
    pub const O_DIRECTORY: i32 = 1048576;
    pub const O_SYMLINK: i32 = 2097152;
    pub const O_CLOEXEC: i32 = 16777216;
}

pub mod mmap_flags {
    pub const PROT_NONE: i32 = 0;
    pub const PROT_READ: i32 = 1;
    pub const PROT_WRITE: i32 = 2;
    pub const PROT_EXEC: i32 = 4;
    pub const MAP_SHARED: i32 = 1;
    pub const MAP_PRIVATE: i32 = 2;
    pub const MAP_FIXED: i32 = 16;
    pub const MAP_NORESERVE: i32 = 64;
    pub const MAP_NOCACHE: i32 = 1024;
    pub const MAP_JIT: i32 = 2048;
    pub const MAP_ANON: i32 = 4096;
}

/// ioctl request encoding: bits[29:32]=dir, [16:29]=size, [15:8]=group, [7:0]=number
pub mod ioctl {
    pub const IOCPARM_MASK: u32 = 0x1fff;
    pub const IOC_VOID: u32 = 0x2000_0000;
    pub const IOC_OUT: u32 = 0x4000_0000;
    pub const IOC_IN: u32 = 0x8000_0000;
    pub const IOC_INOUT: u32 = 0xc000_0000;

    #[inline]
    pub const fn number(cmd: u32) -> u32 {
        cmd & 0xff
    }
    #[inline]
    pub const fn group(cmd: u32) -> u32 {
        (cmd >> 8) & 0xff
    }
    #[inline]
    pub const fn size(cmd: u32) -> u32 {
        (cmd >> 16) & 0x1fff
    }
    #[inline]
    pub const fn direction(cmd: u32) -> u32 {
        cmd >> 29
    }
}

// ---------------------------------------------------------------------------
// AArch64 exception vector / ESR (also used by arch + exception modules)
// ---------------------------------------------------------------------------
pub mod exception {
    pub const VECTOR_ALIGN: usize = 2048;
    pub const VECTOR_ENTRY_SIZE: usize = 128;
    pub const VECTOR_COUNT: usize = 16;
}
