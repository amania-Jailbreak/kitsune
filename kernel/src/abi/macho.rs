//! Mach-O ABI re-exports (see `abi::structs` for definitions and assertions).
//!
//! Licence: MIT OR Apache-2.0.

pub use super::constants::{
    CPU_ARCH_ABI64, CPU_SUBTYPE_ARM64E, CPU_SUBTYPE_ARM64_ALL, CPU_SUBTYPE_ARM64_PTR_AUTH_MASK,
    CPU_SUBTYPE_ARM64_V8, CPU_SUBTYPE_MASK, CPU_TYPE_ARM64, LC_DYLD_CHAINED_FIXUPS,
    LC_DYLD_EXPORTS_TRIE, LC_ID_DYLINKER, LC_LOAD_DYLINKER, LC_MAIN, LC_SEGMENT_64,
    MH_APP_EXTENSION_SAFE, MH_DYLDLINK, MH_DYLIB_IN_CACHE, MH_EXECUTE, MH_MAGIC_64, MH_NOUNDEFS,
    MH_NO_REEXPORTED_DYLIBS, MH_SIM_SUPPORT, MH_TWOLEVEL, SG_READ_ONLY, VM_PROT_EXECUTE,
    VM_PROT_READ, VM_PROT_WRITE,
};
pub use super::structs::{
    ChainedPtrArm64eAuthBind, ChainedPtrArm64eAuthRebase, ChainedPtrArm64eBind,
    ChainedPtrArm64eRebase, DyldChainedFixupsHeader, DyldChainedStartsInImage,
    DyldChainedStartsInSegment, DylinkerCommand, EntryPointCommand, LinkeditDataCommand,
    LoadCommand, MachHeader64, Section64, SegmentCommand64,
};

/// The CPU type expected for an arm64e image.
pub const EXPECTED_CPUTYPE: u32 = CPU_TYPE_ARM64;

/// Effective cpusubtype (mask off flags).
#[inline]
pub const fn effective_cpusubtype(cs: u32) -> u32 {
    cs & !CPU_SUBTYPE_MASK
}

/// True if the cpusubtype requests pointer authentication (arm64e).
#[inline]
pub const fn is_ptrauth(cs: u32) -> bool {
    effective_cpusubtype(cs) == CPU_SUBTYPE_ARM64E
}
