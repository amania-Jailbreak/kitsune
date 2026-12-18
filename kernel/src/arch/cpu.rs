//! Low-level CPU control: system-register access, barriers, and helpers used by
//! the bootstrap and the exception layer.
//!
//! Register / encoding names follow `arm64_mmu_exceptions.jsonl`.

use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering};

// ---- Named system-register accessors (typed, so `asm!` accepts them) ----

/// Read VBAR_EL1 (exception vector base address register).
#[inline(always)]
pub fn read_vbar_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, vbar_el1", out(reg) v, options(nomem, nostack)) };
    v
}

/// Write VBAR_EL1.
#[inline(always)]
pub unsafe fn write_vbar_el1(v: u64) {
    asm!("msr vbar_el1, {}", in(reg) v, options(nomem, nostack));
    asm!("isb", options(nomem, nostack));
}

/// Read the current exception level (EL0..EL3) encoded in CurrentEL[3:2].
#[inline(always)]
pub fn current_el() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, CurrentEL", out(reg) v, options(nomem, nostack)) };
    (v >> 2) & 0x3
}

#[inline(always)]
pub fn read_esr_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, esr_el1", out(reg) v, options(nomem, nostack)) };
    v
}

#[inline(always)]
pub fn read_far_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, far_el1", out(reg) v, options(nomem, nostack)) };
    v
}

#[inline(always)]
pub fn read_elr_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, elr_el1", out(reg) v, options(nomem, nostack)) };
    v
}

#[inline(always)]
pub fn read_spsr_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, spsr_el1", out(reg) v, options(nomem, nostack)) };
    v
}

#[inline(always)]
pub fn read_sp_el0() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, sp_el0", out(reg) v, options(nomem, nostack)) };
    v
}

#[inline(always)]
pub fn read_current_sp() -> u64 {
    let v: u64;
    unsafe { asm!("mov {}, sp", out(reg) v, options(nomem, nostack)) };
    v
}

/// Read MAIR_EL1 (memory attribute indirection).
#[inline(always)]
pub fn read_mair_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, mair_el1", out(reg) v, options(nomem, nostack)) };
    v
}

/// Read TCR_EL1 (translation control).
#[inline(always)]
pub fn read_tcr_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, tcr_el1", out(reg) v, options(nomem, nostack)) };
    v
}

/// Read TTBR0_EL1 (low-VA translation base).
#[inline(always)]
pub fn read_ttbr0_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, ttbr0_el1", out(reg) v, options(nomem, nostack)) };
    v
}

/// Read TTBR1_EL1 (high-VA translation base).
#[inline(always)]
pub fn read_ttbr1_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, ttbr1_el1", out(reg) v, options(nomem, nostack)) };
    v
}

/// Read SCTLR_EL1 (system control); bit0 is the MMU enable (M).
#[inline(always)]
pub fn read_sctlr_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, sctlr_el1", out(reg) v, options(nomem, nostack)) };
    v
}

/// Read CPACR_EL1 (architectural feature access control).
#[inline(always)]
pub fn read_cpacr_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, cpacr_el1", out(reg) v, options(nomem, nostack)) };
    v
}

/// Read `TPIDRRO_EL0`, the read-only thread pointer of the current thread.
///
/// Architected properties the platform syscall entry relies on
/// (`mach_traps.jsonl`, `mach_trap_dispatch/platform_entry.per_thread_pointer`):
/// the register is one value **per thread**, EL0 may read it but not write it,
/// and exception entry/exit neither saves nor restores it, so a value written
/// here is what the same thread reads back at EL0 and at EL1.
#[inline(always)]
pub fn read_tpidrro_el0() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, tpidrro_el0", out(reg) v, options(nomem, nostack)) };
    v
}

/// Write `TPIDRRO_EL0` (EL1 access; the register is read-only at EL0).
///
/// # Safety
/// Replaces the calling thread's thread pointer, which is the value the thread
/// observes through `MRS Xt, TPIDRRO_EL0` at EL0.
#[inline(always)]
pub unsafe fn write_tpidrro_el0(v: u64) {
    asm!("msr tpidrro_el0, {}", in(reg) v, options(nomem, nostack));
}

/// Read CNTKCTL_EL1 (counter-timer kernel control).
#[inline(always)]
pub fn read_cntkctl_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, cntkctl_el1", out(reg) v, options(nomem, nostack)) };
    v
}

// ---- EL0-facing architectural control bits -------------------------------
//
// A user program is allowed to use these registers only when the kernel opts
// in; otherwise the access traps to EL1 as a synchronous exception even though
// the instruction itself is perfectly ordinary.

/// `CPACR_EL1.FPEN`, bits [21:20] = `0b11`: no FP/SIMD trap at EL0 or EL1.
pub const CPACR_FPEN_EL0_EL1: u64 = 0b11 << 20;

/// `CNTKCTL_EL1.EL0PCTEN`, bit 0: EL0 may read `CNTPCT_EL0`.
pub const CNTKCTL_EL0PCTEN: u64 = 1 << 0;

/// `CNTKCTL_EL1.EL0VCTEN`, bit 1: EL0 may read `CNTVCT_EL0` (and `CNTFRQ_EL0`).
pub const CNTKCTL_EL0VCTEN: u64 = 1 << 1;

/// `SCTLR_EL1.DZE`, bit 14: EL0 may execute `DC ZVA`.
pub const SCTLR_DZE: u64 = 1 << 14;

/// `SCTLR_EL1.UCT`, bit 15: EL0 may read `CTR_EL0`.
pub const SCTLR_UCT: u64 = 1 << 15;

/// Enable the architectural controls an EL0 user program needs.
///
/// * `CPACR_EL1.FPEN` — FP/SIMD (NEON) is not trapped from EL0 or EL1. The
///   compiler emits NEON for bulk copies and formatting, so this must also be
///   set before any Rust code runs (see `boot/start.S`).
/// * `CNTKCTL_EL1.EL0PCTEN|EL0VCTEN` — EL0 reads of `CNTPCT_EL0`,
///   `CNTVCT_EL0` and `CNTFRQ_EL0` are permitted. Without them the read traps
///   to EL1 as an unallocated synchronous exception.
/// * `SCTLR_EL1.DZE|UCT` — EL0 may use `DC ZVA` and read `CTR_EL0` (cache-line
///   geometry), which memset-style helpers check at startup.
///
/// All three registers are read-modify-written, so bits the kernel already
/// relies on (MMU enable, cache enable, …) are preserved.
///
/// # Safety
/// Writes system registers that change what EL0 may do; call once during boot
/// before any user context is entered.
pub unsafe fn enable_el0_controls() {
    let cpacr = read_cpacr_el1() | CPACR_FPEN_EL0_EL1;
    asm!("msr cpacr_el1, {}", in(reg) cpacr, options(nomem, nostack));

    let cntkctl = read_cntkctl_el1() | CNTKCTL_EL0PCTEN | CNTKCTL_EL0VCTEN;
    asm!("msr cntkctl_el1, {}", in(reg) cntkctl, options(nomem, nostack));

    let sctlr = read_sctlr_el1() | SCTLR_DZE | SCTLR_UCT;
    asm!("msr sctlr_el1, {}", in(reg) sctlr, options(nomem, nostack));

    asm!("isb", options(nomem, nostack));
}

// ---- Pointer authentication (FEAT_PAuth) and BTI (FEAT_BTI) ---------------
//
// Armv8.3-A added pointer authentication, Armv8.5-A branch target
// identification. `specs/` carries no record for either, so every field
// position, mask and control bit below is the architectural definition from the
// Arm Architecture Reference Manual (`ID_AA64ISAR1_EL1`, `ID_AA64ISAR2_EL1`,
// `ID_AA64PFR1_EL1`, `SCTLR_EL1` and the `AP*Key` registers).

/// Every `ID_AA64*` capability field is four bits wide and reads zero when the
/// feature is absent.
pub const ID_FIELD_MASK: u64 = 0xf;

/// `ID_AA64ISAR1_EL1.GPA`, bits [27:24] and `.GPI`, bits [31:28]: generic-key
/// pointer authentication.
pub const ISAR1_GPA_SHIFT: u32 = 24;
pub const ISAR1_GPI_SHIFT: u32 = 28;

/// `ID_AA64ISAR1_EL1.APA`, bits [7:4] and `.API`, bits [11:8]: address-key
/// pointer authentication.
pub const ISAR1_APA_SHIFT: u32 = 4;
pub const ISAR1_API_SHIFT: u32 = 8;

/// `ID_AA64ISAR2_EL1.GPA3`, bits [11:8] and `.APA3`, bits [15:12]: the
/// three-register form of the same two capability classes.
pub const ISAR2_GPA3_SHIFT: u32 = 8;
pub const ISAR2_APA3_SHIFT: u32 = 12;

/// `ID_AA64PFR1_EL1.BT`, bits [3:0]: branch target identification.
pub const PFR1_BT_SHIFT: u32 = 0;

/// `ID_AA64ISAR3_EL1.PACM`, bits [15:12]: `PSTATE.PACM`, which exists only when
/// `FEAT_PAuth_LR` is implemented (`arm64_pauth_lr_emulation.jsonl`,
/// `feature_requirement.identification`).
pub const ISAR3_PACM_SHIFT: u32 = 12;

/// `ID_AA64ISAR3_EL1.CPA`, bits [3:0]: `FEAT_CPA`, the checked pointer
/// arithmetic instructions (`arm64_cpa_emulation.jsonl`,
/// `feature_requirement.identification`).
pub const ISAR3_CPA_SHIFT: u32 = 0;

/// `SCTLR_EL1.EnIA`, bit 31: pointer authentication of instruction addresses
/// with `APIAKey` (EL0 and EL1).
pub const SCTLR_ENIA: u64 = 1 << 31;

/// `SCTLR_EL1.EnIB`, bit 30: as `EnIA`, with `APIBKey`.
pub const SCTLR_ENIB: u64 = 1 << 30;

/// `SCTLR_EL1.EnDA`, bit 27: pointer authentication of data addresses with
/// `APDAKey`.
pub const SCTLR_ENDA: u64 = 1 << 27;

/// `SCTLR_EL1.EnDB`, bit 13: as `EnDA`, with `APDBKey`.
pub const SCTLR_ENDB: u64 = 1 << 13;

/// `SCTLR_EL1.BT0`, bit 35: `BTI` is enabled for EL0, so an indirect branch to
/// an EL0 page whose level-3 descriptor carries `GP` must land on a `BTI`
/// instruction.
pub const SCTLR_BT0: u64 = 1 << 35;

/// Read `ID_AA64ISAR1_EL1` (instruction set attribute register 1).
#[inline(always)]
pub fn read_id_aa64isar1_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, id_aa64isar1_el1", out(reg) v, options(nomem, nostack)) };
    v
}

/// Read `ID_AA64ISAR2_EL1` (instruction set attribute register 2).
///
/// The register is only defined from Armv8.4-A onwards; an older implementation
/// may report it as zero or reject the access. The `S3_0_C0_C6_2` encoding is
/// used instead of the alias so the build does not depend on how recent the
/// assembler is.
#[inline(always)]
pub fn read_id_aa64isar2_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, S3_0_C0_C6_2", out(reg) v, options(nomem, nostack)) };
    v
}

/// Read `ID_AA64PFR1_EL1` (processor feature register 1).
#[inline(always)]
pub fn read_id_aa64pfr1_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, id_aa64pfr1_el1", out(reg) v, options(nomem, nostack)) };
    v
}

/// Read `ID_AA64ISAR3_EL1` (instruction set attribute register 3).
///
/// The register carries `FEAT_PAuth_LR`'s `PACM` field. It is newer still than
/// `ID_AA64ISAR2_EL1`, so it is read through its `S3_0_C0_C6_3` encoding rather
/// than the alias, for the same reason: an implementation that predates the
/// register reads zero, which the feature specification defines as "not
/// implemented".
#[inline(always)]
pub fn read_id_aa64isar3_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, S3_0_C0_C6_3", out(reg) v, options(nomem, nostack)) };
    v
}

/// What the `FEAT_PAuth` / `FEAT_BTI` probe read out of the ID registers.
///
/// The raw words are kept so the boot log can print exactly what the CPU
/// reported, and the accessors decode the architectural fields from them.
#[derive(Clone, Copy, Default)]
pub struct CryptoFeatures {
    pub isar1: u64,
    pub isar2: u64,
    /// `ID_AA64ISAR3_EL1`, probed for `FEAT_PAuth_LR`.
    pub isar3: u64,
    pub pfr1: u64,
}

impl CryptoFeatures {
    fn field(word: u64, shift: u32) -> u64 {
        (word >> shift) & ID_FIELD_MASK
    }

    /// `ID_AA64ISAR1_EL1.APA` [7:4].
    pub fn apa(&self) -> u64 {
        Self::field(self.isar1, ISAR1_APA_SHIFT)
    }

    /// `ID_AA64ISAR1_EL1.API` [11:8].
    pub fn api(&self) -> u64 {
        Self::field(self.isar1, ISAR1_API_SHIFT)
    }

    /// `ID_AA64ISAR1_EL1.GPA` [27:24].
    pub fn gpa(&self) -> u64 {
        Self::field(self.isar1, ISAR1_GPA_SHIFT)
    }

    /// `ID_AA64ISAR1_EL1.GPI` [31:28].
    pub fn gpi(&self) -> u64 {
        Self::field(self.isar1, ISAR1_GPI_SHIFT)
    }

    /// `ID_AA64ISAR2_EL1.GPA3` [11:8].
    pub fn gpa3(&self) -> u64 {
        Self::field(self.isar2, ISAR2_GPA3_SHIFT)
    }

    /// `ID_AA64ISAR2_EL1.APA3` [15:12].
    pub fn apa3(&self) -> u64 {
        Self::field(self.isar2, ISAR2_APA3_SHIFT)
    }

    /// `ID_AA64PFR1_EL1.BT` [3:0].
    pub fn bt(&self) -> u64 {
        Self::field(self.pfr1, PFR1_BT_SHIFT)
    }

    /// `ID_AA64ISAR3_EL1.PACM` [15:12].
    pub fn pacm(&self) -> u64 {
        Self::field(self.isar3, ISAR3_PACM_SHIFT)
    }

    /// `FEAT_PAuth_LR` is present when `PACM` is non-zero. A zero field is
    /// read as absent even though an older register layout also reads zero
    /// (`feature_requirement.detection_caveat`).
    pub fn pauth_lr(&self) -> bool {
        self.pacm() != 0
    }

    /// `ID_AA64ISAR3_EL1.CPA` [3:0].
    pub fn cpa(&self) -> u64 {
        Self::field(self.isar3, ISAR3_CPA_SHIFT)
    }

    /// `FEAT_CPA` is present when `CPA` is non-zero. A zero field means either
    /// absent or an older register layout that predates the field; both cases
    /// take the emulation path (`feature_requirement.detection_caveat`).
    pub fn cpa_implemented(&self) -> bool {
        self.cpa() != 0
    }

    /// `FEAT_PAuth` is present when at least one of the six authentication
    /// fields is non-zero (`0b0001` is what a plain Armv8.3-A implementation
    /// reports; later architecture versions widen the field).
    pub fn pauth(&self) -> bool {
        self.apa() != 0
            || self.api() != 0
            || self.gpa() != 0
            || self.gpi() != 0
            || self.apa3() != 0
            || self.gpa3() != 0
    }

    /// `FEAT_PAuth` with the address-key registers (`APIAKey`/`APIBKey`).
    pub fn address_keys(&self) -> bool {
        self.apa() != 0 || self.api() != 0 || self.apa3() != 0
    }

    /// `FEAT_PAuth` with the generic key (`APGAKey`).
    pub fn generic_key(&self) -> bool {
        self.gpa() != 0 || self.gpi() != 0 || self.gpa3() != 0
    }

    /// `FEAT_BTI` is present when `ID_AA64PFR1_EL1.BT` is non-zero.
    pub fn bti(&self) -> bool {
        self.bt() != 0
    }
}

/// Probe the ID registers for pointer authentication and BTI.
#[inline]
pub fn crypto_features() -> CryptoFeatures {
    CryptoFeatures {
        isar1: read_id_aa64isar1_el1(),
        isar2: read_id_aa64isar2_el1(),
        isar3: read_id_aa64isar3_el1(),
        pfr1: read_id_aa64pfr1_el1(),
    }
}

/// True when the CPU reports `FEAT_PAuth_LR` as implemented.
///
/// The undefined-instruction path consults this before it degrades one of the
/// six link-register forms: the degradation rules are only valid while the
/// feature is absent (`arm64_pauth_lr_emulation.jsonl`,
/// `degradation_preconditions`).
#[inline]
pub fn pauth_lr_implemented() -> bool {
    let isar3 = read_id_aa64isar3_el1();
    CryptoFeatures::field(isar3, ISAR3_PACM_SHIFT) != 0
}

/// True when the CPU reports `FEAT_CPA` as implemented.
///
/// The undefined-instruction path consults this before it consumes one of the
/// four checked-pointer words: the rules are only valid while the feature is
/// absent, and a core that implements it executes the words itself
/// (`arm64_cpa_emulation.jsonl`, `emulation_requirement`).
#[inline]
pub fn cpa_implemented() -> bool {
    let isar3 = read_id_aa64isar3_el1();
    CryptoFeatures::field(isar3, ISAR3_CPA_SHIFT) != 0
}

// Fixed, published test material. All tasks on this boot CPU share it.
// This supports native instruction behavior, not security or key isolation.
const APIA_KEY_LO: u64 = 0x4b69_7473_756e_6541;
const APIA_KEY_HI: u64 = 0x1f2e_3d4c_5b6a_7980;
const APIB_KEY_LO: u64 = 0x4b69_7473_756e_6542;
const APIB_KEY_HI: u64 = 0x2f3e_4d5c_6b7a_8901;
const APDA_KEY_LO: u64 = 0x4b69_7473_756e_6544;
const APDA_KEY_HI: u64 = 0x3f4e_5d6c_7b8a_9012;
const APDB_KEY_LO: u64 = 0x4b69_7473_756e_6545;
const APDB_KEY_HI: u64 = 0x4f5e_6d7c_8b9a_0123;
const APGA_KEY_LO: u64 = 0x4b69_7473_756e_6547;
const APGA_KEY_HI: u64 = 0x5f6e_7d8c_9ba0_1234;

static ADDRESS_PAUTH_INITIALIZED: AtomicBool = AtomicBool::new(false);
const ADDRESS_PAUTH_CONTROLS: [u64; 4] = [SCTLR_ENIA, SCTLR_ENIB, SCTLR_ENDA, SCTLR_ENDB];

/// Program the four address keys, and the generic key only when present.
///
/// The registers are written through their `S3_0_C2_C1_x` / `S3_0_C2_C2_x` /
/// `S3_0_C2_C3_x` encodings for assembler portability.
///
/// # Safety
/// EL1 only; address-key support must be present. `generic` additionally
/// requires generic-key support.
unsafe fn write_pauth_keys(generic: bool) {
    asm!("msr S3_0_C2_C1_0, {}", in(reg) APIA_KEY_LO, options(nomem, nostack));
    asm!("msr S3_0_C2_C1_1, {}", in(reg) APIA_KEY_HI, options(nomem, nostack));
    asm!("msr S3_0_C2_C1_2, {}", in(reg) APIB_KEY_LO, options(nomem, nostack));
    asm!("msr S3_0_C2_C1_3, {}", in(reg) APIB_KEY_HI, options(nomem, nostack));
    asm!("msr S3_0_C2_C2_0, {}", in(reg) APDA_KEY_LO, options(nomem, nostack));
    asm!("msr S3_0_C2_C2_1, {}", in(reg) APDA_KEY_HI, options(nomem, nostack));
    asm!("msr S3_0_C2_C2_2, {}", in(reg) APDB_KEY_LO, options(nomem, nostack));
    asm!("msr S3_0_C2_C2_3, {}", in(reg) APDB_KEY_HI, options(nomem, nostack));
    if generic {
        asm!("msr S3_0_C2_C3_0, {}", in(reg) APGA_KEY_LO, options(nomem, nostack));
        asm!("msr S3_0_C2_C3_1, {}", in(reg) APGA_KEY_HI, options(nomem, nostack));
    }
}

/// Enable address authentication for EL0 and EL1 on the boot CPU.
///
/// # Safety
/// Call once at EL1, before entering userspace.
pub unsafe fn enable_pointer_auth(f: &CryptoFeatures) -> bool {
    if !f.address_keys() {
        return false;
    }
    write_pauth_keys(f.generic_key());
    let sctlr = read_sctlr_el1() | ADDRESS_PAUTH_CONTROLS.into_iter().fold(0, |a, b| a | b);
    asm!("msr sctlr_el1, {}", in(reg) sctlr, options(nomem, nostack));
    asm!("isb", options(nomem, nostack));
    ADDRESS_PAUTH_INITIALIZED.store(true, Ordering::Relaxed);
    address_pauth_mask() == 0xf
}

/// Local launch capability, ordered IA, IB, DA, DB. The enable bits are
/// re-read at the point of launch; a feature ID alone is not sufficient.
pub fn address_pauth_mask() -> u8 {
    if !ADDRESS_PAUTH_INITIALIZED.load(Ordering::Relaxed) || !crypto_features().address_keys() {
        return 0;
    }
    let controls = read_sctlr_el1();
    ADDRESS_PAUTH_CONTROLS.iter().enumerate().fold(0, |mask, (i, control)| {
        mask | (u8::from(controls & control != 0) << i)
    })
}

/// Enable branch target identification at EL0 when the CPU implements it.
///
/// Sets `SCTLR_EL1.BT0`. Pages whose level-3 descriptor does not carry `GP`
/// stay unguarded, so an indirect branch into ordinary image text is unaffected
/// and `BTI` in a guarded page is only enforced where a mapping asks for it.
/// Returns `true` when the feature was detected and enabled.
///
/// # Safety
/// Writes `SCTLR_EL1`; call once during boot.
pub unsafe fn enable_bti(f: &CryptoFeatures) -> bool {
    if !f.bti() {
        return false;
    }
    let sctlr = read_sctlr_el1() | SCTLR_BT0;
    asm!("msr sctlr_el1, {}", in(reg) sctlr, options(nomem, nostack));
    asm!("isb", options(nomem, nostack));
    true
}

#[inline(always)]
pub fn read_midr_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, midr_el1", out(reg) v, options(nomem, nostack)) };
    v
}

/// Read MPIDR_EL1 (affinity of the current PE).
#[inline(always)]
pub fn read_mpidr_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, mpidr_el1", out(reg) v, options(nomem, nostack)) };
    v
}

#[inline(always)]
pub fn dsb_sy() {
    unsafe { asm!("dsb sy", options(nomem, nostack)) };
}

#[inline(always)]
pub fn isb() {
    unsafe { asm!("isb", options(nomem, nostack)) };
}

/// Wait for event.
#[inline(always)]
pub fn wfe() {
    unsafe { asm!("wfe", options(nomem, nostack)) };
}

/// Enable the MMU by setting SCTLR_EL1.M (bit 0) and flushing I-cache.
#[inline(always)]
pub unsafe fn enable_mmu() {
    let mut sctlr: u64;
    asm!("mrs {}, sctlr_el1", out(reg) sctlr, options(nomem, nostack));
    sctlr |= 1 << 0; // M: MMU enable
    sctlr |= 1 << 2; // C: data cache enable
    sctlr |= 1 << 12; // I: instruction cache enable
    asm!("tlbi vmalle1is", "dsb ish", options(nomem, nostack));
    asm!("msr sctlr_el1, {}", in(reg) sctlr, options(nomem, nostack));
    asm!("isb", options(nomem, nostack));
}

/// Read CTR_EL0 (cache type register). `DminLine` is bits [19:16].
#[inline(always)]
pub fn read_ctr_el0() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, ctr_el0", out(reg) v, options(nomem, nostack)) };
    v
}

/// Size of the smallest data-cache line, in bytes (`4 << DminLine`).
#[inline(always)]
pub fn dcache_line_size() -> u64 {
    let dminline = (read_ctr_el0() >> 16) & 0xf;
    4u64 << dminline
}

/// Clean and invalidate the data cache for `[va, va+len)` out to the point of
/// coherency.
///
/// Code written through a normal (cacheable) mapping must reach memory before
/// the instruction cache is invalidated, otherwise the core may fetch stale
/// instructions.
///
/// # Safety
/// `va`/`len` must cover mapped, readable memory.
pub unsafe fn clean_dcache_range(va: u64, len: u64) {
    let line = dcache_line_size();
    if line == 0 || len == 0 {
        return;
    }
    let mut line_va = va & !(line - 1);
    let end = va.wrapping_add(len);
    while line_va < end {
        asm!("dc civac, {}", in(reg) line_va, options(nostack));
        line_va = line_va.wrapping_add(line);
    }
    asm!("dsb ish", options(nomem, nostack));
}

/// Invalidate the entire instruction cache and serialise the pipeline.
///
/// The sequence is `dsb ish` + `ic iallu` + `dsb ish` + `isb`: wait for prior
/// stores, drop every cached instruction line, wait again, then resynchronise.
#[inline(always)]
pub unsafe fn invalidate_icache_all() {
    asm!("dsb ish", "ic iallu", "dsb ish", "isb", options(nomem, nostack));
}

/// Read CNTPCT_EL0 (monotonic counter).
#[inline(always)]
pub fn cntpct_el0() -> u64 {
    let v: u64;
    unsafe {
        asm!("isb", "mrs {}, cntpct_el0", out(reg) v, options(nomem, nostack));
    }
    v
}

/// Read CNTFRQ_EL0, the frequency of the system counter in Hz.
///
/// `40_threads_and_scheduling.jsonl` (`scheduling_contract/switch_points_and_order`,
/// field `tick`) measures the timeouts of the message calls **on the system
/// counter** with a resolution of 1 millisecond, so the call that converts a
/// timeout argument into a counter value needs this frequency and nothing else.
/// The register is readable at EL1 on every implementation of the architecture.
#[inline(always)]
pub fn read_cntfrq_el0() -> u64 {
    let v: u64;
    unsafe {
        asm!("isb", "mrs {}, cntfrq_el0", out(reg) v, options(nomem, nostack));
    }
    v
}

/// Counter ticks in one millisecond: the resolution the specification fixes for
/// a timeout. A frequency read as 0 (a system that publishes none) falls back to
/// 1 tick per millisecond, which keeps a timeout finite instead of dividing by
/// zero.
#[inline(always)]
pub fn ticks_per_ms() -> u64 {
    let freq = read_cntfrq_el0();
    if freq < 1000 {
        1
    } else {
        freq / 1000
    }
}
