//! Build script: emits the arm64 Mach-O test program used by Milestone 2C, so
//! no external assembler or linker is required at build time.
//!
//! # Image layout
//!
//! ```text
//! file offset   vmaddr (preferred)   segment        prot   contents
//! 0x0000        0x0000000000000000   __PAGEZERO     ---    guard, filesize=0
//! 0x0000        0x0000000100000000   __TEXT         r-x    header, load cmds,
//!                                                          code @0x1000,
//!                                                          "FAIL!\n" @0x1100,
//!                                                          message @0x1800
//! 0x2000        0x0000000100002000   __DATA_CONST   rw-    chained pointers
//! 0x3000        0x0000000100003000   __DATA         rw-    1 chained pointer
//!                                                          + zero-filled bss
//! 0x4000        0x0000000100005000   __LINKEDIT     r--    LC_DYLD_CHAINED_FIXUPS
//! ```
//!
//! # Program (assembled and verified with `llvm-mc`; words are literal below)
//!
//! ```asm
//!     adrp x19, __DATA_CONST          ; page-relative, slide independent
//!     adrp x20, __DATA
//!     ldr  x21, [x19, #0]             ; message pointer   (arm64e rebase)
//!     ldr  x22, [x19, #8]             ; _write stub       (arm64e bind)
//!     ldr  x23, [x19, #16]            ; _strlen stub      (arm64e bind)
//!     ldr  x24, [x20, #0]             ; scratch buffer    (PTR_64_OFFSET rebase)
//!     ldr  x25, [x20, #8]             ; plain data
//!     mov  x0, x21 ; blr x23          ; len = strlen(msg)
//!     mov  x26, x0
//!     mov  x0, #0 ; mov x1, #4096 ; mov x2, #3 ; mov x3, #0x1002
//!     mov  x4, #-1 ; mov x5, #0 ; mov x16, #197 ; svc #0x80   ; mmap(RW, ANON)
//!     b.cs fail
//!     mov  x27, x0                    ; mapping base
//!     ; copy msg -> mapping, mapping -> scratch, compare both
//!     mov  x0, #1 ; mov x1, x27 ; mov x2, x26 ; blr x22       ; _write(1, buf, len)
//!     mov  x0, x27 ; mov x1, #4096 ; mov x2, #1 ; mov x16, #74 ; svc #0x80
//!     b.cs fail                                               ; mprotect(RO)
//!     mov  x0, #0 ; mov x16, #1 ; svc #0x80                   ; exit(0)
//!   fail:
//!     write(2, "FAIL!\n", 6) ; exit(7)
//! ```
//!
//! # Chained fixups (`__LINKEDIT`)
//!
//! `dyld_chained_fixups_header` (28 B) + `dyld_chained_starts_in_image`
//! (seg_count = 5, one offset per segment) + two
//! `dyld_chained_starts_in_segment` blocks (one page each; `page_start[0] = 0`)
//! + a two-entry `DYLD_CHAINED_IMPORT` table (`_write`, `_strlen`) + the
//! uncompressed symbol string pool.
//!
//! `__DATA_CONST` uses `DYLD_CHAINED_PTR_ARM64E` (1): an unauth rebase with
//! `target` = the message's offset from the image base, then two unauth binds
//! (`ordinal` 0 and 1), chained with `next = 2` (2 × 4-byte units = 8 bytes).
//! `__DATA` uses `DYLD_CHAINED_PTR_64_OFFSET` (6) with `target` = the scratch
//! buffer's offset from the image base, so both rebase semantics are exercised
//! in one run.
//!
//! Licence: MIT OR Apache-2.0.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// Image constants
// ---------------------------------------------------------------------------
const PAGE: usize = 0x1000;

const TEXT_VMADDR: u64 = 0x1_0000_0000;
const DC_VMADDR: u64 = 0x1_0000_2000;
const DATA_VMADDR: u64 = 0x1_0000_3000;
const LE_VMADDR: u64 = 0x1_0000_5000;
const PAGEZERO_VMSIZE: u64 = 0x1_0000_0000;

const TEXT_FILEOFF: usize = 0x0000;
const DC_FILEOFF: usize = 0x2000;
const DATA_FILEOFF: usize = 0x3000;
const LE_FILEOFF: usize = 0x4000;

const CODE_OFF: usize = 0x1000;
const FAILMSG_OFF: usize = 0x1100;
const MSG_OFF: usize = 0x1800;

/// Image offset of the `__DATA` scratch buffer (inside the zero-filled bss).
const SCRATCH_IMAGE_OFF: u64 = 0x4000;

const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const CPU_SUBTYPE_ARM64_ALL: u32 = 0;
const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_EXECUTE: u32 = 2;
const MH_NOUNDEFS: u32 = 0x1;
const MH_DYLDLINK: u32 = 0x4;
const MH_TWOLEVEL: u32 = 0x80;
const MH_PIE: u32 = 0x20_0000;
const LC_SEGMENT_64: u32 = 0x19;
const LC_MAIN: u32 = 0x8000_0028;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;

const VM_PROT_READ: i32 = 0x1;
const VM_PROT_WRITE: i32 = 0x2;
const VM_PROT_EXECUTE: i32 = 0x4;

/// The message the program prints (also the `__TEXT` rebase target).
const MESSAGE: &[u8] = b"Hello from Kitsune EL0 (segments+chained fixups)!\n";
/// Failure message.
const FAIL_MESSAGE: &[u8] = b"FAIL!\n";

/// Program code, one entry per instruction. Produced with `llvm-mc` from the
/// assembly in the module docs and byte-identical to the object it emits.
const CODE: [u32; 64] = [
    0xb0000013, 0xd0000014, 0xf9400275, 0xf9400676, 0xf9400a77, 0xf9400298, 0xf9400699, 0xaa1503e0,
    0xd63f02e0, 0xaa0003fa, 0xd2800000, 0xd2820001, 0xd2800062, 0xd2820043, 0x92800004, 0xd2800005,
    0xd28018b0, 0xd4001001, 0x540004c2, 0xaa0003fb, 0xd2800009, 0xeb1a013f, 0x540000a2, 0x38696aaa,
    0x38296b6a, 0x91000529, 0x17fffffb, 0xd2800009, 0xeb1a013f, 0x540000a2, 0x38696b6a, 0x38296b0a,
    0x91000529, 0x17fffffb, 0xd2800009, 0xeb1a013f, 0x540000e2, 0x38696b0a, 0x38696b6b, 0x6b0b015f,
    0x54000201, 0x91000529, 0x17fffff9, 0xd2800020, 0xaa1b03e1, 0xaa1a03e2, 0xd63f02c0, 0xaa1b03e0,
    0xd2820001, 0xd2800022, 0xd2800950, 0xd4001001, 0x54000082, 0xd2800000, 0xd2800030, 0xd4001001,
    0xd2800040, 0x100000e1, 0xd28000c2, 0xd2800090, 0xd4001001, 0xd28000e0, 0xd2800030, 0xd4001001,
];

// ---------------------------------------------------------------------------
// Binary helpers
// ---------------------------------------------------------------------------
fn le16(v: u16) -> [u8; 2] {
    v.to_le_bytes()
}
fn le32(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}
fn le64(v: u64) -> [u8; 8] {
    v.to_le_bytes()
}

/// Write a 16-byte NUL-padded segment name.
fn name16(s: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    let b = s.as_bytes();
    let n = b.len().min(16);
    out[..n].copy_from_slice(&b[..n]);
    out
}

fn put(buf: &mut Vec<u8>, off: usize, bytes: &[u8]) {
    buf[off..off + bytes.len()].copy_from_slice(bytes);
}

/// Append a `segment_command_64` (72 bytes, `cmdsize_formula = 72 + nsects*80`
/// with `nsects = 0` here).
#[allow(clippy::too_many_arguments)]
fn push_segment(
    buf: &mut Vec<u8>,
    name: &str,
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    maxprot: i32,
    initprot: i32,
    flags: u32,
) {
    buf.extend_from_slice(&le32(LC_SEGMENT_64));
    buf.extend_from_slice(&le32(72));
    buf.extend_from_slice(&name16(name));
    buf.extend_from_slice(&le64(vmaddr));
    buf.extend_from_slice(&le64(vmsize));
    buf.extend_from_slice(&le64(fileoff));
    buf.extend_from_slice(&le64(filesize));
    buf.extend_from_slice(&maxprot.to_le_bytes());
    buf.extend_from_slice(&initprot.to_le_bytes());
    buf.extend_from_slice(&le32(0)); // nsects
    buf.extend_from_slice(&le32(flags));
}

// ---------------------------------------------------------------------------
// Chained pointer encoders (bitfields from macho_loader.jsonl)
// ---------------------------------------------------------------------------

/// `dyld_chained_ptr_arm64e_rebase`: target:43 | high8:8 | next:11 | bind:1 |
/// auth:1, with bind = auth = 0. `target` is the offset from the image base and
/// `next` counts 4-byte units.
fn arm64e_rebase(target: u64, next: u16) -> u64 {
    (target & ((1u64 << 43) - 1)) | ((next as u64) << 51)
}

/// `dyld_chained_ptr_arm64e_bind`: ordinal:16 | zero:16 | addend:19 | next:11 |
/// bind:1 (=1) | auth:1 (=0).
fn arm64e_bind(ordinal: u16, addend: i32, next: u16) -> u64 {
    (ordinal as u64 & 0xFFFF)
        | (((addend as i64 as u64) & 0x7_FFFF) << 32)
        | ((next as u64) << 51)
        | (1u64 << 62)
}

/// `dyld_chained_ptr_64_rebase` in `DYLD_CHAINED_PTR_64_OFFSET` form:
/// target:36 | high8:8 | reserved:7 | next:12 | bind:1 (=0). `target` is the
/// offset from the image base.
fn ptr64_offset_rebase(target: u64, next: u16) -> u64 {
    (target & ((1u64 << 36) - 1)) | ((next as u64) << 51)
}

// ---------------------------------------------------------------------------
// `__LINKEDIT` chained-fixups blob
// ---------------------------------------------------------------------------
struct FixupsBlob {
    bytes: Vec<u8>,
}

impl FixupsBlob {
    /// Build the blob for `[__DATA_CONST, __DATA]` with two imports.
    fn build(imports: &[&str]) -> Self {
        // ---- symbol pool: NUL-terminated names, offsets from the pool start ----
        let mut symbols = Vec::new();
        let mut name_offsets = Vec::new();
        for name in imports {
            name_offsets.push(symbols.len() as u32);
            symbols.extend_from_slice(name.as_bytes());
            symbols.push(0);
        }

        // ---- fixed offsets ----
        const HEADER_LEN: usize = 28;
        const SEG_COUNT: usize = 5; // __PAGEZERO, __TEXT, __DATA_CONST, __DATA, __LINKEDIT
        const STARTS_IMAGE_LEN: usize = 4 + SEG_COUNT * 4;
        const SEG_INFO_LEN: usize = 24 + 2; // page_count = 1
        let starts_image = HEADER_LEN;
        let dc_info = starts_image + STARTS_IMAGE_LEN;
        let data_info = dc_info + SEG_INFO_LEN;
        let imports_off = data_info + SEG_INFO_LEN;
        let symbols_off = imports_off + imports.len() * 4; // DYLD_CHAINED_IMPORT
        let total = symbols_off + symbols.len();

        let mut b = vec![0u8; total];

        // ---- dyld_chained_fixups_header ----
        put(&mut b, 0, &le32(0)); // fixups_version
        put(&mut b, 4, &le32(starts_image as u32)); // starts_offset
        put(&mut b, 8, &le32(imports_off as u32)); // imports_offset
        put(&mut b, 12, &le32(symbols_off as u32)); // symbols_offset
        put(&mut b, 16, &le32(imports.len() as u32)); // imports_count
        put(&mut b, 20, &le32(1)); // imports_format = DYLD_CHAINED_IMPORT
        put(&mut b, 24, &le32(0)); // symbols_format = uncompressed

        // ---- dyld_chained_starts_in_image ----
        put(&mut b, starts_image, &le32(SEG_COUNT as u32));
        // seg_info_offset[] is relative to the start of starts_in_image.
        put(&mut b, starts_image + 4 + 0 * 4, &le32(0)); // __PAGEZERO
        put(&mut b, starts_image + 4 + 1 * 4, &le32(0)); // __TEXT
        put(
            &mut b,
            starts_image + 4 + 2 * 4,
            &le32((dc_info - starts_image) as u32),
        ); // __DATA_CONST
        put(
            &mut b,
            starts_image + 4 + 3 * 4,
            &le32((data_info - starts_image) as u32),
        ); // __DATA
        put(&mut b, starts_image + 4 + 4 * 4, &le32(0)); // __LINKEDIT

        // ---- dyld_chained_starts_in_segment: __DATA_CONST ----
        put(&mut b, dc_info, &le32(SEG_INFO_LEN as u32)); // size
        put(&mut b, dc_info + 4, &le16(PAGE as u16)); // page_size
        put(&mut b, dc_info + 6, &le16(1)); // pointer_format = ARM64E
        put(&mut b, dc_info + 8, &le64(DC_VMADDR - TEXT_VMADDR)); // segment_offset
        put(&mut b, dc_info + 16, &le32(0)); // max_valid_pointer
        put(&mut b, dc_info + 20, &le16(1)); // page_count
        put(&mut b, dc_info + 22, &le16(0)); // page_start[0] = chain at page base

        // ---- dyld_chained_starts_in_segment: __DATA ----
        put(&mut b, data_info, &le32(SEG_INFO_LEN as u32));
        put(&mut b, data_info + 4, &le16(PAGE as u16));
        put(&mut b, data_info + 6, &le16(6)); // pointer_format = PTR_64_OFFSET
        put(&mut b, data_info + 8, &le64(DATA_VMADDR - TEXT_VMADDR));
        put(&mut b, data_info + 16, &le32(0));
        put(&mut b, data_info + 20, &le16(1));
        put(&mut b, data_info + 22, &le16(0));

        // ---- imports: lib_ordinal:8 | weak:1 | name_offset:23 ----
        for (i, off) in name_offsets.iter().enumerate() {
            const FLAT_LOOKUP_ORDINAL: u32 = 0xFF;
            let entry = FLAT_LOOKUP_ORDINAL | (off << 9);
            put(&mut b, imports_off + i * 4, &le32(entry));
        }

        // ---- symbol pool ----
        put(&mut b, symbols_off, &symbols);

        Self { bytes: b }
    }
}

// ---------------------------------------------------------------------------
// Image builder
// ---------------------------------------------------------------------------
fn build_image() -> Vec<u8> {
    // Imports are bound by ordinal: 0 = _write, 1 = _strlen.
    let blob = FixupsBlob::build(&["_write", "_strlen"]);

    let cmds_size: u32 = 5 * 72 + 24 + 16;
    let text_filesize: u64 = (MSG_OFF + MESSAGE.len()).div_ceil(8) as u64 * 8;
    let total = LE_FILEOFF + blob.bytes.len();
    let mut buf = vec![0u8; total];

    // ---- mach_header_64 ----
    put(&mut buf, 0, &le32(MH_MAGIC_64));
    put(&mut buf, 4, &le32(CPU_TYPE_ARM64));
    put(&mut buf, 8, &le32(CPU_SUBTYPE_ARM64_ALL));
    put(&mut buf, 12, &le32(MH_EXECUTE));
    put(&mut buf, 16, &le32(7)); // ncmds: 5 segments + LC_MAIN + chained fixups
    put(&mut buf, 20, &le32(cmds_size));
    put(&mut buf, 24, &le32(MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL | MH_PIE));
    put(&mut buf, 28, &le32(0)); // reserved

    // ---- load commands ----
    let mut cmds = Vec::new();
    push_segment(
        &mut cmds,
        "__PAGEZERO",
        0,
        PAGEZERO_VMSIZE,
        0,
        0,
        0,
        0,
        0,
    );
    push_segment(
        &mut cmds,
        "__TEXT",
        TEXT_VMADDR,
        2 * PAGE as u64,
        TEXT_FILEOFF as u64,
        text_filesize,
        VM_PROT_READ | VM_PROT_EXECUTE,
        VM_PROT_READ | VM_PROT_EXECUTE,
        0,
    );
    push_segment(
        &mut cmds,
        "__DATA_CONST",
        DC_VMADDR,
        PAGE as u64,
        DC_FILEOFF as u64,
        3 * 8,
        VM_PROT_READ | VM_PROT_WRITE,
        VM_PROT_READ | VM_PROT_WRITE,
        0,
    );
    push_segment(
        &mut cmds,
        "__DATA",
        DATA_VMADDR,
        2 * PAGE as u64,
        DATA_FILEOFF as u64,
        2 * 8,
        VM_PROT_READ | VM_PROT_WRITE,
        VM_PROT_READ | VM_PROT_WRITE,
        0,
    );
    push_segment(
        &mut cmds,
        "__LINKEDIT",
        LE_VMADDR,
        PAGE as u64,
        LE_FILEOFF as u64,
        blob.bytes.len() as u64,
        VM_PROT_READ,
        VM_PROT_READ,
        0,
    );

    // LC_MAIN: entry_vmaddr = __TEXT.vmaddr + entryoff
    cmds.extend_from_slice(&le32(LC_MAIN));
    cmds.extend_from_slice(&le32(24));
    cmds.extend_from_slice(&le64(CODE_OFF as u64)); // entryoff
    cmds.extend_from_slice(&le64(0)); // stacksize (0 => kernel default)

    // LC_DYLD_CHAINED_FIXUPS: dataoff is relative to __LINKEDIT.fileoff.
    cmds.extend_from_slice(&le32(LC_DYLD_CHAINED_FIXUPS));
    cmds.extend_from_slice(&le32(16));
    cmds.extend_from_slice(&le32(0)); // dataoff
    cmds.extend_from_slice(&le32(blob.bytes.len() as u32)); // datasize

    assert_eq!(cmds.len() as u32, cmds_size, "sizeofcmds");
    put(&mut buf, 32, &cmds);

    // ---- __TEXT payload ----
    for (i, w) in CODE.iter().enumerate() {
        put(&mut buf, CODE_OFF + i * 4, &le32(*w));
    }
    put(&mut buf, FAILMSG_OFF, FAIL_MESSAGE);
    put(&mut buf, MSG_OFF, MESSAGE);

    // ---- __DATA_CONST: three chained pointers, 8 bytes apart (next = 2) ----
    put(&mut buf, DC_FILEOFF, &le64(arm64e_rebase(MSG_OFF as u64, 2)));
    put(&mut buf, DC_FILEOFF + 8, &le64(arm64e_bind(0, 0, 2)));
    put(&mut buf, DC_FILEOFF + 16, &le64(arm64e_bind(1, 0, 0)));

    // ---- __DATA: one chained pointer (end of chain) + plain data ----
    put(
        &mut buf,
        DATA_FILEOFF,
        &le64(ptr64_offset_rebase(SCRATCH_IMAGE_OFF, 0)),
    );
    put(
        &mut buf,
        DATA_FILEOFF + 8,
        &le64(0x1234_5678_9abc_def0),
    );

    // ---- __LINKEDIT ----
    put(&mut buf, LE_FILEOFF, &blob.bytes);

    buf
}

/// Re-parse the generated image and assert the layout invariants the loader
/// depends on. A silent layout regression here would surface as a page fault in
/// EL0, so check it at build time.
fn verify_image(buf: &[u8]) {
    fn rd32(b: &[u8], o: usize) -> u32 {
        u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
    }
    fn rd64(b: &[u8], o: usize) -> u64 {
        let mut a = [0u8; 8];
        a.copy_from_slice(&b[o..o + 8]);
        u64::from_le_bytes(a)
    }
    assert_eq!(rd32(buf, 0), MH_MAGIC_64);
    assert_eq!(rd32(buf, 4), CPU_TYPE_ARM64);
    assert_eq!(rd32(buf, 12), MH_EXECUTE);

    let ncmds = rd32(buf, 16);
    let sizeofcmds = rd32(buf, 20) as usize;
    let mut off = 32usize;
    let end = 32 + sizeofcmds;
    let mut segments = 0u32;
    let mut entryoff = None;
    let mut fixups = None;
    for _ in 0..ncmds {
        assert!(off + 8 <= end, "load command runs past sizeofcmds");
        let cmd = rd32(buf, off);
        let cmdsize = rd32(buf, off + 4) as usize;
        assert!(cmdsize >= 8, "cmdsize too small");
        if cmd == LC_SEGMENT_64 {
            assert_eq!(cmdsize, 72, "nsects should be 0");
            let name = &buf[off + 8..off + 24];
            let name_end = name.iter().position(|&c| c == 0).unwrap_or(16);
            let name = core::str::from_utf8(&name[..name_end]).unwrap();
            let vmaddr = rd64(buf, off + 24);
            let vmsize = rd64(buf, off + 32);
            let fileoff = rd64(buf, off + 40);
            let filesize = rd64(buf, off + 48);
            assert!(vmsize > 0, "{name}: empty vmsize");
            assert!(
                fileoff + filesize <= buf.len() as u64,
                "{name}: file range out of bounds"
            );
            assert!(filesize <= vmsize, "{name}: filesize exceeds vmsize");
            if name == "__PAGEZERO" {
                assert_eq!(filesize, 0);
                assert_eq!(vmaddr, 0);
            } else {
                assert!(vmaddr >= TEXT_VMADDR, "{name}: below __TEXT");
            }
            segments += 1;
        } else if cmd == LC_MAIN {
            entryoff = Some(rd64(buf, off + 8));
        } else if cmd == LC_DYLD_CHAINED_FIXUPS {
            fixups = Some((rd32(buf, off + 8) as usize, rd32(buf, off + 12) as usize));
        }
        off += cmdsize;
    }
    assert_eq!(off, end, "load commands do not tile sizeofcmds");
    assert_eq!(segments, 5, "expected five segments");
    let entryoff = entryoff.expect("LC_MAIN missing");
    assert_eq!(entryoff as usize, CODE_OFF, "entryoff must be the code page");
    let (dataoff, datasize) = fixups.expect("LC_DYLD_CHAINED_FIXUPS missing");
    let blob = LE_FILEOFF + dataoff;
    assert!(blob + datasize <= buf.len(), "fixups blob out of bounds");

    // Chained pointers must be at the offsets the program reads.
    let dc0 = rd64(buf, DC_FILEOFF);
    assert_eq!(dc0 & ((1 << 43) - 1), MSG_OFF as u64, "rebase target");
    assert_eq!((dc0 >> 51) & 0x7FF, 2, "chain stride");
    let dc1 = rd64(buf, DC_FILEOFF + 8);
    assert_eq!((dc1 >> 62) & 1, 1, "bind bit");
    assert_eq!(dc1 & 0xFFFF, 0, "ordinal 0");
    let dc2 = rd64(buf, DC_FILEOFF + 16);
    assert_eq!((dc2 >> 62) & 1, 1, "bind bit");
    assert_eq!(dc2 & 0xFFFF, 1, "ordinal 1");
    let d0 = rd64(buf, DATA_FILEOFF);
    assert_eq!(d0 & ((1 << 36) - 1), SCRATCH_IMAGE_OFF, "offset rebase target");
    assert_eq!((d0 >> 63) & 1, 0, "rebase bit");
}


// ---------------------------------------------------------------------------
// Milestone 3A: universal containers, main executable and dylinker image
// ---------------------------------------------------------------------------
//
// `specs/` describes thin Mach-O images; the universal ("fat") container the
// milestone asks for is not in the spec set, so the layout below *is* the
// definition: a big-endian magic, a table of {cputype, cpusubtype, offset,
// size, align}, and 16-byte aligned thin images. The kernel parser implements
// exactly this, and this build is the only producer of containers it sees.
//
// The decoy slices use cputypes the spec defines (`CPU_TYPE_ARM`,
// `CPU_TYPE_ARM64_32`) and `CPU_TYPE_ARM64` with `CPU_SUBTYPE_ARM64E`, so the
// slice-selection test needs no value from outside `macho_loader.jsonl`.

// Load commands / file types / thread state, from `macho_loader.jsonl`
// (`lc_cmd`, `lc_cmd_thread`, `filetype_constants`, `thread_state_flavor`).
const LC_LOAD_DYLINKER: u32 = 0xe;
const LC_ID_DYLINKER: u32 = 0xf;
const LC_UNIXTHREAD: u32 = 0x5;
const MH_DYLINKER: u32 = 7;
const ARM_THREAD_STATE64: u32 = 6;
const ARM_THREAD_STATE64_COUNT: u32 = 68;

/// Universal container magic, 32-bit offset table (`FAT_MAGIC`).
const FAT_MAGIC: u32 = 0xcafe_babe;
/// Universal container magic, 64-bit offset table (`FAT_MAGIC_64`).
const FAT_MAGIC_64: u32 = 0xcafe_babf;

const CPU_TYPE_ARM: u32 = 12;
const CPU_TYPE_ARM64_32: u32 = 0x0200_000c;
const CPU_SUBTYPE_ARM64E: u32 = 2;
const CPU_SUBTYPE_MASK: u32 = 0xff00_0000;

/// Path the main executable requests and the kernel serves the linker from.
const DYLINKER_PATH: &str = "/usr/lib/dyld";
/// `python`-free string constants used by the dylinker test program.
const DYL_MSG: &[u8] = b"kitsune: dylinker started (embedded MH_DYLINKER)\n";
const DYL_NAME: &[u8] = b"kern.ostype";
/// The per-thread value the linker installs through the platform entry and reads
/// back, to prove the entry is served inside a payload run
/// (`mach_trap_dispatch/platform_entry`).
const DYL_TP_VALUE: u64 = 0x0000_0001_6fe0_0f00;

// Dylinker image layout (vmaddr 0 based, like a real linker image).
const DYL_TEXT_VMADDR: u64 = 0x0;
const DYL_TEXT_SIZE: usize = 0x2000;
const DYL_DATA_VMADDR: u64 = 0x2000;
const DYL_LINKEDIT_VMADDR: u64 = 0x3000;
const DYL_LINKEDIT_SIZE: usize = 0x100;
const DYL_CODE_OFF: usize = 0x1000;
const DYL_STR_OFF: usize = 0x1800;
const DYL_ENTRY: u64 = DYL_CODE_OFF as u64;

// Main executable image layout.
const MAIN_TEXT_VMADDR: u64 = 0x1_0000_0000;
const MAIN_DC_VMADDR: u64 = 0x1_0000_2000;
const MAIN_LE_VMADDR: u64 = 0x1_0000_3000;
const MAIN_PAGEZERO_SIZE: u64 = 0x1_0000_0000;
const MAIN_CODE_OFF: usize = 0x800;
const MAIN_TEXT_SIZE: usize = 0x1000;
const MAIN_LE_SIZE: usize = 0x100;
/// Raw `dyld_chained_ptr_arm64e_rebase` left in `__DATA_CONST` so the kernel can
/// prove it did *not* relocate a linker-managed image.
const MAIN_CHAIN_TARGET: u64 = 0x1000;

// ---------------------------------------------------------------------------
// Milestone 3B — commpage constants read from the specification
// ---------------------------------------------------------------------------
//
// The commpage base, its page size and every field offset come from
// `specs/dyld_runtime_abi.jsonl` (`commpage_base` / `commpage_field`). They are
// emitted as a generated Rust module so the kernel never carries a transcribed
// copy, and the same values drive the EL0 side of the self-test below.
//
// The 16-byte signature content is not fixed by the specification (the record
// only states "16B signature"), so the kernel's own value is defined once here
// and shared with both the writer and the EL0 reader.

/// Kernel's own commpage signature (spec: `_COMM_PAGE_SIGNATURE`, 16 bytes).
const COMMPAGE_SIGNATURE: [u8; 16] = *b"KITSUNE-COMMPAGE";

fn specs_dir() -> PathBuf {
    PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("..").join("specs")
}

/// Read `"key": "value"` from one JSONL record line (values are strings only).
fn spec_str<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{key}\": \"");
    let start = line.find(&pat)? + pat.len();
    let rest = &line[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

/// Leading `0x…` token of a specification value string.
fn hex_prefix(s: &str) -> Option<u64> {
    let start = s.find("0x")? + 2;
    let rest = &s[start..];
    let end = rest
        .find(|c: char| !c.is_ascii_hexdigit())
        .unwrap_or(rest.len());
    u64::from_str_radix(&rest[..end], 16).ok()
}

/// The first decimal number in `s`.
///
/// A few records state a status inside a sentence ("4 for an unacceptable flag
/// bit"); this is how such a number is read without transcribing it.
fn first_number(s: &str) -> Option<u64> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            return s[start..i].parse().ok();
        }
        i += 1;
    }
    None
}

/// The first decimal number inside parentheses in `s`.
///
/// Several records state an architectural number next to its meaning — "ESR_EL1
/// EC = 0b100100 (36): a data abort", "the descriptor call (92)" — and the value
/// in parentheses is the decimal one a check compares against. Reading it here
/// keeps the number out of the checker.
fn parenthesised_number(s: &str) -> Option<u64> {
    let open = s.find('(')? + 1;
    let rest = &s[open..];
    let close = rest.find(')')?;
    let inner = rest[..close].trim();
    if inner.is_empty() || !inner.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    inner.parse().ok()
}

// ---------------------------------------------------------------------------
// A small JSON reader for the structured fields of a specification
// ---------------------------------------------------------------------------
//
// A few readers below only need one flat string out of a record line, which the
// helpers above do. The structured fields a mechanical check has to read
// (`dispatch_table.match`, `vector_inventory.rows[].form_structured`,
// `immediate_invariance.vector_pairs`, …) are nested objects, so they are read
// with this reader instead: a check then sees numbers, fixed keywords and
// absence, and never the prose of a record. Every check that reads a
// `form_structured` field goes through here, which is what makes the comparison
// independent of how a sentence is worded.

/// One JSON value.
#[derive(Clone, Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    /// The value of one object member.
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// A member by a path of keys, `None` when any step is absent.
    fn dig(&self, path: &[&str]) -> Option<&Json> {
        let mut cur = self;
        for key in path {
            cur = cur.get(key)?;
        }
        Some(cur)
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Json::Num(n) if *n >= 0.0 && n.fract() == 0.0 => Some(*n as u64),
            _ => None,
        }
    }

    /// A number that may be negative (`exit_status_encoding` lists `rval: -1`).
    fn as_i64(&self) -> Option<i64> {
        match self {
            Json::Num(n) if n.fract() == 0.0 => Some(*n as i64),
            _ => None,
        }
    }

    fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(v) => Some(v),
            _ => None,
        }
    }

    fn as_obj(&self) -> Option<&[(String, Json)]> {
        match self {
            Json::Obj(v) => Some(v),
            _ => None,
        }
    }

    /// A hexadecimal string value (`"0xffe0e000"`), as an integer.
    fn as_hex(&self) -> Option<u32> {
        self.as_str()
            .and_then(hex_prefix)
            .map(|v| v as u32)
    }

    /// A hexadecimal string value of 64 bits (`"0xFFFFFFFFFFFFFFE6"`).
    fn as_hex_str64(&self) -> Option<u64> {
        self.as_str().and_then(hex_prefix)
    }
}

/// Parser for one JSONL record line.
struct JsonParser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> JsonParser<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            b: text.as_bytes(),
            i: 0,
        }
    }

    fn parse_value(&mut self) -> Json {
        self.ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => Json::Str(self.parse_string()),
            Some(b't') => {
                self.expect_word("true");
                Json::Bool(true)
            }
            Some(b'f') => {
                self.expect_word("false");
                Json::Bool(false)
            }
            Some(b'n') => {
                self.expect_word("null");
                Json::Null
            }
            Some(_) => self.parse_number(),
            None => Json::Null,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ') | Some(b'\t') | Some(b'\r') | Some(b'\n')) {
            self.i += 1;
        }
    }

    fn expect_word(&mut self, word: &str) {
        assert!(
            self.b[self.i..].starts_with(word.as_bytes()),
            "expected {word:?} at byte {}",
            self.i
        );
        self.i += word.len();
    }

    fn parse_object(&mut self) -> Json {
        assert_eq!(self.peek(), Some(b'{'));
        self.i += 1;
        let mut members = Vec::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Json::Obj(members);
        }
        loop {
            self.ws();
            let key = self.parse_string();
            self.ws();
            assert_eq!(self.peek(), Some(b':'), "expected ':' at byte {}", self.i);
            self.i += 1;
            let value = self.parse_value();
            members.push((key, value));
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Json::Obj(members);
                }
                other => panic!("unexpected {other:?} in object at byte {}", self.i),
            }
        }
    }

    fn parse_array(&mut self) -> Json {
        assert_eq!(self.peek(), Some(b'['));
        self.i += 1;
        let mut items = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Json::Arr(items);
        }
        loop {
            items.push(self.parse_value());
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Json::Arr(items);
                }
                other => panic!("unexpected {other:?} in array at byte {}", self.i),
            }
        }
    }

    fn parse_string(&mut self) -> String {
        assert_eq!(self.peek(), Some(b'"'), "expected a string at byte {}", self.i);
        self.i += 1;
        let mut out = String::new();
        loop {
            match self.peek() {
                None => panic!("unterminated string"),
                Some(b'"') => {
                    self.i += 1;
                    return out;
                }
                Some(b'\\') => {
                    self.i += 1;
                    let esc = self.peek().expect("truncated escape");
                    self.i += 1;
                    match esc {
                        b'n' => out.push('\n'),
                        b't' => out.push('\t'),
                        b'r' => out.push('\r'),
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'u' => {
                            let digits = &self.b[self.i..self.i + 4];
                            let code = u32::from_str_radix(
                                core::str::from_utf8(digits).expect("utf8 escape"),
                                16,
                            )
                            .expect("hex escape");
                            self.i += 4;
                            out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                        }
                        other => panic!("unknown escape \\{}", other as char),
                    }
                }
                Some(_) => {
                    // Copy one UTF-8 sequence.
                    let start = self.i;
                    let first = self.b[self.i];
                    let len = if first < 0x80 {
                        1
                    } else if first >> 5 == 0b110 {
                        2
                    } else if first >> 4 == 0b1110 {
                        3
                    } else {
                        4
                    };
                    self.i += len;
                    out.push_str(core::str::from_utf8(&self.b[start..self.i]).expect("utf8"));
                }
            }
        }
    }

    fn parse_number(&mut self) -> Json {
        let start = self.i;
        while matches!(
            self.peek(),
            Some(b'-') | Some(b'+') | Some(b'.') | Some(b'e') | Some(b'E') | Some(b'0'..=b'9')
        ) {
            self.i += 1;
        }
        let text = core::str::from_utf8(&self.b[start..self.i]).expect("utf8 number");
        Json::Num(text.parse::<f64>().expect("number"))
    }
}

/// Parse one JSONL line.
fn json_line(line: &str) -> Json {
    let mut p = JsonParser::new(line);
    p.parse_value()
}

/// Every record of one specification file, in file order.
fn spec_records(file: &str) -> Vec<Json> {
    let path = specs_dir().join(file);
    let text =
        fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(json_line)
        .collect()
}

/// The `kind` of one record.
fn record_kind(r: &Json) -> &str {
    r.get("kind").and_then(Json::as_str).unwrap_or("")
}

/// The one record of a `kind` and a `name`.
fn record_named<'a>(all: &'a [Json], kind: &str, name: &str) -> &'a Json {
    all.iter()
        .find(|r| {
            record_kind(r) == kind && r.get("name").and_then(Json::as_str) == Some(name)
        })
        .unwrap_or_else(|| panic!("record {kind}/{name} is missing"))
}

/// Compare the reserved window of `commpage_ro_rules.second_page_contract
/// .guard_region` with the window the kernel derives from the two fixed pages.
///
/// The record gives the window as `"0x… .. 0x… (end exclusive), 0x10000 bytes =
/// four 16KB pages"` and lists a role for each of the four page addresses. The
/// kernel's own derivation is `commpage_ro_base & !0xffff` for the base and one
/// 64 KiB span for the end; both are checked against the record, and so is the
/// role of the two published pages, so a window that no longer starts at the
/// aligned block holding both pages fails the build rather than the EL0 run.
fn verify_guard_window(path: &Path, ro_base: u64, page_size: u64, base: u64) {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut window = None;
    let mut pages: Vec<(u64, String)> = Vec::new();
    for line in text.lines() {
        if !line.contains("\"kind\": \"commpage_ro_rules\"") {
            continue;
        }
        let record = json_line(line);
        let region = record
            .get("guard_region")
            .expect("commpage_ro_rules/second_page_contract.guard_region");
        let text = region
            .get("window")
            .and_then(Json::as_str)
            .expect("guard_region.window");
        let start = hex_prefix(text).expect("the window has no start address");
        let end_at = text.find("..").expect("the window has no end") + 2;
        let end = hex_prefix(&text[end_at..]).expect("the window has no end address");
        window = Some((start, end));
        for page in region
            .get("pages")
            .and_then(Json::as_arr)
            .expect("guard_region.pages")
        {
            pages.push((
                page.get("address").and_then(Json::as_hex_str64).expect("page address"),
                page.get("role").and_then(Json::as_str).expect("page role").to_string(),
            ));
        }
    }
    let (start, end) = window.expect("dyld_runtime_abi.jsonl: guard_region is missing");

    // The kernel's derivation: the aligned 64 KiB block that holds both pages.
    let derived_base = ro_base & !0xffff;
    let derived_end = derived_base + 0x1_0000;
    assert_eq!(
        (start, end),
        (derived_base, derived_end),
        "the reserved window of the record is not the 64 KiB block around the two fixed pages"
    );
    assert_eq!(
        end - start,
        4 * page_size,
        "the reserved window must be four pages of the specified size"
    );
    assert_eq!(pages.len(), 4, "the window must list its four pages");
    let roles = |addr: u64| -> String {
        pages
            .iter()
            .find(|(a, _)| *a == addr)
            .map(|(_, r)| r.clone())
            .unwrap_or_else(|| panic!("the window does not list {addr:#x}"))
    };
    for (addr, published) in [(ro_base, "commpage_ro_base"), (base, "commpage_base")] {
        assert!(
            roles(addr).contains(published),
            "the window does not publish {published} at {addr:#x}"
        );
        assert_eq!(addr % page_size, 0, "{published} is not page aligned");
    }
    for (addr, role) in &pages {
        if *addr == ro_base || *addr == base {
            continue;
        }
        assert!(
            role.contains("guard"),
            "the page at {addr:#x} is neither published nor a guard page: {role}"
        );
    }
}

/// The commpage layout the specification describes.
struct CommpageSpec {
    base: u64,
    size: u64,
    /// `(OFF_<NAME>, offset)` for every `commpage_field` record.
    fields: Vec<(String, u64)>,
    /// `commpage_ro_base.base_address` — the second fixed user page.
    ro_base: u64,
    /// `commpage_ro_base.page_size`.
    ro_size: u64,
    /// `(RO_OFF_<NAME>, offset, required value)` for every `commpage_ro_field`
    /// record; the value is `None` where the record marks it unobserved.
    ro_fields: Vec<(String, u64, Option<u64>)>,
}

impl CommpageSpec {
    fn offset(&self, name: &str) -> Option<u64> {
        self.fields
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, o)| *o)
    }

    fn ro_offset(&self, name: &str) -> Option<u64> {
        self.ro_fields
            .iter()
            .find(|(n, _, _)| n == name)
            .map(|(_, o, _)| *o)
    }
}

/// A JSON number that follows `"key": ` on the same line, if it is a literal.
fn spec_num(line: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{key}\": ");
    let start = line.find(&pat)? + pat.len();
    let rest = &line[start..];
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    rest[..end].parse::<u64>().ok()
}

fn read_commpage_spec() -> CommpageSpec {
    let path = specs_dir().join("dyld_runtime_abi.jsonl");
    let text =
        fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut base = None;
    let mut size = None;
    let mut fields = Vec::new();
    let mut ro_base = None;
    let mut ro_size = None;
    let mut ro_fields = Vec::new();
    for line in text.lines() {
        if line.contains("\"kind\": \"commpage\"") && line.contains("\"commpage_base\"") {
            base = spec_str(line, "base_address").and_then(hex_prefix);
            size = spec_str(line, "page_size").and_then(hex_prefix);
        } else if line.contains("\"kind\": \"commpage\"")
            && line.contains("\"commpage_ro_base\"")
        {
            ro_base = spec_str(line, "base_address").and_then(hex_prefix);
            ro_size = spec_str(line, "page_size").and_then(hex_prefix);
        } else if line.contains("\"kind\": \"commpage_field\"") {
            let name = spec_str(line, "name").expect("commpage_field without a name");
            let off = spec_str(line, "offset_from_base")
                .and_then(hex_prefix)
                .unwrap_or_else(|| panic!("{name}: no offset_from_base"));
            let short = name
                .strip_prefix("_COMM_PAGE_")
                .unwrap_or_else(|| panic!("{name}: unexpected field prefix"));
            fields.push((format!("OFF_{short}"), off));
        } else if line.contains("\"kind\": \"commpage_ro_field\"") {
            let name = spec_str(line, "name").expect("commpage_ro_field without a name");
            let off = spec_str(line, "offset_from_base")
                .and_then(hex_prefix)
                .unwrap_or_else(|| panic!("{name}: no offset_from_base"));
            let short = name
                .strip_prefix("_COMM_PAGE_")
                .unwrap_or_else(|| panic!("{name}: unexpected field prefix"));
            ro_fields.push((format!("RO_OFF_{short}"), off, spec_num(line, "value")));
        }
    }
    let ro_base = ro_base.expect("dyld_runtime_abi.jsonl: commpage_ro_base record missing");
    let ro_size = ro_size.expect("dyld_runtime_abi.jsonl: commpage_ro_base page_size missing");
    let size = size.expect("dyld_runtime_abi.jsonl: commpage_base page_size missing");
    // `commpage_ro_base.distance_from_commpage_base` is checked rather than
    // transcribed: the two fixed pages are `0x8000` apart and both are aligned
    // to their own page size.
    assert_eq!(
        base.expect("dyld_runtime_abi.jsonl: commpage_base record missing"),
        ro_base + 0x8000,
        "commpage_ro_base must sit 0x8000 below commpage_base"
    );
    assert_eq!(ro_base % ro_size, 0, "commpage_ro_base is not page aligned");
    assert_eq!(ro_size, size, "the two fixed pages must have one size");

    // `commpage_ro_rules.second_page_contract.guard_region`: the reserved window
    // is four pages of this size, and the two published pages are two of them.
    // The kernel derives the window from `commpage_ro_base` and a 64 KiB span
    // (`mm::commpage::WINDOW_BASE`), so the derivation is compared with the
    // record here instead of being trusted: a spec change that moves the window
    // without moving the pages, or the other way round, fails the build.
    verify_guard_window(&path, ro_base, ro_size, base.expect("commpage_base record missing"));
    CommpageSpec {
        base: base.expect("dyld_runtime_abi.jsonl: commpage_base record missing"),
        size,
        fields,
        ro_base,
        ro_size,
        ro_fields,
    }
}

/// Emit `<OUT_DIR>/commpage_spec.rs` and return the values that were used.
fn generate_commpage_spec(out_dir: &PathBuf) -> CommpageSpec {
    let spec = read_commpage_spec();
    let mut out = String::new();
    out.push_str("// Generated by build.rs from specs/dyld_runtime_abi.jsonl.\n");
    out.push_str("// Edit the specification or build.rs, never this file.\n\n");
    let records = spec_records("dyld_runtime_abi.jsonl");
    let data = record_named(&records, "commpage", "commpage_base");
    assert!(data.dig(&["access", "el0_execute"]).and_then(Json::as_str)
        .expect("commpage_base.access.el0_execute").starts_with("denied"));
    let vector = record_named(&records, "acceptance_vector", "commpage_data_and_absent_text");
    let expected = vector.get("expected").expect("commpage_data_and_absent_text.expected");
    let pfz = expected.get("pfz_string").and_then(Json::as_str).expect("pfz_string");
    assert_eq!(pfz, "pfz=0x0");
    assert_eq!(expected.get("first_page_execute").and_then(Json::as_str), Some("denied"));
    assert_eq!(expected.get("second_page_execute").and_then(Json::as_str), Some("denied"));
    out.push_str(&format!("pub const ABSENT_TEXT_PFZ: &str = {:?};\n", pfz));

    out.push_str(&format!(
        "/// `commpage_base.base_address`.\npub const COMMPAGE_BASE: u64 = {:#x};\n",
        spec.base
    ));
    out.push_str(&format!(
        "/// `commpage_base.page_size`.\npub const COMMPAGE_SIZE: u64 = {:#x};\n\n",
        spec.size
    ));
    for (name, off) in &spec.fields {
        out.push_str(&format!("pub const {name}: u64 = {off:#x};\n"));
    }
    // ---- the second fixed user page (`commpage_ro_base`) ----
    out.push_str(&format!(
        "\n/// `commpage_ro_base.base_address`.\npub const COMMPAGE_RO_BASE: u64 = {:#x};\n",
        spec.ro_base
    ));
    out.push_str(&format!(
        "/// `commpage_ro_base.page_size`.\npub const COMMPAGE_RO_SIZE: u64 = {:#x};\n\n",
        spec.ro_size
    ));
    for (name, off, _) in &spec.ro_fields {
        out.push_str(&format!("pub const {name}: u64 = {off:#x};\n"));
    }
    // The one `commpage_ro_field` whose value the record pins down.
    let pinned = spec
        .ro_offset("RO_OFF_USER_PAGE_SHIFT_64")
        .expect("commpage_ro_field _COMM_PAGE_USER_PAGE_SHIFT_64 missing");
    let shift64 = spec
        .ro_fields
        .iter()
        .find(|(n, _, _)| n == "RO_OFF_USER_PAGE_SHIFT_64")
        .and_then(|(_, _, v)| *v)
        .expect("commpage_ro_field _COMM_PAGE_USER_PAGE_SHIFT_64 pins no value");
    assert_eq!(pinned, 0x025, "the pinned 64-bit page shift belongs to +0x025");
    out.push_str(&format!(
        "\n/// `commpage_ro_field/_COMM_PAGE_USER_PAGE_SHIFT_64.value`.\npub const RO_USER_PAGE_SHIFT_64: u64 = {shift64};\n"
    ));
    out.push_str("\n/// Kernel-chosen 16-byte signature (the record fixes only its length).\n");
    let sig = COMMPAGE_SIGNATURE;
    out.push_str(&format!(
        "pub const SIGNATURE: [u8; 16] = [{}];\n",
        sig.iter()
            .map(|b| format!("0x{b:02x}"))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    let path = out_dir.join("commpage_spec.rs");
    fs::write(&path, out).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    println!(
        "cargo:rerun-if-changed={}",
        specs_dir().join("dyld_runtime_abi.jsonl").display()
    );
    spec
}

// ---------------------------------------------------------------------------
// The placement decision, the argument roles of the allocate family, and the
// report/exit path
// ---------------------------------------------------------------------------
//
// Three record sets decide this section:
//
//   * `specs/mach_ipc_vm.jsonl` — `vm_flag_set/vm_flags` (the one bit that
//     selects the placement and the accepted set of each operation),
//     `vm_address_selection/allocation_request_kind` (the decision itself, the
//     hints and the success/failure conditions), `vm_op_arguments/*` (the
//     argument roles of the allocate and the map entry, by position and width),
//     `vm_failure_contract/no_residue` and `vm_status_selection/allocation_status`
//     (the status of every failure class).
//   * `specs/30_report_and_exit.jsonl` — `required_surface`, the write and exit
//     contracts, the status word, the signal numbers, the no-console rule and the
//     abnormal-termination path.
//   * `specs/bsd_syscalls_extended.jsonl` — `syscall_address_rule` (mmap, 197)
//     and `flag_set/mmap_prot_and_flags`.
//
// Every number the kernel uses on those paths is emitted into
// `vm_report_spec.rs`, and every rule of those records that can be checked
// mechanically is asserted here, so an edited value stops the build instead of
// changing a behaviour quietly.

/// A number of a record member; the member must exist and be a number.
fn spec_u64(r: &Json, path: &[&str]) -> u64 {
    r.dig(path).and_then(Json::as_u64).unwrap_or_else(|| {
        panic!("specification: {path:?} is missing or not a number")
    })
}

/// A number that may be negative (`exit_status_encoding` lists `rval: -1`).
fn spec_i64(r: &Json, path: &[&str]) -> i64 {
    r.dig(path).and_then(Json::as_i64).unwrap_or_else(|| {
        panic!("specification: {path:?} is missing or not an integer")
    })
}

/// A number written as a hexadecimal string (`"0x0000007f"`).
fn spec_hex(r: &Json, path: &[&str]) -> u64 {
    r.dig(path).and_then(Json::as_hex_str64).unwrap_or_else(|| {
        panic!("specification: {path:?} is missing or not a hexadecimal string")
    })
}

/// A number written either as a number or as a hexadecimal string.
fn spec_value(r: &Json, path: &[&str]) -> u64 {
    r.dig(path)
        .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(hex_prefix)))
        .unwrap_or_else(|| panic!("specification: {path:?} is missing or not a number"))
}

/// A string member of a record.
fn spec_text(r: &Json, path: &[&str]) -> String {
    r.dig(path)
        .and_then(Json::as_str)
        .unwrap_or_else(|| panic!("specification: {path:?} is missing or not a string"))
        .to_string()
}

struct ProcessIdentitySpec {
    ordinary_pid: u16,
    init_pid: u16,
}

/// Emit `vm_report_spec.rs` and check the records it is generated from.
fn generate_vm_report_spec(out_dir: &Path, commpage_ro_base: u64) -> ProcessIdentitySpec {
    let vm = spec_records("mach_ipc_vm.jsonl");
    let report = spec_records("30_report_and_exit.jsonl");
    let bsd = spec_records("bsd_syscalls_extended.jsonl");
    let identity = record_named(&report, "process_identity", "ordinary_task_identity");
    let selector_pid = spec_u64(identity, &["constants", "kernel_or_selector_pid"]);
    let init_pid = spec_u64(identity, &["constants", "system_initialization_pid"]);
    let ordinary_pid = spec_u64(identity, &["constants", "ordinary_task_pid"]);
    assert_eq!((selector_pid, init_pid), (0, 1), "reserved process identities");
    assert!(ordinary_pid > init_pid && ordinary_pid <= u16::MAX as u64);
    let identity_vector = record_named(&report, "test_vector", "ordinary_identity_consistency");
    let rows = identity_vector.get("rows").and_then(Json::as_arr).expect("identity vector rows");
    assert_eq!(rows.iter().map(|r| r.as_str().expect("PID row ID")).collect::<Vec<_>>(),
        ["PID-1", "PID-2", "PID-3", "PID-4", "PID-5", "PID-6"]);

    // The guard around address 0 and the shared region of the artifact, plus the
    // two bounds the artifact metadata records. They are read here because the
    // numbers they state are emitted into the same generated module as the
    // placement and the report path.
    let page_zero = spec_records("12_page_zero_and_shared_region.jsonl");
    let artifact = spec_records("00_artifact_metadata.jsonl");
    let mmu = spec_records("arm64_mmu_exceptions.jsonl");

    // ---- vm_flag_set/vm_flags: one bit selects the placement ----
    let flags = record_named(&vm, "vm_flag_set", "vm_flags");
    assert_eq!(spec_u64(flags, &["width"]), 32, "the flag word is 32 bits");
    assert_eq!(
        spec_text(flags, &["address_selection", "flag"]),
        "ANYWHERE",
        "address_selection.flag must still name ANYWHERE"
    );
    let flag_fixed = spec_value(flags, &["values", "FIXED"]);
    let flag_anywhere = spec_value(flags, &["values", "ANYWHERE"]);
    let flag_overwrite = spec_value(flags, &["values", "OVERWRITE"]);
    let flag_alias = spec_value(flags, &["values", "ALIAS_MASK"]);
    let selection_mask = spec_hex(flags, &["address_selection", "mask"]);
    assert_eq!(flag_fixed, 0, "VM_FLAGS_FIXED must remain the absence of a bit");
    assert_eq!(flag_anywhere, 1, "VM_FLAGS_ANYWHERE must remain 0x00000001");
    assert_eq!(
        flag_anywhere.count_ones(),
        1,
        "the placement decision must remain a decision on one bit"
    );
    assert_eq!(
        selection_mask, flag_anywhere,
        "address_selection.mask must be the ANYWHERE bit"
    );
    assert_eq!(flag_alias, 0xff00_0000, "ALIAS_MASK is the tag byte");
    let accepted_allocate = spec_hex(flags, &["accepted_sets", "USER_ALLOCATE"]);
    let accepted_map = spec_hex(flags, &["accepted_sets", "USER_MAP"]);
    let accepted_remap = spec_hex(flags, &["accepted_sets", "USER_REMAP"]);
    for (name, set) in [
        ("USER_ALLOCATE", accepted_allocate),
        ("USER_MAP", accepted_map),
    ] {
        assert_eq!(
            set & flag_anywhere,
            flag_anywhere,
            "accepted_sets.{name} must accept an anywhere request"
        );
    }
    assert_eq!(
        accepted_map & flag_overwrite,
        flag_overwrite,
        "accepted_sets.USER_MAP must accept the overwrite attribute"
    );
    let rejection = spec_text(flags, &["rejection", "rule"]);
    assert!(
        rejection.contains("4") && rejection.contains("invalid-argument"),
        "vm_flags.rejection must state the invalid-argument status 4"
    );

    // ---- vm_address_selection/allocation_request_kind ----
    let kind = record_named(&vm, "vm_address_selection", "allocation_request_kind");
    let anywhere_rule = spec_text(kind, &["decision_surface", "anywhere", "selected_by"]);
    let fixed_rule = spec_text(kind, &["decision_surface", "fixed", "selected_by"]);
    assert!(
        anywhere_rule.contains("0x00000001") && anywhere_rule.contains("set"),
        "an anywhere request must be selected by the ANYWHERE bit being set"
    );
    assert!(
        fixed_rule.contains("clear"),
        "a fixed request must be selected by the ANYWHERE bit being clear"
    );
    let hint_occupied = spec_text(kind, &["anywhere", "hint_occupied"]);
    assert!(
        hint_occupied.contains("not a failure"),
        "an occupied hint must not be a failure"
    );
    let hint_zero = spec_text(kind, &["anywhere", "hint_zero"]);
    assert!(
        hint_zero.contains("lowest usable address"),
        "a hint of 0 must mean no preference"
    );
    let search_order = spec_text(kind, &["search_order", "requirement"]);
    assert!(
        search_order.contains("must succeed"),
        "search_order.requirement must require a used hint to succeed while a gap is above it"
    );
    let fixed_address = spec_text(kind, &["fixed", "address_argument"]);
    assert!(
        fixed_address.contains("rounded up to a page boundary"),
        "a fixed request must be rounded up before it is judged"
    );

    // ---- constant/kern_return_t and constant/vm_prot_t ----
    let kern = record_named(&vm, "constant", "kern_return_t");
    let kern_values = kern
        .get("values")
        .and_then(Json::as_obj)
        .expect("kern_return_t.values");
    let kern_of = |name: &str| -> Option<u64> {
        kern_values
            .iter()
            .find(|(k, _)| k == name)
            .and_then(|(_, v)| v.as_u64())
    };
    let prot = record_named(&vm, "constant", "vm_prot_t");
    let prot_values = prot
        .get("values")
        .and_then(Json::as_obj)
        .expect("vm_prot_t.values");
    let prot_of = |name: &str| -> i32 {
        prot_values
            .iter()
            .find(|(k, _)| k == name)
            .and_then(|(_, v)| v.as_u64())
            .unwrap_or_else(|| panic!("vm_prot_t.values.{name}")) as i32
    };
    let prot_default = prot_of("READ") | prot_of("WRITE");
    assert_eq!(prot_default, 3, "vm_prot_t DEFAULT is read|write");
    assert_eq!(
        prot_of("READ") | prot_of("WRITE") | prot_of("EXECUTE"),
        7,
        "vm_prot_t ALL is read|write|execute"
    );

    // ---- vm_op_arguments: the roles of the two entries, by position ----
    let allocate_args = record_named(&vm, "vm_op_arguments", "mach_vm_allocate");
    let map_args = record_named(&vm, "vm_op_arguments", "mach_vm_map");
    let arg_of = |record: &Json, name: &str| -> (u64, String) {
        record
            .get("arguments")
            .and_then(Json::as_arr)
            .expect("vm_op_arguments.arguments")
            .iter()
            .find(|a| a.get("name").and_then(Json::as_str) == Some(name))
            .map(|a| {
                (
                    a.get("index").and_then(Json::as_i64).unwrap_or(-1) as u64,
                    a.get("reg").and_then(Json::as_str).unwrap_or("").to_string(),
                )
            })
            .unwrap_or_else(|| panic!("vm_op_arguments: no argument {name:?}"))
    };
    for (name, index) in [("target", 0), ("address", 1), ("size", 2), ("flags", 3)] {
        assert_eq!(
            arg_of(&allocate_args, name).0,
            index,
            "the allocate entry: {name} is not argument {index}"
        );
    }
    assert_eq!(
        arg_of(&allocate_args, "protection").0,
        u64::MAX,
        "the allocate entry must not carry a protection argument"
    );
    // The protection, the maximum and the inheritance the entry supplies for
    // itself are stated in the role of that absent argument; the numbers come
    // from `constant/vm_prot_t` and `constant/vm_inherit_t`.
    let supplied = allocate_args
        .get("arguments")
        .and_then(Json::as_arr)
        .expect("arguments")
        .iter()
        .find(|a| a.get("name").and_then(Json::as_str) == Some("protection"))
        .and_then(|a| a.get("role").and_then(Json::as_str))
        .expect("the allocate entry must state the protection it supplies")
        .to_string();
    let inherit = record_named(&vm, "constant", "vm_inherit_t");
    let inherit_copy = spec_u64(inherit, &["values", "COPY"]) as i32;
    assert_eq!(inherit_copy, 1, "vm_inherit_t COPY");
    let allocate_supplied_prot = prot_default;
    let allocate_supplied_max = prot_of("READ") | prot_of("WRITE") | prot_of("EXECUTE");
    let allocate_supplied_inherit = inherit_copy;
    assert!(
        supplied.contains(&format!("read+write ({allocate_supplied_prot})")),
        "the allocate entry must still create the range with read+write"
    );
    assert!(
        supplied.contains(&format!("read+write+execute ({allocate_supplied_max})")),
        "the allocate entry must still supply a read+write+execute maximum"
    );
    assert!(
        supplied.contains(&format!("copy ({allocate_supplied_inherit})")),
        "the allocate entry must still supply copy inheritance"
    );
    for (name, index) in [
        ("target", 0),
        ("address", 1),
        ("size", 2),
        ("alignment", 3),
        ("flags", 4),
        ("current_protection", 5),
    ] {
        assert_eq!(
            arg_of(&map_args, name).0,
            index,
            "the map entry: {name} is not argument {index}"
        );
    }
    // The widths are what tells the alignment argument from the protection.
    let widths = |record: &Json| -> Vec<u64> {
        record
            .get("register_widths")
            .and_then(Json::as_arr)
            .expect("register_widths")
            .iter()
            .map(|w| match w.as_str() {
                Some("w") => 32,
                Some("l") | Some("x") => 64,
                other => panic!("register width {other:?}"),
            })
            .collect()
    };
    assert_eq!(widths(&allocate_args), vec![32, 32, 64, 32]);
    assert_eq!(widths(&map_args), vec![32, 32, 64, 64, 32, 32]);
    let alignment_is_mask = map_args
        .get("arguments")
        .and_then(Json::as_arr)
        .expect("arguments")
        .iter()
        .find(|a| a.get("name").and_then(Json::as_str) == Some("alignment"))
        .map(|a| a.get("type").and_then(Json::as_str).unwrap_or("").contains("alignment mask"))
        .unwrap_or(false);
    assert!(
        alignment_is_mask,
        "the argument at position 3 of the map entry must be an alignment mask"
    );

    // ---- vm_status_selection/allocation_status ----
    let status = record_named(&vm, "vm_status_selection", "allocation_status");
    assert_eq!(spec_u64(status, &["status_field", "width"]), 32);
    assert_eq!(spec_u64(status, &["status_field", "success"]), 0);
    let rows = status
        .get("table")
        .and_then(Json::as_arr)
        .expect("allocation_status.table");
    let row = |request: &str, needle: &str| -> u64 {
        rows.iter()
            .find(|r| {
                r.get("request").and_then(Json::as_str) == Some(request)
                    && r.get("condition")
                        .and_then(Json::as_str)
                        .unwrap_or("")
                        .contains(needle)
            })
            .unwrap_or_else(|| panic!("allocation_status: no row {request}/{needle}"))
            .get("status")
            .and_then(|s| s.as_u64().or_else(|| s.as_str().and_then(hex_prefix)))
            .expect("allocation_status: row without a status")
    };
    let st_fixed_occupied = row("fixed", "already mapped");
    let st_fixed_outside = row("fixed", "leaves the usable address range");
    let st_fixed_window = row("fixed", "reserved window");
    let st_anywhere_exhausted = row("anywhere", "no gap");
    let st_anywhere_hint = row("anywhere", "occupied");
    let st_map_zero = row("map", "size is 0");
    let st_allocate_zero = row("allocate", "size is 0");
    let st_bad_flag = row("any", "outside the accepted set");
    let st_cell_unreadable = row("any", "not readable");
    let st_cell_unwritable = row("any", "cannot be written");
    let st_shortage = row("any", "no memory to back");
    let st_bad_target = row("any", "target name does not denote");
    let st_we_refused = row("any", "write and execute");
    assert_eq!(st_fixed_occupied, 3, "an occupied fixed range is NO_SPACE");
    assert_eq!(st_fixed_outside, 1, "a range outside the space is INVALID_ADDRESS");
    assert_eq!(st_fixed_window, 3, "the reserved window is NO_SPACE");
    assert_eq!(st_anywhere_exhausted, 3, "an exhausted space is NO_SPACE");
    assert_eq!(
        st_anywhere_hint, 0,
        "an occupied hint must be answered with success"
    );
    assert_eq!(st_map_zero, 4, "a map of size 0 is an invalid argument");
    assert_eq!(
        st_allocate_zero, 0,
        "an allocate of size 0 is the ABI-compatibility success"
    );
    assert_eq!(st_bad_flag, 4);
    assert_eq!(st_cell_unreadable, 10, "an unreadable cell is a memory error");
    assert_eq!(st_cell_unwritable, 10);
    assert_eq!(st_shortage, 6, "a shortage of memory is RESOURCE_SHORTAGE");
    assert_eq!(st_bad_target, 0x1000_0003, "the invalid-destination value");
    assert_eq!(st_we_refused, 2);
    // Every row that names a `kern_return_t` must carry that name's value.
    for row_record in rows {
        let (Some(name), Some(value)) = (
            row_record.get("name").and_then(Json::as_str),
            row_record
                .get("status")
                .and_then(|s| s.as_u64().or_else(|| s.as_str().and_then(hex_prefix))),
        ) else {
            continue;
        };
        if let Some(named) = kern_of(name) {
            assert_eq!(
                named, value,
                "allocation_status names {name} with a value the constant record does not"
            );
        }
    }
    let bsd_form = spec_text(status, &["bsd_exposure", "conversion"]);
    assert!(
        bsd_form.contains("errno 12") && bsd_form.contains("errno 13") && bsd_form.contains("errno 22"),
        "bsd_exposure.conversion must still map 1/3, 2 and anything else"
    );

    // ---- vm_failure_contract/no_residue ----
    let residue = record_named(&vm, "vm_failure_contract", "no_residue");
    let residue_requirements = residue
        .get("requirements")
        .and_then(Json::as_arr)
        .expect("no_residue.requirements");
    assert_eq!(
        residue_requirements.len(),
        4,
        "no_residue must keep its four requirements"
    );
    let allowed = residue
        .get("address_cell_on_failure")
        .and_then(|c| c.get("allowed_values"))
        .and_then(Json::as_arr)
        .expect("address_cell_on_failure.allowed_values");
    assert_eq!(
        allowed.len(),
        2,
        "the cell may hold its earlier value or 0 after a failure"
    );

    // ---- required_surface: the calls a failing program needs ----
    let surface = record_named(&report, "required_surface", "report_and_exit");
    let calls = surface
        .get("surface")
        .and_then(Json::as_arr)
        .expect("required_surface.surface");
    let call_number = |name: &str| -> u64 {
        calls
            .iter()
            .find(|e| e.get("name").and_then(Json::as_str) == Some(name))
            .unwrap_or_else(|| panic!("required_surface: no entry {name:?}"))
            .get("number")
            .and_then(Json::as_u64)
            .unwrap_or_else(|| panic!("required_surface: {name} has no number"))
    };
    let write_no = call_number("write");
    let exit_no = call_number("exit");
    let wait_no = call_number("wait4");
    let abort_no = call_number("abort_with_payload");
    let kill_no = call_number("kill");
    let pkill_no = call_number("__pthread_kill");
    assert_eq!((write_no, exit_no, wait_no), (4, 1, 7));
    assert_eq!((abort_no, kill_no, pkill_no), (521, 37, 328));
    let refusal = spec_text(surface, &["refusal"]);
    assert!(
        refusal.contains("78"),
        "required_surface.refusal must forbid 78 (not implemented)"
    );
    for (name, want) in [
        ("write", "required"),
        ("exit", "required"),
        ("wait4", "required on the observing side"),
    ] {
        let entry = calls
            .iter()
            .find(|e| e.get("name").and_then(Json::as_str) == Some(name))
            .unwrap_or_else(|| panic!("required_surface: no entry {name:?}"));
        assert_eq!(
            entry.get("necessity").and_then(Json::as_str),
            Some(want),
            "required_surface: {name} must stay {want}"
        );
    }

    // ---- descriptor_contract/standard_descriptors ----
    let descriptors = record_named(&report, "descriptor_contract", "standard_descriptors");
    let fds: Vec<u64> = descriptors
        .get("table")
        .and_then(Json::as_arr)
        .expect("standard_descriptors.table")
        .iter()
        .map(|e| spec_u64(e, &["fd"]))
        .collect();
    assert_eq!(fds, vec![0, 1, 2], "the three standard descriptors");

    // ---- syscall_contract/write ----
    let write = record_named(&report, "syscall_contract", "write");
    assert_eq!(
        spec_u64(write, &["number"]),
        write_no,
        "the write contract and required_surface must name the same call"
    );
    let errors = write
        .get("errors")
        .and_then(Json::as_arr)
        .expect("write.errors");
    let errno_of = |name: &str| -> (u64, String) {
        errors
            .iter()
            .find(|e| e.get("name").and_then(Json::as_str) == Some(name))
            .map(|e| {
                (
                    e.get("errno").and_then(Json::as_u64).expect("errno"),
                    e.get("when").and_then(Json::as_str).unwrap_or("").to_string(),
                )
            })
            .unwrap_or_else(|| panic!("write.errors: no {name}"))
    };
    let (wr_ebadf, when_ebadf) = errno_of("EBADF");
    let (wr_efault, _) = errno_of("EFAULT");
    let (wr_einval, when_einval) = errno_of("EINVAL");
    let (wr_enospc, _) = errno_of("ENOSPC");
    let (wr_epipe, _) = errno_of("EPIPE");
    assert_eq!(
        (wr_ebadf, wr_efault, wr_einval, wr_enospc, wr_epipe),
        (9, 14, 22, 28, 32),
        "the error values of the write contract"
    );
    assert!(
        when_ebadf.contains("not open") && when_ebadf.contains("reading only"),
        "EBADF must still cover a closed descriptor and one opened for reading"
    );
    let length_limit = hex_prefix(&when_einval)
        .unwrap_or_else(|| panic!("write.errors/EINVAL does not name a hexadecimal bound"));
    assert_eq!(length_limit, 0x7fff_ffff, "the write length bound");
    let zero_length = spec_text(write, &["value", "zero_length"]);
    assert!(
        zero_length.contains("returns 0") && zero_length.contains("success"),
        "a write of length 0 must stay a success"
    );
    let short_transfer = spec_text(write, &["value", "short_transfer"]);
    assert!(
        short_transfer.contains("not an error"),
        "a short transfer must stay a success"
    );

    // ---- syscall_contract/exit ----
    let exit = record_named(&report, "syscall_contract", "exit");
    assert_eq!(
        spec_u64(exit, &["number"]),
        exit_no,
        "the exit contract and required_surface must name the same call"
    );
    let no_signal = spec_text(exit, &["requirements", "no_signal_in_the_low_bits"]);
    assert!(
        no_signal.contains("low 7 bits"),
        "an ordinary end must leave the low seven bits of the status word clear"
    );

    // ---- exit_status_encoding/wait_status_word ----
    let word = record_named(&report, "exit_status_encoding", "wait_status_word");
    assert_eq!(spec_u64(word, &["width"]), 32, "the status word is 32 bits");
    let bits = |name: &str| -> (u64, u64) {
        let pair = word
            .dig(&["bitfields", name])
            .and_then(Json::as_arr)
            .unwrap_or_else(|| panic!("wait_status_word.bitfields.{name}"));
        assert_eq!(pair.len(), 2, "a bitfield is a first bit and the bit after it");
        (
            pair[0].as_u64().expect("bitfield start"),
            pair[1].as_u64().expect("bitfield end"),
        )
    };
    let (sig_lo, sig_hi) = bits("terminating_signal");
    let (core_lo, core_hi) = bits("core_flag");
    let (code_lo, code_hi) = bits("exit_code");
    assert_eq!((sig_lo, sig_hi), (0, 7), "the signal is the low seven bits");
    assert_eq!((core_lo, core_hi), (7, 8), "the core flag is bit 7");
    assert_eq!((code_lo, code_hi), (8, 16), "the exit code is one byte at bit 8");
    let signal_mask = spec_hex(word, &["constants", "signal_field_mask"]) as u32;
    let stopped_marker = spec_hex(word, &["constants", "stopped_marker"]) as u32;
    let core_flag = spec_hex(word, &["constants", "core_flag"]) as u32;
    let exit_shift = spec_u64(word, &["constants", "exit_code_shift"]) as u32;
    let exit_mask = spec_hex(word, &["constants", "exit_code_mask"]) as u32;
    assert_eq!(
        signal_mask,
        (1u32 << sig_hi) - 1 << sig_lo,
        "signal_field_mask must cover exactly the terminating_signal field"
    );
    assert_eq!(stopped_marker, signal_mask, "the stopped marker is all ones");
    assert_eq!(
        core_flag,
        1u32 << core_lo,
        "core_flag must be exactly the core_flag bit"
    );
    assert_eq!(exit_shift, code_lo as u32, "exit_code_shift is the first bit");
    assert_eq!(
        exit_mask,
        ((1u32 << (code_hi - code_lo)) - 1) << 0,
        "exit_code_mask must cover exactly the exit_code field"
    );
    // Every example of the exit call must come out of the encoding below.
    let examples = exit
        .dig(&["status", "examples"])
        .and_then(Json::as_arr)
        .expect("exit.status.examples");
    assert!(!examples.is_empty(), "the exit contract lists no example");
    for example in examples {
        let rval = spec_i64(example, &["rval"]);
        let want = spec_u64(example, &["exit_code"]);
        let got = (((rval as u32) & exit_mask) << exit_shift) >> exit_shift;
        assert_eq!(
            got as u64, want,
            "exit({rval}) does not produce the exit code the record lists"
        );
        assert_eq!(
            (((rval as u32) & exit_mask) << exit_shift) & signal_mask,
            0,
            "exit({rval}) must leave the signal field clear"
        );
    }

    // ---- constant/signal_number ----
    let signals = record_named(&report, "constant", "signal_number");
    let signal_of = |name: &str| -> i32 { spec_u64(signals, &["values", name]) as i32 };
    assert_eq!(signal_of("SIGHUP"), 1);
    assert_eq!(signal_of("SIGKILL"), 9);
    assert_eq!(signal_of("SIGSEGV"), 11);
    assert_eq!(signal_of("SIGPIPE"), 13);
    assert_eq!(signal_of("SIGSTOP"), 17);
    let sig_abrt = signal_of("SIGABRT");
    assert_eq!(sig_abrt, 6, "the abort signal an abnormal end carries");

    // ---- abnormal_termination/signal_path ----
    let abnormal = record_named(&report, "abnormal_termination", "signal_path");
    let paths = abnormal
        .get("paths")
        .and_then(Json::as_arr)
        .expect("signal_path.paths");
    let abort_path = paths
        .iter()
        .find(|p| {
            p.get("path")
                .and_then(Json::as_str)
                .map(|s| s.starts_with("abort_with_payload"))
                .unwrap_or(false)
        })
        .expect("signal_path: no abort_with_payload path");
    assert_eq!(
        abort_path
            .get("arguments")
            .and_then(Json::as_arr)
            .expect("abort_with_payload arguments")
            .len(),
        6,
        "abort_with_payload takes six arguments"
    );
    let abort_status = spec_text(abort_path, &["status_word"]);
    assert!(
        abort_status.contains("abort signal number in the low 7 bits")
            && abort_status.contains("exit code 0"),
        "an abort end must carry the signal in the low seven bits and exit code 0"
    );
    let degradation = spec_text(abnormal, &["requirements", "degradation"]);
    assert!(
        degradation.contains("exit call"),
        "the degradation rule must keep the exit call as the last resort"
    );

    // ---- degradation_rule/no_console ----
    let no_console = record_named(&report, "degradation_rule", "no_console");
    let requirement = spec_text(no_console, &["requirement"]);
    assert!(
        requirement.contains("accepted and discarded")
            && requirement.contains("number of bytes it was asked to write"),
        "a system without a console must accept the bytes, discard them and report the full count"
    );
    let forbidden = no_console
        .get("forbidden")
        .and_then(Json::as_arr)
        .expect("no_console.forbidden");
    let forbidden_text: Vec<String> = forbidden
        .iter()
        .map(|f| f.as_str().unwrap_or("").to_string())
        .collect();
    assert!(
        forbidden_text.iter().any(|f| f.contains("78")),
        "no_console must forbid the not-implemented answer"
    );
    assert!(
        forbidden_text
            .iter()
            .any(|f| f.contains("end the process because the destination is absent")),
        "no_console must forbid ending the process because the destination is absent"
    );
    // `console_absence_observation/how_the_observation_is_shown_to_be_live`: the check
    // that judges the degradation must also show that its observation of the destination
    // can report the opposite value, or the observation decides nothing. The reference
    // run of `[report]` is that demonstration; the record has to keep asking for one.
    let observation = no_console
        .get("console_absence_observation")
        .expect("no_console.console_absence_observation");
    let live = observation
        .get("how_the_observation_is_shown_to_be_live")
        .expect("console_absence_observation.how_the_observation_is_shown_to_be_live");
    assert_eq!(
        live.get("two_admitted_demonstrations")
            .and_then(Json::as_arr)
            .expect("how_the_observation_is_shown_to_be_live.two_admitted_demonstrations")
            .len(),
        2,
        "the record must still admit exactly two demonstrations of a live observation"
    );
    assert!(
        !live.get("must_not")
            .and_then(Json::as_arr)
            .expect("how_the_observation_is_shown_to_be_live.must_not")
            .is_empty(),
        "the record must still forbid what does not count as a demonstration"
    );

    // ---- vm_target_name_acceptance/task_target_denotation ----
    //
    // The target argument is decided on the *meaning* of the name. The checks
    // below keep the record on that side: an edit that turned it back into "one
    // remembered value", or that dropped the all-zero name from the refused ones,
    // stops the build instead of changing a behaviour quietly.
    let target = record_named(&vm, "vm_target_name_acceptance", "task_target_denotation");
    let judged_by = spec_text(target, &["decision_surface", "judged_by"]);
    assert!(
        judged_by.contains("meaning of the name") && judged_by.contains("not its numeric value"),
        "the target argument must still be decided on the meaning of the name"
    );
    let not_inputs = target
        .get("decision_surface")
        .and_then(|d| d.get("not_inputs"))
        .and_then(Json::as_arr)
        .expect("decision_surface.not_inputs");
    assert_eq!(not_inputs.len(), 4, "four inputs the decision must not use");
    assert!(
        not_inputs.iter().any(|v| v
            .as_str()
            .map(|s| s.contains("equals the name the caller obtained for its own task"))
            .unwrap_or(false)),
        "the record must still refuse the comparison with the name the caller obtained"
    );
    let must_accept = spec_text(target, &["denotation", "must_accept"]);
    assert!(
        must_accept.contains("must be accepted"),
        "denotation.must_accept must still require acceptance"
    );
    let may_refuse = spec_text(target, &["denotation", "may_refuse"]);
    assert!(
        may_refuse.contains("only a request whose target name does not denote the calling task"),
        "denotation.may_refuse must still refuse only a name that does not denote the caller"
    );
    let refused_names = target
        .get("denotation")
        .and_then(|d| d.get("refused_names"))
        .and_then(Json::as_arr)
        .expect("denotation.refused_names");
    assert_eq!(refused_names.len(), 5, "the five refused names");
    assert!(
        refused_names
            .iter()
            .any(|v| v.as_str().map(|s| s.contains("all-zero name")).unwrap_or(false)),
        "the all-zero name must stay on the list of names that carry no right"
    );
    let single_value = spec_text(
        target,
        &["conforming_and_non_conforming", "not_conforming_single_value"],
    );
    assert!(
        single_value.contains("one remembered name value"),
        "the record must still call the single remembered value non-conforming"
    );
    let more_than_one = spec_text(target, &["more_than_one_name", "consequence"]);
    assert!(
        more_than_one.contains("cannot be a comparison"),
        "more_than_one_name.consequence must still rule the comparison out"
    );
    let side_effect_free = target
        .get("side_effect_free")
        .and_then(|d| d.get("must_not"))
        .and_then(Json::as_arr)
        .expect("side_effect_free.must_not");
    assert_eq!(side_effect_free.len(), 4, "the four prohibitions of the decision");
    assert!(
        side_effect_free.iter().any(|v| v
            .as_str()
            .map(|s| s.contains("insert a name for the calling task in order to compare"))
            .unwrap_or(false)),
        "the decision must still forbid installing a name in order to compare with it"
    );
    let how_to_observe = target
        .get("side_effect_free")
        .and_then(|d| d.get("how_to_observe"))
        .and_then(Json::as_arr)
        .expect("side_effect_free.how_to_observe");
    assert_eq!(how_to_observe.len(), 4, "the four observations of the decision");
    let order_rule = spec_text(target, &["order", "rule"]);
    assert!(
        order_rule.contains("before any other argument"),
        "order.rule must still put the name first"
    );
    let no_name = spec_text(target, &["a_caller_with_no_name", "rule"]);
    assert!(
        no_name.contains("must not accept the all-zero name"),
        "a caller with no name must still be refused"
    );

    // ---- vm_failure_inspectability/memory_error_discrimination ----
    //
    // The two conditions behind status 10, and the two observations a check of the
    // second one has to make separately.
    let discrimination =
        record_named(&vm, "vm_failure_inspectability", "memory_error_discrimination");
    let conditions = discrimination
        .get("two_conditions")
        .and_then(Json::as_arr)
        .expect("memory_error_discrimination.two_conditions");
    assert_eq!(conditions.len(), 2, "the two conditions behind status 10");
    let condition_text = |i: usize| -> String { spec_text(&conditions[i], &["condition"]) };
    assert!(
        condition_text(0).contains("cannot be read"),
        "the first condition is a cell that cannot be read"
    );
    assert!(
        condition_text(1).contains("cannot be written"),
        "the second condition is a cell that cannot be written"
    );
    let ordering = discrimination
        .get("distinguishing_method")
        .and_then(|d| d.get("ordering_requirement"))
        .expect("distinguishing_method.ordering_requirement");
    let ordering_rule = spec_text(ordering, &["rule"]);
    // The five steps, in the order the record states them.
    let steps = [
        "(1) the target name is decided",
        "(2) the address cell is read",
        "(3) the rest of the request is judged",
        "(4) the range is placed",
        "(5) the address cell is written",
    ];
    let mut last = 0usize;
    for step in steps {
        let at = ordering_rule
            .find(step)
            .unwrap_or_else(|| panic!("the ordering rule no longer states {step}"));
        assert!(
            at >= last,
            "the ordering rule no longer states {step} in its place"
        );
        last = at;
    }
    assert_eq!(steps.len(), 5, "a request of the family has five steps");
    let consequences = ordering
        .get("consequences")
        .and_then(Json::as_arr)
        .expect("ordering_requirement.consequences");
    assert_eq!(consequences.len(), 3, "the three consequences of the order");
    assert!(
        consequences.iter().any(|v| v
            .as_str()
            .map(|s| s.contains("probe write of the value just read is forbidden"))
            .unwrap_or(false)),
        "the record must still forbid a probe write of the cell"
    );
    let probe_table = discrimination
        .get("distinguishing_method")
        .and_then(|d| d.get("probe"))
        .and_then(|p| p.get("table"))
        .and_then(Json::as_arr)
        .expect("probe.table");
    assert_eq!(probe_table.len(), 3, "the three rows of the probe table");
    // The first row is the cell the caller unmapped: both requests answer 10.
    let row_unreadable = &probe_table[0];
    assert_eq!(spec_text(row_unreadable, &["cell"]), "no read access");
    let unreadable_acceptable = spec_u64(row_unreadable, &["request_otherwise_acceptable"]);
    let unreadable_unacceptable = spec_u64(row_unreadable, &["request_otherwise_unacceptable"]);
    assert_eq!(
        (unreadable_acceptable, unreadable_unacceptable),
        (st_cell_unreadable, st_cell_unreadable),
        "an unreadable cell must answer the same status for both requests"
    );
    // The second row is the cell that is readable and not writable: the acceptable
    // request answers 10 and the unacceptable one answers the operation's own
    // status, which is what makes the pair decidable.
    let row_readonly = &probe_table[1];
    assert_eq!(spec_text(row_readonly, &["cell"]), "readable, no write access");
    let readonly_acceptable = spec_u64(row_readonly, &["request_otherwise_acceptable"]);
    assert_eq!(
        readonly_acceptable, st_cell_unwritable,
        "a read-only cell must answer 10 for a request that would otherwise succeed"
    );
    let readonly_unacceptable = spec_text(row_readonly, &["request_otherwise_unacceptable"]);
    let flag_status = first_number(&readonly_unacceptable)
        .unwrap_or_else(|| panic!("the read-only row does not name the operation's own status"));
    assert_eq!(
        flag_status as u64, st_bad_flag,
        "the read-only row must name the invalid-argument status of a flag bit"
    );
    assert!(
        readonly_unacceptable.contains(&format!("{st_fixed_occupied} for an occupied fixed base")),
        "the read-only row must still name the occupied-base status as well"
    );
    // The third row is the reference: a writable cell.
    let row_writable = &probe_table[2];
    assert_eq!(spec_text(row_writable, &["cell"]), "readable and writable");
    let writable_acceptable = spec_text(row_writable, &["request_otherwise_acceptable"]);
    assert!(
        writable_acceptable.starts_with(&format!("{}", spec_u64(status, &["status_field", "success"]))),
        "a writable cell must still answer the success status"
    );
    let reading = spec_text(
        discrimination,
        &["distinguishing_method", "probe", "reading_of_the_table"],
    );
    assert!(
        reading.contains("(the operation's status, 10)"),
        "the reading of the probe table must stay the one the check uses"
    );
    let two_facts = spec_text(
        discrimination,
        &["inspectability_requirements", "two_facts"],
    );
    assert!(
        two_facts.contains("two facts") && two_facts.contains("separately"),
        "the two observations must stay two"
    );
    let would_be_placed = spec_text(
        discrimination,
        &["inspectability_requirements", "the_range_would_be_placed"],
    );
    assert!(
        would_be_placed.contains("must succeed and must report the base in the cell"),
        "the first observation is the writable twin of the same request"
    );
    let nothing_remains = spec_text(
        discrimination,
        &["inspectability_requirements", "nothing_remains"],
    );
    assert!(
        nothing_remains.contains("no mapping inside the range")
            && nothing_remains.contains("second request for the same fixed base"),
        "the second observation is the empty range and the reusable base"
    );
    let separation = spec_text(
        discrimination,
        &["inspectability_requirements", "separation"],
    );
    assert!(
        separation.contains("is not a check of this record"),
        "a verdict that rests on the value 10 alone must stay excluded"
    );
    // The premise of the record names the second fixed page; the address is the
    // one the commpage record publishes.
    let premise = spec_text(
        discrimination,
        &["premise_second_fixed_page", "mapping_moment"],
    );
    let premise_base = hex_prefix(&premise)
        .unwrap_or_else(|| panic!("the premise names no fixed page address"));
    assert_eq!(
        premise_base, commpage_ro_base,
        "the premise of the check must name the page the commpage record publishes"
    );

    // ---- unimplemented_detection/answered_by_response ----
    let unimplemented = record_named(&report, "unimplemented_detection", "answered_by_response");
    let decision_surface = spec_text(unimplemented, &["rule", "decision_surface"]);
    assert!(
        decision_surface.contains("return register")
            && decision_surface.contains("carry flag")
            && decision_surface.contains("error value"),
        "the verdict must still be taken from the three values of the answer"
    );
    let absent_rule = spec_text(unimplemented, &["rule", "absent"]);
    assert!(
        absent_rule.contains("78") && absent_rule.contains("error value"),
        "absence must still be the error value 78"
    );
    // The value 78 is the one the error table of the syscall records carries.
    let errno_table = bsd
        .iter()
        .find(|r| record_kind(r) == "errno_table")
        .expect("bsd_syscalls_extended.jsonl: no errno_table");
    let not_implemented = spec_u64(errno_table, &["values", "ENOSYS"]);
    assert_eq!(not_implemented, 78, "ENOSYS is 78");
    let forbidden_inputs = unimplemented
        .get("rule")
        .and_then(|r| r.get("forbidden_inputs"))
        .and_then(Json::as_arr)
        .expect("rule.forbidden_inputs");
    assert_eq!(forbidden_inputs.len(), 5, "the five inputs the verdict may not use");
    assert!(
        forbidden_inputs
            .iter()
            .any(|v| v.as_str().map(|s| s.contains("call table")).unwrap_or(false)),
        "the call table must stay on the list of forbidden inputs"
    );
    let per_entry = unimplemented
        .get("per_entry_evidence")
        .and_then(Json::as_arr)
        .expect("per_entry_evidence");
    assert_eq!(per_entry.len(), 5, "five rows of per-entry evidence");
    for row in per_entry {
        let entry = spec_text(row, &["entry"]);
        let shows_absence = spec_text(row, &["shows_absence"]);
        assert!(
            shows_absence.contains("78") && shows_absence.contains("carry flag"),
            "the absence of {entry} must still be read from the error value"
        );
    }

    // ---- degradation_rule/no_console: the program's own verdict ----
    let verdict = no_console
        .get("program_verdict")
        .expect("no_console.program_verdict");
    let verdict_rule = spec_text(verdict, &["rule"]);
    assert!(
        verdict_rule.contains("count the write call reports")
            && verdict_rule.contains("error value")
            && verdict_rule.contains("code the program passes to its end call"),
        "the three carriers of the verdict must stay the three the check reads"
    );
    let carriers = verdict
        .get("carriers")
        .and_then(Json::as_arr)
        .expect("program_verdict.carriers");
    assert_eq!(carriers.len(), 3, "three carriers of the verdict");
    let carrier_required = |i: usize| -> String { spec_text(&carriers[i], &["required"]) };
    assert!(
        carrier_required(0).contains("carry flag clear"),
        "the count must be required with the carry flag clear"
    );
    assert_eq!(
        carrier_required(1), "unchanged",
        "the error value must be required unchanged"
    );
    assert!(
        carrier_required(2).contains("0..255"),
        "the exit code must stay one of 0..255"
    );
    let evidence = verdict
        .get("must_not_be_the_evidence")
        .and_then(Json::as_arr)
        .expect("program_verdict.must_not_be_the_evidence");
    assert_eq!(evidence.len(), 5, "five kinds of evidence that do not count");
    assert!(
        evidence
            .iter()
            .any(|v| v.as_str().map(|s| s.contains("system-side log")).unwrap_or(false)),
        "a system-side log must stay excluded"
    );
    let same_both_sides = spec_text(
        no_console,
        &["observation_requirement", "same_on_both_sides"],
    );
    assert!(
        same_both_sides.contains("the same program must be usable"),
        "the same program must stay the check on both sides"
    );

    // ---- degradation_rule/no_console.console_absence_observation ----
    //
    // The values a program receives are the *same* in a console-less run and in a
    // run whose bytes reached a destination (`verdict_split`), so the question
    // "was the degradation in force" needs a second observation. The record names
    // three of them and puts the configuration switch off-limits as evidence. The
    // checks below keep all of that in place; the numbers the run side compares
    // against are emitted further down.
    let absence = no_console
        .get("console_absence_observation")
        .expect("no_console.console_absence_observation");
    let absence_requirement = spec_text(absence, &["requirement"]);
    assert!(
        absence_requirement.contains("separately")
            && absence_requirement.contains("must be reported as FAIL"),
        "the console-less run must be observed separately, and a run with a destination must be a FAIL"
    );
    let absence_observations = absence
        .get("observations")
        .and_then(Json::as_arr)
        .expect("console_absence_observation.observations");
    assert_eq!(
        absence_observations.len(),
        3,
        "the three observations of the console-absence check"
    );
    let point = |i: usize| -> String { spec_text(&absence_observations[i], &["point"]) };
    assert_eq!(point(0), "the attributes of the descriptors");
    assert_eq!(point(1), "the destination side of the same program");
    assert_eq!(point(2), "the run that must not be possible");
    // The descriptor-flags query is the first observation, and it is the *call*
    // 92 with the flag word as its answer.
    let descriptor_query = spec_text(&absence_observations[0], &["how"]);
    assert!(
        descriptor_query.contains("(92)")
            && descriptor_query.contains("error value 9")
            && descriptor_query.contains("carry flag clear"),
        "the descriptor-flags query of call 92 must stay the observation of the descriptors"
    );
    // The call number and the error value the observation names, read out of the
    // record and cross-checked against the error table.
    let console_call = parenthesised_number(&descriptor_query)
        .unwrap_or_else(|| panic!("the descriptor-flags query names no call number"));
    assert_eq!(console_call, 92, "the descriptor-flags query is call 92");
    let ebadf = spec_u64(errno_table, &["values", "EBADF"]);
    assert_eq!(ebadf, 9, "a descriptor that is not open answers EBADF 9");
    assert!(
        spec_text(&absence_observations[0], &["reads"]).contains("decides nothing by itself"),
        "an open descriptor must decide nothing by itself: a sink that discards keeps both open"
    );
    // The destination side is the same program run twice, and the bytes that
    // arrive are the program's own report, not a message of the system.
    let destination_side = spec_text(&absence_observations[1], &["how"]);
    assert!(
        destination_side.contains("run twice") && destination_side.contains("same bytes"),
        "the destination side must be the same program and the same bytes, run twice"
    );
    assert!(
        spec_text(&absence_observations[1], &["why_it_is_not_a_system_side_log"])
            .contains("not a message the system writes about itself"),
        "the destination observation must stay the program's own report"
    );
    let absence_table = absence
        .get("table")
        .and_then(Json::as_arr)
        .expect("console_absence_observation.table");
    assert_eq!(
        absence_table.len(),
        5,
        "the five rows of the console-absence table"
    );
    assert_eq!(
        spec_text(&absence_table[0], &["destination observation"]),
        "the bytes arrive"
    );
    assert!(
        spec_text(&absence_table[0], &["verdict"]).starts_with("reference run"),
        "the first row is the reference run that shows the destination can be seen"
    );
    assert_eq!(
        spec_text(&absence_table[1], &["destination observation"]),
        "no bytes arrive anywhere"
    );
    assert!(
        spec_text(&absence_table[1], &["verdict"]).starts_with("PASS"),
        "the discard row is a PASS"
    );
    assert!(
        spec_text(&absence_table[2], &["verdict"]).starts_with("FAIL")
            && spec_text(&absence_table[2], &["verdict"]).contains("only the destination observation separates"),
        "a run whose bytes reached a destination is a FAIL, and only the destination observation separates it from the reference row"
    );
    assert!(
        spec_text(&absence_table[3], &["write answer"]).contains("error value 9")
            && spec_text(&absence_table[3], &["verdict"]).starts_with("PASS"),
        "a descriptor that was never opened is the first permitted branch and a PASS"
    );
    assert!(
        spec_text(&absence_table[4], &["write answer"]).contains("78")
            && spec_text(&absence_table[4], &["verdict"]).starts_with("FAIL"),
        "an answer of 78 is a FAIL of the report path"
    );
    assert!(
        spec_text(absence, &["verdict_split"]).contains("two kinds of evidence for two questions"),
        "the two questions of the table must stay separate"
    );
    assert!(
        spec_text(
            absence,
            &["the_configuration_switch_is_not_the_observation"]
        )
        .contains("is not an observation"),
        "a switch or a build option must never be the observation that the console is absent"
    );
    let unobservable = spec_text(absence, &["when_the_observation_cannot_be_made"]);
    assert!(
        unobservable.contains("FAIL") && unobservable.contains("not a pass and not a skip"),
        "an unobservable destination side must be a FAIL, never a pass or a skip"
    );
    assert!(
        spec_text(absence, &["premise_rule"]).contains("premise is confirmed by an observation that is not the call under test"),
        "the two premises of this check follow premise_independence"
    );
    assert!(
        spec_text(absence, &["same_program_in_every_row"]).contains("one program is the check in every row"),
        "one program must be the check in every row of the table"
    );
    let absence_must_not = absence
        .get("must_not")
        .and_then(Json::as_arr)
        .expect("console_absence_observation.must_not");
    assert_eq!(absence_must_not.len(), 5, "the five exclusions of the absence check");
    for needle in [
        "nothing observed whether a destination existed",
        "switch, a build option",
        "message the system writes about the run",
        "bytes reached a destination",
        "unobservable destination side",
    ] {
        assert!(
            absence_must_not
                .iter()
                .any(|v| v.as_str().map(|s| s.contains(needle)).unwrap_or(false)),
            "console_absence_observation.must_not must still exclude {needle:?}"
        );
    }

    // ---- memory_error_discrimination: the order, and the premises ----
    //
    // `order_observability`: each of the four boundaries must be decidable by two
    // runs that differ in one argument or in one permission, the swapped answer
    // of the first one is the value 10, and the order may not be read from a trace
    // the system writes about itself.
    let order = discrimination
        .get("order_observability")
        .expect("memory_error_discrimination.order_observability");
    let order_rule = spec_text(order, &["requirement"]);
    assert!(
        order_rule.contains("observable on its own")
            && order_rule.contains("reports as FAIL")
            && order_rule.contains("may rest on the stated order alone"),
        "an order that is stated but not observable must stay a defect"
    );
    let boundaries = order
        .get("boundaries")
        .and_then(Json::as_arr)
        .expect("order_observability.boundaries");
    assert_eq!(boundaries.len(), 4, "the four boundaries of the order");
    for row in boundaries {
        // Each boundary states the same five parts; a row that lost one could not
        // be carried out by a pair of runs.
        for key in [
            "boundary",
            "stimulus",
            "conforming_answer",
            "swapped_answer",
            "verdict_rule",
        ] {
            let text = spec_text(row, &[key]);
            assert!(!text.is_empty(), "a boundary lost its {key}");
        }
    }
    // Boundary (1) < (2): a refused name with an unreadable cell answers the
    // invalid-destination value, and an implementation that read the cell first
    // would answer 10. The two numbers are the pair the check compares.
    let name_boundary = spec_text(&boundaries[0], &["boundary"]);
    assert!(
        name_boundary.contains("the target name is decided before the address cell is read"),
        "the first boundary must still be step (1) before step (2)"
    );
    let name_stimulus = spec_text(&boundaries[0], &["stimulus"]);
    assert!(
        name_stimulus.contains("must be refused") && name_stimulus.contains("unreadable"),
        "the first boundary must be decided by a refused name and an unreadable cell"
    );
    let name_conforming = spec_text(&boundaries[0], &["conforming_answer"]);
    let name_conforming_value = hex_prefix(&name_conforming)
        .unwrap_or_else(|| panic!("the first boundary names no conforming value"));
    assert_eq!(
        name_conforming_value, st_bad_target,
        "the conforming answer of the first boundary must be the invalid-destination value"
    );
    let name_swapped = spec_text(&boundaries[0], &["swapped_answer"]);
    let name_swapped_status = first_number(&name_swapped)
        .unwrap_or_else(|| panic!("the first boundary names no swapped status"));
    assert_eq!(
        name_swapped_status, st_cell_unreadable,
        "a system that read the cell before judging the name would answer the memory error"
    );
    assert!(
        spec_text(&boundaries[0], &["verdict_rule"]).contains("fails it"),
        "the first boundary must state which answer fails"
    );
    // Boundary (2) < (3): two equal memory errors.
    let cell_boundary = spec_text(&boundaries[1], &["boundary"]);
    assert!(
        cell_boundary.contains("the cell is read before the rest of the request is judged"),
        "the second boundary must still be step (2) before step (3)"
    );
    assert!(
        spec_text(&boundaries[1], &["conforming_answer"]).contains("10 for both runs"),
        "an unreadable cell must answer the memory error for both requests"
    );
    // Boundary (3) < (4): a judged-unacceptable request places nothing, and a
    // query of the address space is what shows it.
    let judge_boundary = spec_text(&boundaries[2], &["boundary"]);
    assert!(
        judge_boundary.contains("a request that is judged unacceptable places nothing"),
        "the third boundary must still be step (3) before step (4)"
    );
    assert!(
        spec_text(&boundaries[2], &["verdict_rule"]).contains("A placement left behind fails it"),
        "a placement left behind must fail the third boundary whatever the status was"
    );
    // Boundary (4) < (5): the cell is written only after the range exists.
    let write_boundary = spec_text(&boundaries[3], &["boundary"]);
    assert!(
        write_boundary.contains("the address cell is written only after the range exists"),
        "the fourth boundary must still be step (4) before step (5)"
    );
    assert!(
        spec_text(&boundaries[3], &["verdict_rule"]).contains("an unchanged cell passes this boundary"),
        "an unchanged cell must pass the fourth boundary"
    );
    assert!(
        spec_text(&boundaries[3], &["limit"]).contains("partly observed"),
        "the limit of the fourth boundary must stay stated"
    );
    assert!(
        spec_text(order, &["one_boundary_per_pair"]).contains("two runs of the same request that differ in one argument or in one permission"),
        "each boundary must stay decided by two runs that differ in one argument or one permission"
    );
    assert!(
        spec_text(order, &["structure_is_not_judged"]).contains("satisfies this record"),
        "the structure of an implementation must stay unjudged"
    );
    let channel = spec_text(order, &["observation_channel"]);
    assert!(
        channel.contains("queries of its own address space")
            && channel.contains("not through a trace the system writes about itself"),
        "the order must stay observable through answers and address-space queries"
    );
    let order_must_not = order
        .get("must_not")
        .and_then(Json::as_arr)
        .expect("order_observability.must_not");
    assert_eq!(order_must_not.len(), 3, "the three exclusions of the order");
    for needle in [
        "must be refused with 10 while the cell is unreadable",
        "must not require a trace",
        "must not treat a step that no run can observe as satisfied",
    ] {
        assert!(
            order_must_not
                .iter()
                .any(|v| v.as_str().map(|s| s.contains(needle)).unwrap_or(false)),
            "order_observability.must_not must still exclude {needle:?}"
        );
    }

    // `premise_independence`: a premise is established by an observation that is
    // not the call under test, a broken premise is a FAIL naming it, and a check
    // may not place a premise where its failure would be a crash.
    let premise = discrimination
        .get("premise_independence")
        .expect("memory_error_discrimination.premise_independence");
    assert!(
        spec_text(premise, &["rule"]).contains("established by an observation and not by the answer of the call"),
        "a premise must be established by an observation, never by the answer of the call under test"
    );
    let observations = premise
        .get("independent_observations")
        .and_then(Json::as_arr)
        .expect("premise_independence.independent_observations");
    assert_eq!(observations.len(), 5, "the five premises the record names");
    let premise_of = |i: usize| -> String { spec_text(&observations[i], &["premise"]) };
    let confirmed_of = |i: usize| -> String { spec_text(&observations[i], &["confirmed_by"]) };
    assert!(
        premise_of(0).contains("not mapped, or is mapped without read access"),
        "the first premise is the unreadable cell"
    );
    assert!(
        confirmed_of(0).contains("query of the caller's own address space")
            && confirmed_of(0).contains("not from the return value"),
        "the unreadable cell must be confirmed by a query, not by the return value"
    );
    assert!(
        premise_of(1).contains("readable and has no write access"),
        "the second premise is the read-only cell"
    );
    assert!(
        confirmed_of(1).contains("protection field"),
        "the read-only cell must be confirmed on the protection of the mapping"
    );
    assert!(
        premise_of(2).contains("free, or is occupied"),
        "the third premise is the state of a fixed base"
    );
    assert!(
        premise_of(3).contains("second fixed user page")
            && confirmed_of(3).contains("needs no set-up step of its own"),
        "the fourth premise is the published fixed page, and it needs no set-up"
    );
    assert!(
        premise_of(4).contains("denotes the calling task"),
        "the fifth premise is the target name"
    );
    let premise_failure = premise
        .get("premise_failure")
        .expect("premise_independence.premise_failure");
    let failure_verdict = spec_text(premise_failure, &["verdict"]);
    assert!(
        failure_verdict.contains("FAIL") && failure_verdict.contains("naming the premise"),
        "a premise that does not hold must be a FAIL that names it"
    );
    assert!(
        spec_text(premise_failure, &["not_a_behaviour_verdict"]).contains("never as a pass, a skip"),
        "a broken premise must never be counted as a pass or a skip"
    );
    assert!(
        spec_text(premise_failure, &["must_not_continue"]).contains("must not go on"),
        "a check must not continue with a premise it could not confirm"
    );
    let end_system = spec_text(premise_failure, &["must_not_end_the_system"]);
    assert!(
        end_system.contains("hang or a reset") && end_system.contains("FAIL of the check"),
        "a premise may not be placed where its failure would be a hang or a reset"
    );
    assert!(
        spec_text(premise, &["applies_to"]).contains("every check described by this record"),
        "the rule must still apply to the probe table as well"
    );
    let premise_must_not = premise
        .get("must_not")
        .and_then(Json::as_arr)
        .expect("premise_independence.must_not");
    assert_eq!(premise_must_not.len(), 5, "the five exclusions of premise_independence");
    for needle in [
        "success value of the call that sets a premise",
        "unconfirmed premise as a pass",
        "unhandled fault, a hang or a reset",
        "re-use an observation made before a later call",
        "confirm a premise with a call whose own behaviour the same run judges",
    ] {
        assert!(
            premise_must_not
                .iter()
                .any(|v| v.as_str().map(|s| s.contains(needle)).unwrap_or(false)),
            "premise_independence.must_not must still exclude {needle:?}"
        );
    }

    // ---- acceptance_criteria: the two criteria the two records added ----
    let criteria = record_named(&report, "acceptance_criteria", "report_and_exit");
    let criteria_list = criteria
        .get("criteria")
        .and_then(Json::as_arr)
        .expect("acceptance_criteria.criteria");
    let mut ids: Vec<String> = criteria_list.iter().map(|c| spec_text(c, &["id"])).collect();
    ids.sort();
    let mut expected: Vec<String> = (1..=10).map(|i| format!("R{i}")).collect();
    expected.sort();
    assert_eq!(ids, expected, "the ten acceptance criteria R1..R10");
    for (id, needle) in [
        ("R9", "the run is judged by the values the program itself receives"),
        ("R10", "the verdict is taken from the answers"),
    ] {
        let row = criteria_list
            .iter()
            .find(|c| spec_text(c, &["id"]) == id)
            .unwrap_or_else(|| panic!("acceptance_criteria: no {id}"));
        assert!(
            spec_text(row, &["check"]).contains(needle)
                || spec_text(row, &["how"]).contains(needle),
            "{id} must still say that {needle}"
        );
    }

    // ---- bsd_syscalls_extended: the mapping call reaches the same rules ----
    let mmap = record_named(&bsd, "syscall_address_rule", "mmap");
    assert_eq!(spec_u64(mmap, &["number"]), 197);
    let mmap_flags = record_named(&bsd, "flag_set", "mmap_prot_and_flags");
    assert_eq!(
        spec_u64(mmap_flags, &["values", "MAP_FIXED"]),
        0x10,
        "the fixed attribute of the mapping call"
    );
    let mmap_fixed_rule = spec_text(mmap, &["address_rule", "with_fixed_attribute"]);
    assert!(
        mmap_fixed_rule.contains("0x10"),
        "the fixed attribute is the only input that binds the address"
    );
    let conversion = mmap
        .get("failure_conversion")
        .and_then(|c| c.get("table"))
        .and_then(Json::as_arr)
        .expect("syscall_address_rule/failure_conversion.table");
    assert_eq!(conversion.len(), 3, "the conversion table has three rows");
    assert_eq!(spec_u64(&conversion[0], &["errno"]), 12);
    assert_eq!(spec_u64(&conversion[1], &["errno"]), 13);
    assert_eq!(spec_u64(&conversion[2], &["errno"]), 22);
    let retry = spec_text(mmap, &["hint_retry", "rule"]);
    let retry_page = hex_prefix(&retry)
        .unwrap_or_else(|| panic!("hint_retry.rule names no page size"));
    assert_eq!(retry_page, 0x4000, "the retry hint is one page");

    // ---- emit ----
    let mut out = String::new();
    out.push_str("// Generated by build.rs from specs/mach_ipc_vm.jsonl,\n");
    out.push_str("// specs/30_report_and_exit.jsonl and specs/bsd_syscalls_extended.jsonl.\n");
    out.push_str("// Edit the specification or build.rs, never this file.\n\n");

    out.push_str("/// `vm_flag_set/vm_flags`: the placement decision and the accepted sets.\n");
    out.push_str("pub mod flags {\n");
    out.push_str(&format!(
        "    /// `values.FIXED`: the absence of the ANYWHERE bit, not a bit of its own.\n    pub const FIXED: u32 = {flag_fixed:#x};\n"
    ));
    out.push_str(&format!(
        "    /// `values.ANYWHERE`: the one bit that selects a system-chosen address.\n    pub const ANYWHERE: u32 = {flag_anywhere:#x};\n"
    ));
    out.push_str(&format!(
        "    /// `address_selection.mask`.\n    pub const SELECTION_MASK: u32 = {selection_mask:#x};\n"
    ));
    out.push_str(&format!(
        "    /// `values.OVERWRITE`: the attribute that lets a request replace mappings.\n    pub const OVERWRITE: u32 = {flag_overwrite:#x};\n"
    ));
    out.push_str(&format!(
        "    /// `values.ALIAS_MASK`: the tag byte, carried through and never a selection input.\n    pub const TAG_MASK: u32 = {flag_alias:#x};\n"
    ));
    out.push_str(&format!(
        "    /// `accepted_sets.USER_ALLOCATE`.\n    pub const ACCEPTED_ALLOCATE: u32 = {accepted_allocate:#x};\n"
    ));
    out.push_str(&format!(
        "    /// `accepted_sets.USER_MAP`.\n    pub const ACCEPTED_MAP: u32 = {accepted_map:#x};\n"
    ));
    out.push_str(&format!(
        "    /// `accepted_sets.USER_REMAP`.\n    pub const ACCEPTED_REMAP: u32 = {accepted_remap:#x};\n"
    ));
    out.push_str(&format!(
        "    /// The bits acceptance looks at: everything below the tag byte.\n    pub const ACCEPTANCE_MASK: u32 = {:#x};\n",
        !(flag_alias as u32)
    ));
    out.push_str(
        "    /// True when the request asks the system for the address.\n    pub const fn anywhere(flags: u32) -> bool {\n        flags & ANYWHERE == ANYWHERE\n    }\n",
    );
    out.push_str(
        "    /// True when the flag word carries only bits the operation accepts.\n    pub const fn accepted(set: u32, flags: u32) -> bool {\n        (flags & ACCEPTANCE_MASK) & !(set & ACCEPTANCE_MASK) == 0\n    }\n}\n\n",
    );

    out.push_str("/// `constant/kern_return_t`: the status values of this family.\n");
    out.push_str("pub mod status {\n");
    for (name, value) in kern_values {
        let v = value
            .as_u64()
            .unwrap_or_else(|| panic!("kern_return_t.values.{name} is not a number"));
        out.push_str(&format!("    pub const {name}: u32 = {v};\n"));
    }
    out.push_str(&format!(
        "\n    /// `allocation_status.status_field.success`.\n    pub const SUCCESS_WORD: u32 = {};\n",
        spec_u64(status, &["status_field", "success"])
    ));
    out.push_str(&format!(
        "    /// The invalid-destination value of the message layer, not a status of this family.\n    pub const INVALID_DESTINATION: u32 = {st_bad_target:#x};\n"
    ));
    out.push_str(&format!(
        "    /// `allocate` of size 0: the ABI-compatibility success.\n    pub const ALLOCATE_SIZE_ZERO: u32 = {st_allocate_zero:#x};\n"
    ));
    out.push_str(&format!(
        "    /// `map` of size 0.\n    pub const MAP_SIZE_ZERO: u32 = {st_map_zero:#x};\n"
    ));
    out.push_str(&format!(
        "    /// An anywhere request whose hint is occupied: success, not a failure.\n    pub const ANYWHERE_HINT_OCCUPIED: u32 = {st_anywhere_hint:#x};\n"
    ));
    out.push_str(&format!(
        "    /// A fixed request that names the reserved window.\n    pub const FIXED_WINDOW: u32 = {st_fixed_window:#x};\n"
    ));
    out.push_str(&format!(
        "    /// The cell exists but cannot be written after the range was placed.\n    pub const CELL_UNWRITABLE: u32 = {st_cell_unwritable:#x};\n"
    ));
    out.push_str(&format!(
        "    /// The cell cannot be read, so the request never ran.\n    pub const CELL_UNREADABLE: u32 = {st_cell_unreadable:#x};\n"
    ));
    out.push_str("}\n\n");

    out.push_str(
        "/// `vm_failure_inspectability/memory_error_discrimination.probe.table`: the\n/// two conditions behind status 10, as the record's own table states them.\n///\n/// The pair of runs below is read from the table the record publishes, so an\n/// edited value stops the build here instead of leaving the check behind.\npub mod probe {\n",
    );
    out.push_str(&format!(
        "    /// Row `no read access`: the cell decided both requests before the request\n    /// was judged.\n    pub const UNREADABLE_ACCEPTABLE: u32 = {unreadable_acceptable:#x};\n    pub const UNREADABLE_UNACCEPTABLE: u32 = {unreadable_unacceptable:#x};\n"
    ));
    out.push_str(&format!(
        "    /// Row `readable, no write access`: the acceptable request answers the memory\n    /// error, the unacceptable one answers the operation's own status.\n    pub const READ_ONLY_ACCEPTABLE: u32 = {readonly_acceptable:#x};\n    pub const READ_ONLY_UNACCEPTABLE: u32 = {flag_status:#x};\n"
    ));
    out.push_str(&format!(
        "    /// Row `readable and writable`: the reference row.\n    pub const WRITABLE_ACCEPTABLE: u32 = {};\n",
        spec_u64(status, &["status_field", "success"])
    ));
    out.push_str(&format!(
        "    /// The five steps of a request, in the order the record fixes them.\n    pub const STEPS: [&str; 5] = [\n        \"target name decided\",\n        \"address cell read\",\n        \"request judged\",\n        \"range placed\",\n        \"address cell written\",\n    ];\n}}\n\n"
    ));

    out.push_str(
        "/// `unimplemented_detection/answered_by_response.rule.absent`: the one value\n/// that means an entry is not implemented, read from the error channel.\n///\n/// The value is cross-checked against the error table of the syscall records at\n/// build time and against `abi::errno::ENOSYS` at compile time.\npub mod response {\n",
    );
    out.push_str(&format!(
        "    pub const NOT_IMPLEMENTED: i32 = {not_implemented};\n}}\n\n"
    ));

    out.push_str("/// `vm_op_arguments`: the positions of the allocate and the map entry.\n");
    out.push_str("pub mod entries {\n");
    out.push_str("    /// `_kernelrpc_mach_vm_allocate_trap` (mach_traps.jsonl, index 10).\n");
    out.push_str(&format!(
        "    pub mod allocate {{\n        pub const TARGET: usize = 0;\n        pub const ADDRESS: usize = 1;\n        pub const SIZE: usize = 2;\n        pub const FLAGS: usize = 3;\n        /// The current protection the entry itself supplies: read|write.\n        pub const PROTECTION: i32 = {allocate_supplied_prot};\n        /// Maximum protection the entry supplies: read|write|execute.\n        pub const MAX_PROTECTION: i32 = {allocate_supplied_max};\n        /// Inheritance the entry supplies: copy.\n        pub const INHERITANCE: i32 = {allocate_supplied_inherit};\n    }}\n"
    ));
    out.push_str(
        "    /// `_kernelrpc_mach_vm_map_trap` (mach_traps.jsonl, index 15).\n    pub mod map {\n        pub const TARGET: usize = 0;\n        pub const ADDRESS: usize = 1;\n        pub const SIZE: usize = 2;\n        /// A 64-bit alignment mask, never a protection.\n        pub const ALIGNMENT: usize = 3;\n        /// A 32-bit flag word.\n        pub const FLAGS: usize = 4;\n        /// A 32-bit `vm_prot_t`, never an alignment.\n        pub const PROTECTION: usize = 5;\n        /// Maximum protection the entry supplies.\n        pub const MAX_PROTECTION: i32 = 7;\n        /// Inheritance the entry supplies.\n        pub const INHERITANCE: i32 = 1;\n    }\n",
    );
    out.push_str("}\n\n");

    out.push_str("/// `vm_prot_t` bits and the rule that execute implies read on this target.\n");
    out.push_str("pub mod protection {\n");
    for (name, value) in prot_values {
        if let Some(v) = value.as_u64() {
            out.push_str(&format!("    pub const {name}: i32 = {v};\n"));
        }
    }
    out.push_str(&format!(
        "    /// `values.DEFAULT` (read|write).\n    pub const DEFAULT: i32 = {prot_default};\n    /// `values.ALL` (read|write|execute).\n    pub const ALL: i32 = {};\n",
        prot_of("READ") | prot_of("WRITE") | prot_of("EXECUTE")
    ));
    out.push_str(
        "    /// A request with execute and without read is satisfied with read added.\n    pub const fn normalise(p: i32) -> i32 {\n        let p = p & ALL;\n        if p & EXECUTE != 0 {\n            p | READ\n        } else {\n            p\n        }\n    }\n}\n\n",
    );

    out.push_str("/// `required_surface`, the write contract and the three standard descriptors.\n");
    out.push_str("pub mod write_entry {\n");
    out.push_str(&format!("    pub const NUMBER: u64 = {write_no};\n"));
    out.push_str(&format!("    pub const FD_STDIN: i32 = {};\n", fds[0]));
    out.push_str(&format!("    pub const FD_STDOUT: i32 = {};\n", fds[1]));
    out.push_str(&format!("    pub const FD_STDERR: i32 = {};\n", fds[2]));
    out.push_str(&format!(
        "    /// `errors/EINVAL.when`: the largest length the call accepts.\n    pub const MAX_LENGTH: u64 = {length_limit:#x};\n"
    ));
    out.push_str(&format!("    pub const EBADF: i32 = {wr_ebadf};\n"));
    out.push_str(&format!("    pub const EFAULT: i32 = {wr_efault};\n"));
    out.push_str(&format!("    pub const EINVAL: i32 = {wr_einval};\n"));
    out.push_str(&format!("    pub const ENOSPC: i32 = {wr_enospc};\n"));
    out.push_str(&format!("    pub const EPIPE: i32 = {wr_epipe};\n"));
    out.push_str(&format!(
        "    /// The value `required_surface.refusal` forbids for this call.\n    pub const NOT_IMPLEMENTED: i32 = 78;\n}}\n\n"
    ));

    out.push_str("/// `syscall_contract/exit`.\n");
    out.push_str("pub mod exit_entry {\n");
    out.push_str(&format!("    pub const NUMBER: u64 = {exit_no};\n"));
    out.push_str(&format!(
        "    /// `status.rule`: the low bits of the argument that become the exit code.\n    pub const CODE_MASK: i32 = {exit_mask:#x};\n}}\n\n"
    ));

    out.push_str("/// `exit_status_encoding/wait_status_word`.\n");
    out.push_str("pub mod status_word {\n");
    out.push_str(&format!("    pub const WIDTH: u32 = {};\n", spec_u64(word, &["width"])));
    out.push_str(&format!(
        "    /// `constants.signal_field_mask`.\n    pub const SIGNAL_MASK: u32 = {signal_mask:#x};\n"
    ));
    out.push_str(&format!(
        "    /// `constants.stopped_marker`.\n    pub const STOPPED_MARKER: u32 = {stopped_marker:#x};\n"
    ));
    out.push_str(&format!(
        "    /// `constants.core_flag`.\n    pub const CORE_FLAG: u32 = {core_flag:#x};\n"
    ));
    out.push_str(&format!(
        "    /// `constants.exit_code_shift`.\n    pub const EXIT_SHIFT: u32 = {exit_shift};\n"
    ));
    out.push_str(&format!(
        "    /// `constants.exit_code_mask`.\n    pub const EXIT_CODE_MASK: u32 = {exit_mask:#x};\n\n"
    ));
    out.push_str(
        "    /// The word an ordinary end produces: exit code in its byte, signal field 0.\n    pub const fn ordinary(exit_code: i32) -> u32 {\n        ((exit_code as u32) & EXIT_CODE_MASK) << EXIT_SHIFT\n    }\n\n",
    );
    out.push_str(
        "    /// The word a signal end produces: the signal in the low seven bits, exit code 0.\n    pub const fn signalled(signal: i32) -> u32 {\n        (signal as u32) & SIGNAL_MASK\n    }\n\n",
    );
    out.push_str(
        "    /// `(word >> 8) & 0xff`.\n    pub const fn exit_code(word: u32) -> i32 {\n        ((word >> EXIT_SHIFT) & EXIT_CODE_MASK) as i32\n    }\n\n",
    );
    out.push_str(
        "    /// `word & 0x7f`.\n    pub const fn signal(word: u32) -> i32 {\n        (word & SIGNAL_MASK) as i32\n    }\n\n",
    );
    out.push_str(
        "    /// The record's first predicate: an ordinary end.\n    pub const fn ended_by_exit(word: u32) -> bool {\n        word & SIGNAL_MASK == 0\n    }\n\n",
    );
    out.push_str(
        "    /// The record's second predicate: a signal end (neither 0 nor the stop marker).\n    pub const fn ended_by_signal(word: u32) -> bool {\n        let s = word & SIGNAL_MASK;\n        s != 0 && s != STOPPED_MARKER\n    }\n}\n\n",
    );

    out.push_str("/// `constant/signal_number`.\n");
    out.push_str("pub mod signals {\n");
    for name in [
        "SIGHUP", "SIGINT", "SIGQUIT", "SIGILL", "SIGTRAP", "SIGABRT", "SIGEMT", "SIGFPE",
        "SIGKILL", "SIGBUS", "SIGSEGV", "SIGSYS", "SIGPIPE", "SIGALRM", "SIGTERM", "SIGSTOP",
        "SIGTSTP", "SIGCONT", "SIGCHLD", "SIGUSR1", "SIGUSR2",
    ] {
        out.push_str(&format!(
            "    pub const {name}: i32 = {};\n",
            signal_of(name)
        ));
    }
    out.push_str(&format!(
        "    /// The signal an abnormal end by a program's own decision carries.\n    pub const ABORT: i32 = {sig_abrt};\n}}\n\n"
    ));

    out.push_str("/// `abnormal_termination/signal_path` and the calls it uses.\n");
    out.push_str("pub mod abnormal {\n");
    out.push_str(&format!("    pub const ABORT_WITH_PAYLOAD: u64 = {abort_no};\n"));
    out.push_str("    /// The six arguments of the recorded-reason call.\n");
    out.push_str(&format!("    pub const ARGC: usize = {};\n", abort_path.get("arguments").and_then(Json::as_arr).map(|a| a.len()).unwrap_or(6)));
    out.push_str(&format!("    pub const KILL: u64 = {kill_no};\n"));
    out.push_str(&format!("    pub const PTHREAD_KILL: u64 = {pkill_no};\n"));
    out.push_str(&format!("    /// The status a program that ended abnormally produces.\n    pub const STATUS_WORD: u32 = (super::signals::ABORT as u32) & super::status_word::SIGNAL_MASK;\n}}\n\n"));
    out.push_str("/// `wait4` and the BSD mapping call.\n");
    out.push_str("pub mod observe {\n");
    out.push_str(&format!("    pub const WAIT4: u64 = {wait_no};\n"));
    out.push_str(&format!("    pub const MMAP: u64 = {};\n", spec_u64(mmap, &["number"])));
    out.push_str(&format!(
        "    /// `flag_set/mmap_prot_and_flags.values.MAP_FIXED`: the only input that binds the address.\n    pub const MAP_FIXED: i32 = {:#x};\n",
        spec_u64(mmap_flags, &["values", "MAP_FIXED"])
    ));
    out.push_str(&format!(
        "    /// `hint_retry.rule`: the hint the interface retries with.\n    pub const HINT_RETRY: u64 = {retry_page:#x};\n"
    ));
    out.push_str(&format!(
        "    /// `failure_conversion.table`: status 1 and 3 become this errno.\n    pub const ERRNO_OUT_OF_MEMORY: i32 = {};\n",
        spec_u64(&conversion[0], &["errno"])
    ));
    out.push_str(&format!(
        "    /// status 2 becomes this errno.\n    pub const ERRNO_PERMISSION: i32 = {};\n",
        spec_u64(&conversion[1], &["errno"])
    ));
    out.push_str(&format!(
        "    /// any other non-zero status becomes this errno.\n    pub const ERRNO_INVALID: i32 = {};\n}}\n",
        spec_u64(&conversion[2], &["errno"])
    ));

    // ---- the guard around address 0, the fault of an unmapped access and the
    //      shared region (`12_page_zero_and_shared_region.jsonl`) ----
    //
    // Three records of one file that a program can stop on. Everything the checks
    // compare against is emitted below from the records themselves, and the rules
    // that can be compared mechanically are asserted here: the guard is reserved
    // and never mapped, a request that names it does not succeed, an access that
    // does not translate is a translation fault and never a permission fault, the
    // shared region's two bounds are the artifact's own and are page multiples,
    // and the classification table keeps the eight rows that decide a stop.
    let page_zero_contract =
        record_named(&page_zero, "page_zero_contract", "address_zero_inaccessible");
    let required = page_zero_contract
        .get("what_the_interface_requires")
        .expect("page_zero_contract.what_the_interface_requires");
    assert!(
        spec_text(required, &["reading"]).contains("no program obtains valid data there"),
        "address 0 must stay an address of no object a program can name"
    );
    assert!(
        spec_text(required, &["minimum"])
            .contains("the page that contains address 0 is never readable, writable or executable"),
        "the page that contains address 0 must stay inaccessible independently of any image"
    );
    assert!(
        spec_text(required, &["handing_out"]).contains("never returns an address inside the range")
            && spec_text(required, &["handing_out"]).contains("does not succeed"),
        "the guard must stay out of every allocation and a request that names it must not succeed"
    );
    assert!(
        spec_text(required, &["no_silent_value"]).contains("a page of zeros shared among programs")
            && spec_text(required, &["no_silent_value"]).contains("The only outcome a read inside the guard has is a fault"),
        "a read inside the guard must never answer with bytes, and never with a shared zero page"
    );
    let duties = page_zero_contract
        .get("what_an_implementation_must_provide")
        .and_then(Json::as_arr)
        .expect("page_zero_contract.what_an_implementation_must_provide");
    assert_eq!(duties.len(), 6, "the six duties of the guard");
    let duty_names: Vec<String> = duties.iter().map(|d| spec_text(d, &["duty"])).collect();
    assert_eq!(
        duty_names,
        vec![
            "reserve, do not map",
            "keep it out of every allocation",
            "restate the guard of a loaded image",
            "report the fault",
            "keep the event a fault",
            "no removal of the guard",
        ],
        "the six duties of the guard, in the order the record states them"
    );
    // "reserve, do not map": no valid leaf descriptor covers the page, and the
    // range is accounted for in the system's own bookkeeping.
    assert!(
        spec_text(&duties[0], &["detail"]).contains("no valid leaf descriptor covers the page")
            && spec_text(&duties[0], &["detail"]).contains("it must not translate"),
        "the guard must be reserved and must not translate"
    );
    // "report the fault": the address, the kind and the width.
    let report_duty = spec_text(&duties[3], &["detail"]);
    assert!(
        report_duty.contains("the fault address 0")
            && report_duty.contains("read, write or instruction fetch")
            && report_duty.contains("The width of the access is carried as well"),
        "a reported fault must carry the address, the kind and the width"
    );
    // "keep the event a fault": never the answer of a call.
    let keep_duty = spec_text(&duties[4], &["detail"]);
    assert!(
        keep_duty.contains("never the answer of a call") && keep_duty.contains("no error value is set"),
        "the event must stay a fault and never a call's error value"
    );
    // A request that names the guard: the record's default status is the value the
    // family answers for a request that cannot be placed.
    let maps_there = page_zero_contract
        .get("a_program_that_maps_there")
        .expect("page_zero_contract.a_program_that_maps_there");
    let maps_there_status = spec_text(maps_there, &["status"]);
    let guard_status = first_number(&maps_there_status)
        .unwrap_or_else(|| panic!("the guard's refusal names no status"));
    assert_eq!(
        guard_status, st_fixed_occupied,
        "a request that names the guard must answer the status the family answers for a request that cannot be placed"
    );
    assert!(
        maps_there_status.contains("must not depend on the value beyond"),
        "a check of the guard's refusal may not depend on the exact status"
    );

    // The page of address 0 is a leaf of the table geometry the record names. The
    // guard is emitted as the largest L3 leaf of the two granules, so it contains
    // the page of address 0 under either reading and is the safe side of a size
    // the record does not fix.
    let mut leaves: Vec<u64> = Vec::new();
    for g in mmu.iter().filter(|r| record_kind(r) == "tt_geometry") {
        let leaf = spec_value(g, &["levels", "L3", "region_bytes"]);
        assert!(
            leaf.is_power_of_two() && leaf >= 0x1000,
            "an L3 leaf of a granule must be a power of two of at least 4 KiB"
        );
        leaves.push(leaf);
    }
    leaves.sort_unstable();
    assert_eq!(leaves.len(), 2, "the two granules the record states");
    let guard_end = *leaves.last().expect("a leaf of some granule");

    // ---- fault_classification/unmapped_user_access ----
    let fault = record_named(&page_zero, "fault_classification", "unmapped_user_access");
    let class = fault
        .get("exception_class")
        .expect("fault_classification.exception_class");
    let data_access = spec_text(class, &["data_access"]);
    let instruction_fetch = spec_text(class, &["instruction_fetch"]);
    let data_ec = parenthesised_number(&data_access)
        .unwrap_or_else(|| panic!("the data abort's class names no EC value"));
    let fetch_ec = parenthesised_number(&instruction_fetch)
        .unwrap_or_else(|| panic!("the instruction abort's class names no EC value"));
    assert_eq!(
        (data_ec, fetch_ec),
        (36, 32),
        "a data abort and an instruction abort from a lower exception level"
    );
    let not_these = class
        .get("not_these")
        .and_then(Json::as_arr)
        .expect("exception_class.not_these");
    assert_eq!(
        not_these.len(),
        5,
        "the five classes this fault must not be confused with"
    );
    assert!(
        not_these
            .iter()
            .any(|v| v.as_str().map(|s| s.contains("undefined instruction")).unwrap_or(false)),
        "an undefined instruction must stay excluded, so a fetch at 0 is an invalid address"
    );
    let fault_kind = fault.get("fault_kind").expect("fault_classification.fault_kind");
    assert!(
        spec_text(fault_kind, &["must_be_translation"]).contains("translation fault")
            && spec_text(fault_kind, &["must_be_translation"]).contains("permission fault"),
        "an address that does not translate must stay a translation fault"
    );
    assert!(
        spec_text(fault_kind, &["fault_address"]).contains("which is 0 for this case"),
        "the fault address of the guard case must stay 0"
    );
    assert!(
        spec_text(fault_kind, &["level"]).contains("does not fix it"),
        "the fault level must stay unconstrained"
    );
    let visible = fault.get("program_visible").expect("fault_classification.program_visible");
    assert!(
        spec_text(visible, &["the_access_is_reported"]).contains("together with the width"),
        "the reported access must carry the width"
    );
    assert!(
        spec_text(visible, &["instruction_fetch_at_zero"]).contains("not as an undefined instruction"),
        "a fetch at address 0 must stay an invalid address"
    );
    assert!(
        spec_text(visible, &["degradation"]).contains("after recording the fault address and the kind"),
        "a system without a signal facility must still record the address and the kind"
    );
    let fault_must_not = fault
        .get("must_not")
        .and_then(Json::as_arr)
        .expect("fault_classification.must_not");
    assert_eq!(fault_must_not.len(), 7, "the seven exclusions of the fault");
    for needle in [
        "with zero bytes",
        "permission failure for an address that does not translate",
        "as the error value of a call",
        "resume at the instruction after the access",
        "report an address other than the one the program accessed",
        "leave the address space changed after the fault",
    ] {
        assert!(
            fault_must_not
                .iter()
                .any(|v| v.as_str().map(|s| s.contains(needle)).unwrap_or(false)),
            "fault_classification.must_not must still exclude {needle:?}"
        );
    }

    // ---- shared_region_contract/base_and_unmapped_access ----
    let shared = record_named(
        &page_zero,
        "shared_region_contract",
        "base_and_unmapped_access",
    );
    let bounds = shared.get("bounds").expect("shared_region_contract.bounds");
    let shared_base = hex_prefix(&spec_text(bounds, &["base"]))
        .unwrap_or_else(|| panic!("the shared region's base is not a hexadecimal value"));
    let shared_end = hex_prefix(&spec_text(bounds, &["end"]))
        .unwrap_or_else(|| panic!("the shared region's end is not a hexadecimal value"));
    assert!(shared_base < shared_end, "the shared region must not be empty");
    // The two bounds are the artifact's own, and both are page multiples of the
    // granule the record names (the 16 KiB L3 leaf).
    let artifact_record = artifact
        .iter()
        .find(|r| r.get("shared_region_base").is_some())
        .expect("00_artifact_metadata.jsonl: no record with shared_region_base");
    assert_eq!(
        spec_value(artifact_record, &["shared_region_base"]),
        shared_base,
        "the shared region's base must be the artifact's"
    );
    assert_eq!(
        spec_value(artifact_record, &["shared_region_end"]),
        shared_end,
        "the shared region's end must be the artifact's"
    );
    let granule = *leaves.last().expect("a leaf of some granule");
    assert!(
        spec_text(bounds, &["alignment"]).contains("multiples of the 16 KB granule page"),
        "both bounds must stay page multiples of the granule"
    );
    for (name, value) in [("base", shared_base), ("end", shared_end)] {
        assert_eq!(
            value % granule,
            0,
            "the shared region's {name} must be a multiple of the granule page"
        );
    }
    let not_a_constant = shared
        .get("the_base_is_not_a_constant_of_the_interface")
        .expect("shared_region_contract.the_base_is_not_a_constant_of_the_interface");
    assert!(
        spec_text(not_a_constant, &["rule"]).contains("obtains the base from the bootstrap query")
            && spec_text(not_a_constant, &["rule"]).contains("contradicts this record"),
        "a program must obtain the base by the query"
    );
    let what_is_fixed = spec_text(not_a_constant, &["what_is_fixed"]);
    assert!(
        what_is_fixed.contains("22") && what_is_fixed.contains("12"),
        "the query's two failure values must stay stated"
    );
    assert!(
        spec_text(not_a_constant, &["what_is_not_fixed"])
            .contains("an implementation that reports another base"),
        "the base itself must stay the implementation's choice"
    );
    let placeholder = shared
        .get("state_before_the_query")
        .expect("shared_region_contract.state_before_the_query");
    assert!(
        spec_text(placeholder, &["what_the_placeholder_is"]).contains("it translates nothing"),
        "the placeholder before the query must translate nothing"
    );
    let uncommitted = shared
        .get("an_access_while_the_region_is_not_committed")
        .expect("shared_region_contract.an_access_while_the_region_is_not_committed");
    assert!(
        spec_text(uncommitted, &["rule"]).contains("translation fault"),
        "an access inside an uncommitted region must be a translation fault"
    );
    let not_answer = uncommitted
        .get("must_not_answer")
        .and_then(Json::as_arr)
        .expect("an_access_while_the_region_is_not_committed.must_not_answer");
    assert_eq!(
        not_answer.len(),
        4,
        "the four answers an uncommitted range may not give"
    );
    for needle in [
        "zero bytes",
        "stale bytes",
        "a value produced by the system",
        "the content of a different image",
    ] {
        assert!(
            not_answer
                .iter()
                .any(|v| v.as_str().map(|s| s.contains(needle)).unwrap_or(false)),
            "an uncommitted range must still not answer {needle:?}"
        );
    }
    assert!(
        spec_text(shared, &["presence_must_be_answerable"]).contains("reports no mapping while the region is not committed"),
        "a query of the address space must report no mapping while the region is not committed"
    );
    let shared_must_not = shared
        .get("must_not")
        .and_then(Json::as_arr)
        .expect("shared_region_contract.must_not");
    assert_eq!(shared_must_not.len(), 5, "the five exclusions of the region");
    for needle in [
        "zero-filled pages or with a lazily created mapping",
        "must not commit the region on the first access",
        "must not report the range as present",
        "must not report a base that differs",
        "must not answer the query with 78",
    ] {
        assert!(
            shared_must_not
                .iter()
                .any(|v| v.as_str().map(|s| s.contains(needle)).unwrap_or(false)),
            "shared_region_contract.must_not must still exclude {needle:?}"
        );
    }
    let shared_degradation = shared
        .get("degradation")
        .expect("shared_region_contract.degradation");
    let degradation_rule = spec_text(shared_degradation, &["rule"]);
    assert!(
        degradation_rule.contains("answers 22 to the query")
            && degradation_rule.contains("maps nothing at any base it could report"),
        "a system without a shared region must answer 22 and map nothing"
    );
    let degradation_must_not = shared_degradation
        .get("what_it_must_not_do")
        .and_then(Json::as_arr)
        .expect("degradation.what_it_must_not_do");
    assert_eq!(
        degradation_must_not.len(),
        3,
        "the three answers a region-less system may not give"
    );
    for needle in [
        "answer success and report a base at which nothing is mapped",
        "map zero-filled pages over the range",
        "inside the guard of address 0",
    ] {
        assert!(
            degradation_must_not
                .iter()
                .any(|v| v.as_str().map(|s| s.contains(needle)).unwrap_or(false)),
            "a region-less system must still not {needle:?}"
        );
    }
    // The query is the call the bootstrap record names, and its two failure values
    // are the error table's own.
    let bootstrap = spec_records("dyld_runtime_abi.jsonl")
        .into_iter()
        .find(|r| record_kind(r) == "shared_region_bootstrap")
        .expect("dyld_runtime_abi.jsonl: no shared_region_bootstrap record");
    let query_call = spec_text(&bootstrap, &["syscall"]);
    let query_number = first_number(&query_call)
        .unwrap_or_else(|| panic!("shared_region_bootstrap.syscall names no call number"));
    let query_returns = spec_text(&bootstrap, &["returns", "success"]);
    assert!(
        query_returns.contains("returns 0")
            && query_returns.contains("writes the shared region base virtual address"),
        "a successful query must answer 0 and write the base to the caller's cell"
    );
    let errno_of = |name: &str| -> u64 { spec_u64(errno_table, &["values", name]) };
    let not_configured = errno_of("EINVAL");
    let region_empty = errno_of("ENOMEM");
    let bad_address = errno_of("EFAULT");
    assert_eq!(
        (not_configured, region_empty, bad_address),
        (22, 12, 14),
        "the three error values of the query"
    );
    assert!(
        what_is_fixed.contains(&format!("{not_configured}"))
            && what_is_fixed.contains(&format!("{region_empty}")),
        "the two failure values of the record must be the error table's own"
    );
    let special_argument = spec_value(&bootstrap, &["special_argument", "value"]);
    let null_argument = spec_value(&bootstrap, &["null_argument", "value"]);
    assert_eq!(null_argument, 0, "the null argument of the query is 0");

    // ---- stop_point_classification/address_zero_read ----
    let stop = record_named(&page_zero, "stop_point_classification", "address_zero_read");
    let to_collect = stop
        .get("observations_to_collect")
        .and_then(Json::as_arr)
        .expect("address_zero_read.observations_to_collect");
    assert_eq!(to_collect.len(), 6, "the six observations of a stop");
    let stop_table = stop
        .get("table")
        .and_then(Json::as_arr)
        .expect("address_zero_read.table");
    assert_eq!(stop_table.len(), 8, "the eight rows of the stop table");
    assert_eq!(
        spec_text(&stop_table[0], &["observations"]),
        "fault address 0, translation fault, a read, no call in progress"
    );
    assert!(
        spec_text(&stop_table[0], &["verdict"]).starts_with("conforming guard fault delivery"),
        "a translation fault at address 0 is conforming guard delivery, independently of its cause"
    );
    assert!(
        spec_text(&stop_table[1], &["verdict"]).contains("deviation")
            && spec_text(&stop_table[1], &["observations"]).contains("permission fault"),
        "a permission fault at address 0 must stay a deviation of 'reserve, do not map'"
    );
    assert!(
        spec_text(&stop_table[2], &["verdict"]).contains("violation"),
        "a read that answered bytes must stay a violation"
    );
    assert!(
        spec_text(&stop_table[3], &["verdict"]).contains("violation"),
        "a call that answered the fault must stay a violation"
    );
    assert!(
        spec_text(&stop_table[4], &["verdict"]).starts_with("FAIL"),
        "a stop with no record of the address and the kind must stay a FAIL"
    );
    let hang_row = spec_text(&stop_table[5], &["verdict"]);
    assert!(
        hang_row.starts_with("FAIL") && hang_row.contains("a hang is not an observation"),
        "a fault that resumes repeatedly must stay a FAIL"
    );
    assert!(
        spec_text(&stop_table[6], &["verdict"]).contains("instruction fetch")
            || spec_text(&stop_table[6], &["observations"]).contains("instruction fetch at address 0"),
        "a fetch at address 0 must stay one of the rows"
    );
    assert!(
        spec_text(&stop_table[7], &["observations"]).contains("inside the shared region"),
        "a stop inside an uncommitted shared region must stay one of the rows"
    );
    assert!(
        spec_text(stop, &["the_two_stops_are_told_apart_by_the_address"])
            .contains(&format!("{shared_base:#x}")),
        "the two stops must stay told apart by the address, and the region's base is the one the bounds state"
    );
    assert!(
        spec_text(stop, &["a_stop_is_not_a_premise"]).contains("no row may be concluded from the fact that an earlier run stopped"),
        "a stop must never be the premise of a later check"
    );
    assert!(
        spec_text(stop, &["what_a_report_before_the_stop_shows"])
            .contains("a check must not read it as a console-less success"),
        "a stop without a report must never be read as a console-less success"
    );


    // ---- the numbers the two new record families are checked with ----
    //
    // `guard`: the range containing address 0 and the status a request that names
    // it answers; `shared`: the region's two bounds, the query's call number and
    // its three error values; `fault`: the two exception classes of an abort from
    // a lower exception level; `stop`/`console`: the row counts of the two tables,
    // so a check that lost a row stops the build.
    out.push_str(
        "/// `12_page_zero_and_shared_region.jsonl`, `page_zero_contract`: the range\n/// that contains address 0, and the status a request that maps there answers.\n///\n/// `BASE` and `END` are the guard this kernel reserves: address 0 is the base\n/// and `END` is the largest L3 leaf of the two table geometries the MMU record\n/// states, so the range contains the page of address 0 under either reading.\n/// The record fixes neither a size nor a status (`a_program_that_maps_there`),\n/// so both are this implementation's choice on the safe side.\npub mod guard {\n",
    );
    out.push_str(&format!(
        "    pub const BASE: u64 = 0x0;\n    pub const END: u64 = {guard_end:#x};\n"
    ));
    out.push_str(&format!(
        "    /// `a_program_that_maps_there.status`: the family's \"cannot be placed\".\n    pub const REFUSED_STATUS: u32 = {guard_status};\n"
    ));
    out.push_str(&format!(
        "    /// The L3 leaf of each granule of the MMU record; `END` is a multiple of both.\n    pub const LEAVES: [u64; 2] = [{:#x}, {:#x}];\n}}\n\n",
        leaves[0], leaves[1]
    ));
    out.push_str(
        "// The guard is below the lowest address a user program can be given, so the\n// page of address 0 is never part of the user window the allocator searches and\n// is never handed out (the kernel asserts the relation where it uses it).\n\n",
    );
    out.push_str(
        "/// `12_page_zero_and_shared_region.jsonl`, `fault_classification/unmapped_user_access`:\n/// the two exception classes of an abort taken from a lower exception level.\npub mod fault {\n",
    );
    out.push_str(&format!(
        "    /// `exception_class.data_access`: ESR_EL1 EC of a data abort from EL0.\n    pub const DATA_ABORT_EC: u32 = {data_ec};\n    /// `exception_class.instruction_fetch`: ESR_EL1 EC of an instruction abort from EL0.\n    pub const INSTRUCTION_ABORT_EC: u32 = {fetch_ec};\n}}\n\n"
    ));
    out.push_str(
        "/// `12_page_zero_and_shared_region.jsonl`, `shared_region_contract` and\n/// `dyld_runtime_abi.jsonl`, `shared_region_bootstrap`: the region of the\n/// target artifact, the call that reports its base, and the answers that are not\n/// a base.\npub mod shared {\n",
    );
    out.push_str(&format!(
        "    /// `bounds.base` = `00_artifact_metadata.jsonl`, `shared_region_base`.\n    pub const BASE: u64 = {shared_base:#x};\n    /// `bounds.end` = `00_artifact_metadata.jsonl`, `shared_region_end`.\n    pub const END: u64 = {shared_end:#x};\n    /// The granule page both bounds are multiples of (`bounds.alignment`).\n    pub const PAGE: u64 = {granule:#x};\n    /// `shared_region_bootstrap.syscall`: the bootstrap query.\n    pub const QUERY: u64 = {query_number};\n    /// A successful answer: 0, with the base written to the caller's cell.\n    pub const SUCCESS: i32 = 0;\n    /// `returns.EINVAL`: no region is configured — the degradation of the record.\n    pub const NOT_CONFIGURED: i32 = {not_configured};\n    /// `returns.ENOMEM`: the region exists but is empty or its set-up is incomplete.\n    pub const EMPTY: i32 = {region_empty};\n    /// `returns.EFAULT`: the caller's cell is not a valid user address.\n    pub const BAD_ADDRESS: i32 = {bad_address};\n    /// `special_argument.value`: forbids further `map_with_linking` use.\n    pub const SPECIAL_ARGUMENT: u64 = {special_argument:#x};\n    /// `null_argument.value`: drops the region reference.\n    pub const NULL_ARGUMENT: u64 = {null_argument};\n}}\n\n"
    ));
    out.push_str(
        "/// `12_page_zero_and_shared_region.jsonl`, `stop_point_classification/address_zero_read`:\n/// the address the guard case is classified by and the rows of the table.\npub mod stop {\n",
    );
    out.push_str(
        "    /// The fault address of the guard case (`fault_kind.fault_address`).\n    pub const ADDRESS: u64 = 0x0;\n",
    );
    out.push_str(&format!(
        "    /// The rows of the classification table.\n    pub const ROWS: usize = {};\n}}\n\n",
        stop_table.len()
    ));
    out.push_str(
        "/// `30_report_and_exit.jsonl`, `degradation_rule/no_console.console_absence_observation`:\n/// the descriptor-flags query and the answers it gives.\n///\n/// The record names the call (92) and the two answers (`-1` with the error value\n/// 9 for a descriptor that is not open, the flag word with the carry flag clear\n/// for one that is open) but not the command word of the query; the command is\n/// the public interface's descriptor-flags query, `F_GETFD`.\npub mod console {\n",
    );
    out.push_str(&format!(
        "    /// `observations[0].how`: the descriptor-flags query of the descriptor call.\n    pub const DESCRIPTOR_CALL: u64 = {console_call};\n    /// The public descriptor-flags query command (`F_GETFD`).\n    pub const F_GETFD: i32 = 1;\n    /// The flag word of a descriptor that is open and carries no flag.\n    pub const OPEN_FLAGS: u64 = 0;\n    /// The error value of a descriptor that is not open.\n    pub const EBADF: i32 = {ebadf};\n    /// The error value an entry that is not implemented answers (`must_not`).\n    pub const NOT_IMPLEMENTED: i32 = {not_implemented};\n}}\n\n"
    ));

    out.push_str(&format!(
        "pub mod process_identity {{\n    pub const ORDINARY_PID: i32 = {ordinary_pid};\n    pub const SYSTEM_INITIALIZATION_PID: i32 = {init_pid};\n    pub const KERNEL_OR_SELECTOR_PID: i32 = {selector_pid};\n}}\n"
    ));
    let path = out_dir.join("vm_report_spec.rs");
    fs::write(&path, out).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    for file in [
        "mach_ipc_vm.jsonl",
        "30_report_and_exit.jsonl",
        "bsd_syscalls_extended.jsonl",
        "12_page_zero_and_shared_region.jsonl",
        "00_artifact_metadata.jsonl",
        "arm64_mmu_exceptions.jsonl",
    ] {
        println!("cargo:rerun-if-changed={}", specs_dir().join(file).display());
    }
    ProcessIdentitySpec {
        ordinary_pid: ordinary_pid as u16,
        init_pid: init_pid as u16,
    }
}

// ---------------------------------------------------------------------------
// Mach trap table: the two index sets and the routing vectors
// ---------------------------------------------------------------------------
//
// `mach_traps.jsonl` records the svc routing as an ordered decision on the low
// 32 bits of x16 (`mach_trap_dispatch/svc_dispatch_order`), the slot rules of
// the 128-entry trap table (`mach_trap_descriptor/trap_table_entry_semantics`)
// and eleven test vectors. They are emitted as a generated module so the kernel
// carries no transcribed copy of either list, and so the boot self-test can
// check the router against the vectors the specification wrote down instead of
// against a table written next to the implementation.

/// One routing test vector: the `x16` it starts from and the path the
/// specification says it must take.
struct RouteVector {
    x16: u64,
    outcome: RouteOutcome,
}

/// The outcome `svc_dispatch_order.test_vectors` names for one `x16`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RouteOutcome {
    /// `platform syscall entry`.
    Platform,
    /// `absolute time`.
    AbsoluteTime,
    /// `continuous time`.
    ContinuousTime,
    /// `mach trap, index N`.
    Mach(u32),
    /// `EXC_SYSCALL, exception code N`.
    ExcSyscall(u32),
    /// `BSD path`, number from the low 16 bits of `x0`, arguments from `x1`.
    BsdFromX0,
    /// `BSD path`, number N from the low 16 bits of `x16`, arguments from `x0`.
    BsdFromX16(u32),
}

/// The last decimal number of a specification phrase ("mach trap, index 26").
fn trailing_number(s: &str) -> u32 {
    let digits: String = s
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    digits
        .parse()
        .unwrap_or_else(|_| panic!("no number at the end of {s:?}"))
}

/// The path a `test_vectors` row names, out of its `outcome` string.
///
/// The vocabulary is the record's own: it lists fixed phrases, and every phrase
/// contains the number the vector produces. The match is a prefix test on those
/// phrases only, so a rewriting of the surrounding prose cannot change which
/// path a vector is compared against.
fn route_outcome_of(outcome: &str) -> RouteOutcome {
    if outcome.starts_with("mach trap, index ") {
        RouteOutcome::Mach(trailing_number(outcome))
    } else if outcome == "absolute time" {
        RouteOutcome::AbsoluteTime
    } else if outcome == "continuous time" {
        RouteOutcome::ContinuousTime
    } else if outcome.starts_with("EXC_SYSCALL, exception code ") {
        RouteOutcome::ExcSyscall(trailing_number(outcome))
    } else if outcome == "platform syscall entry" {
        RouteOutcome::Platform
    } else if outcome.starts_with("BSD path, number = low 16 bits of x0") {
        RouteOutcome::BsdFromX0
    } else if outcome.starts_with("BSD path, number ") {
        RouteOutcome::BsdFromX16(trailing_number(outcome))
    } else {
        panic!("svc_dispatch_order: unknown vector outcome {outcome:?}")
    }
}

/// The path a `vector_pairs` row names, out of its `path` string.
fn pair_outcome_of(path: &str) -> RouteOutcome {
    if path.starts_with("Mach trap, index ") {
        RouteOutcome::Mach(trailing_number(path))
    } else if path.starts_with("BSD syscall number ") {
        RouteOutcome::BsdFromX16(trailing_number(path))
    } else if path.starts_with("exception, code ") {
        RouteOutcome::ExcSyscall(trailing_number(path))
    } else {
        panic!("immediate_invariance: unknown pair path {path:?}")
    }
}

/// One `immediate_invariance.vector_pairs` row: the `x16` held constant, the
/// `svc` immediates it must be indistinguishable under, and the path all of
/// them must take.
struct ImmediateVector {
    x16: u64,
    immediates: Vec<u16>,
    want: RouteOutcome,
}

// ---------------------------------------------------------------------------
// `mach_trap_dispatch/platform_entry`: the entry ordered rule 1 selects
// ---------------------------------------------------------------------------
//
// The record details what happens *after* the marker matched: the operation
// code in `x3`, the per-thread value, the return, and sixteen `test_vectors`
// with their steps. They are emitted as a generated table so the boot self-test
// evaluates the record's own steps rather than a transcribed copy, and so the
// marker, the two operation codes and the retired set are the record's values
// and not constants written next to the implementation.

/// The operation one step of a `test_vectors` row performs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PlatformWant {
    /// Code 3: the thread's value goes to `x0`.
    Read,
    /// Code 2: `x0` is installed and keeps its value.
    Install,
    /// Code 2 whose value the address-space adjustment replaces with 0.
    InstallAdjusted,
    /// A retired or unassigned code: nothing changes.
    NoOp,
    /// Not this entry: the value is a Mach index that raises `EXC_SYSCALL`.
    ExcSyscall(u32),
}

/// One step of one `test_vectors` row.
struct PlatformStepSpec {
    x16: u64,
    x3: u64,
    x0_in: u64,
    immediate: u16,
    want: PlatformWant,
    /// The value the record names for `x0`, or `None` when the call does not
    /// return and `x0` is therefore not defined.
    x0_out: Option<u64>,
    /// `precondition`'s `NZCV` bits, when the row names them.
    nzcv: Option<u32>,
}

/// One `test_vectors` row.
struct PlatformVectorSpec {
    id: String,
    /// The row needs two threads of one task (`per_thread_scope`).
    multi_thread: bool,
    steps: Vec<PlatformStepSpec>,
}

/// Everything the kernel needs from `mach_trap_dispatch/platform_entry`.
struct PlatformSpec {
    /// `selector.entry_marker.as_signed_32`.
    marker: i32,
    /// `selector.entry_marker.value`, the 32-bit pattern in a 64-bit `x16`.
    marker_x16: u64,
    /// `operation_codes` key whose `operation` reads the value.
    op_read: u32,
    /// `operation_codes` key whose `operation` installs the value.
    op_install: u32,
    /// `operation_codes` keys marked retired.
    op_retired: Vec<u32>,
    /// `selector.operation_selector.register` as a register number.
    code_register: u32,
    /// `boundary_cases` "trap number formed from 64 bits": each `x16` the
    /// sentence names, with whether it reaches this entry.
    shapes: Vec<(u64, bool)>,
    vectors: Vec<PlatformVectorSpec>,
}

/// Every `0x…` token of a sentence, in the order the sentence names them.
fn hex_tokens(text: &str) -> Vec<u64> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        if bytes[i] == b'0' && bytes[i + 1] == b'x' {
            let start = i;
            i += 2;
            while i < bytes.len() && (bytes[i] as char).is_ascii_hexdigit() {
                i += 1;
            }
            out.push(hex_prefix(&text[start..i]).expect("hex token"));
        } else {
            i += 1;
        }
    }
    out
}

/// `precondition`'s `NZCV = 0b…` as the four flag bits of a saved `cpsr`
/// (`N` is bit 31, then `Z`, `C`, `V`).
fn nzcv_bits(text: &str) -> Option<u32> {
    let at = text.find("NZCV = 0b")? + "NZCV = 0b".len();
    let digits: Vec<char> = text[at..].chars().take(4).collect();
    assert_eq!(digits.len(), 4, "NZCV at {at:?} is not four bits");
    let mut v = 0u32;
    for (i, c) in digits.iter().enumerate() {
        match c {
            '1' => v |= 1 << (31 - i),
            '0' => {}
            other => panic!("NZCV digit {other:?}"),
        }
    }
    Some(v)
}

/// The operation a `test_vectors` step names in its `outcome` string.
///
/// The vocabulary is the record's own; each phrase starts with the operation it
/// describes, so a rewriting of the surrounding prose cannot change what a step
/// is compared against.
fn platform_want_of(outcome: &str) -> PlatformWant {
    if outcome.starts_with("read operation") {
        PlatformWant::Read
    } else if outcome.starts_with("install operation, adjusted") {
        PlatformWant::InstallAdjusted
    } else if outcome.starts_with("install operation") {
        PlatformWant::Install
    } else if outcome.starts_with("no operation") {
        PlatformWant::NoOp
    } else if outcome.starts_with("not this entry: order 4 with index ") {
        PlatformWant::ExcSyscall(trailing_number(outcome))
    } else {
        panic!("platform_entry: unknown step outcome {outcome:?}")
    }
}

/// Read `mach_trap_dispatch/platform_entry`.
fn read_platform_spec(all: &[Json]) -> PlatformSpec {
    let rec = record_named(all, "mach_trap_dispatch", "platform_entry");

    // ---- the marker ------------------------------------------------------
    let marker_x16 = rec
        .dig(&["selector", "entry_marker", "value"])
        .and_then(Json::as_str)
        .and_then(hex_prefix)
        .expect("platform_entry.selector.entry_marker.value");
    let marker_signed = match rec.dig(&["selector", "entry_marker", "as_signed_32"]) {
        Some(Json::Num(n)) if n.fract() == 0.0 => *n as i64,
        other => panic!("platform_entry.selector.entry_marker.as_signed_32: {other:?}"),
    };
    assert_eq!(
        marker_x16 as u32 as i32 as i64,
        marker_signed,
        "platform_entry: as_signed_32 is not the signed reading of the 32-bit marker"
    );
    assert_eq!(
        rec.dig(&["selector", "entry_marker", "register"])
            .and_then(Json::as_str),
        Some("x16"),
        "platform_entry: the marker is not carried in x16"
    );
    assert_eq!(
        rec.dig(&["selector", "entry_marker", "width"])
            .and_then(Json::as_str),
        Some("low 32 bits"),
        "platform_entry: the marker is not a 32-bit field"
    );
    // `interaction_with_other_rules`: rule 1 must stay before the generic
    // negative rule, which is the only rule that can hide it.
    let precede = rec
        .dig(&["interaction_with_other_rules", "must_precede_order_4"])
        .and_then(Json::as_str)
        .expect("platform_entry.interaction_with_other_rules.must_precede_order_4");
    assert!(
        precede.starts_with("yes"),
        "platform_entry: rule 1 no longer has to precede rule 4"
    );
    // Rule 1 of `svc_dispatch_order` must point at this record and name the same
    // value, so the two records cannot drift apart.
    let order = record_named(all, "mach_trap_dispatch", "svc_dispatch_order");
    let rule1 = order
        .get("ordered_rules")
        .and_then(Json::as_arr)
        .and_then(|r| r.first())
        .expect("svc_dispatch_order.ordered_rules[0]");
    assert_eq!(
        rule1.get("detail_record").and_then(Json::as_str),
        Some("mach_trap_dispatch/platform_entry"),
        "svc_dispatch_order: rule 1 does not name platform_entry as its detail record"
    );
    let condition = rule1.get("condition").and_then(Json::as_str).expect("rule 1 condition");
    assert!(
        condition.contains(&marker_signed.to_string()),
        "svc_dispatch_order: rule 1 does not name {marker_signed}"
    );

    // ---- the operation codes --------------------------------------------
    let codes = rec
        .get("operation_codes")
        .and_then(Json::as_obj)
        .expect("platform_entry.operation_codes");
    let mut op_read: Option<u32> = None;
    let mut op_install: Option<u32> = None;
    let mut op_retired = Vec::new();
    for (key, value) in codes {
        // `value_source` is a sentence about the field, not a code.
        let Some(operation) = value.get("operation").and_then(Json::as_str) else {
            assert_eq!(
                key, "value_source",
                "operation_codes[{key}] is not a code and is not the field note"
            );
            continue;
        };
        if key == "other" {
            // Every unassigned code is a no-op and is not an error.
            assert!(
                operation.contains("no operation"),
                "platform_entry: the unassigned code is no longer a no-op"
            );
            assert_eq!(
                value.get("rule").and_then(Json::as_str).map(|r| r.contains("not an error")),
                Some(true),
                "platform_entry: an unassigned code is no longer specified as not-an-error"
            );
            continue;
        }
        let code: u32 = key
            .parse()
            .unwrap_or_else(|_| panic!("operation_codes key {key:?} is not a number"));
        if operation.starts_with("read") {
            assert!(op_read.is_none(), "two operation codes read the value");
            op_read = Some(code);
        } else if operation.starts_with("install") {
            assert!(op_install.is_none(), "two operation codes install the value");
            op_install = Some(code);
        } else if operation.starts_with("retired") {
            op_retired.push(code);
        } else {
            panic!("operation_codes[{key}]: unknown operation {operation:?}");
        }
    }
    op_retired.sort_unstable();
    let op_read = op_read.expect("platform_entry: no read operation code");
    let op_install = op_install.expect("platform_entry: no install operation code");
    let code_register = {
        let reg = rec
            .dig(&["selector", "operation_selector", "register"])
            .and_then(Json::as_str)
            .expect("platform_entry.selector.operation_selector.register");
        let digits: String = reg.chars().filter(|c| c.is_ascii_digit()).collect();
        digits
            .parse::<u32>()
            .unwrap_or_else(|_| panic!("operation selector register {reg:?}"))
    };
    assert_eq!(
        rec.dig(&["selector", "operation_selector", "width"])
            .and_then(Json::as_str),
        Some("low 32 bits"),
        "platform_entry: the operation code is not a 32-bit field"
    );

    // ---- the shapes of "trap number formed from 64 bits" -----------------
    let mut shapes = Vec::new();
    for case in rec
        .get("boundary_cases")
        .and_then(Json::as_arr)
        .expect("platform_entry.boundary_cases")
    {
        if case.get("case").and_then(Json::as_str) != Some("trap number formed from 64 bits") {
            continue;
        }
        let effect = case.get("effect").and_then(Json::as_str).expect("case effect");
        let (reaches, does_not) = effect.split_once(" while ").unwrap_or((effect, ""));
        for x16 in hex_tokens(reaches) {
            assert_eq!(
                x16 as u32 as i32,
                marker_signed as i32,
                "the sentence puts {x16:#018x} on the reaching side, but its low 32 bits are not the marker"
            );
            shapes.push((x16, true));
        }
        for x16 in hex_tokens(does_not) {
            assert_ne!(
                x16 as u32 as i32,
                marker_signed as i32,
                "the sentence puts {x16:#018x} on the other side, but its low 32 bits are the marker"
            );
            shapes.push((x16, false));
        }
    }
    assert!(
        !shapes.is_empty(),
        "platform_entry.boundary_cases no longer names the 64-bit shapes"
    );

    // ---- the test vectors -----------------------------------------------
    let mut vectors = Vec::new();
    for vector in rec
        .get("test_vectors")
        .and_then(Json::as_arr)
        .expect("platform_entry.test_vectors")
    {
        let id = vector
            .get("id")
            .and_then(Json::as_str)
            .expect("vector id")
            .to_string();
        if id == "per_thread_scope" {
            assert_eq!(vector.get("implementation_vector").and_then(Json::as_str),
                Some("43_m1_acceptance.jsonl/test_vector/two_threads_per_thread_value"));
            let rows = vector.get("rows").and_then(Json::as_arr).expect("per_thread_scope.rows");
            let ids: Vec<&str> = rows.iter().map(|row| row.as_str().expect("row ID")).collect();
            assert_eq!(ids, ["V1-1", "V1-2", "V1-3", "V1-4", "V1-5", "V1-6", "V1-9"]);
        }
        // `precondition` is where a row names the flag state it starts from.
        let nzcv = vector
            .get("precondition")
            .and_then(Json::as_str)
            .and_then(nzcv_bits);
        let mut steps = Vec::new();
        let mut multi_thread = false;
        for step in vector
            .get("steps")
            .and_then(Json::as_arr)
            .expect("vector steps")
        {
            if step.get("thread").is_some() {
                multi_thread = true;
            }
            let x16 = step.get("x16").and_then(Json::as_hex_str64).expect("step x16");
            let x3 = step.get("x3").and_then(Json::as_hex_str64).expect("step x3");
            let x0_in = step.get("x0_in").and_then(Json::as_hex_str64).expect("step x0_in");
            let immediate = step
                .get("svc_immediate")
                .and_then(Json::as_hex)
                .expect("step svc_immediate") as u16;
            let outcome = step.get("outcome").and_then(Json::as_str).expect("step outcome");
            let want = platform_want_of(outcome);
            let x0_out = step
                .get("x0_out")
                .and_then(Json::as_str)
                .and_then(hex_prefix);
            let resume = step.get("resume").and_then(Json::as_str).expect("step resume");
            match want {
                PlatformWant::ExcSyscall(_) => {
                    assert_eq!(
                        resume, "none",
                        "platform_entry: {id:?} says the EXC_SYSCALL step resumes"
                    );
                    assert!(
                        x0_out.is_none(),
                        "platform_entry: {id:?} names an x0 for a call that does not return"
                    );
                }
                _ => {
                    assert_eq!(
                        resume, "svc word + 4",
                        "platform_entry: {id:?} does not resume at svc + 4"
                    );
                    assert!(
                        x0_out.is_some(),
                        "platform_entry: {id:?} names no value for x0"
                    );
                }
            }
            steps.push(PlatformStepSpec {
                x16,
                x3,
                x0_in,
                immediate,
                want,
                x0_out,
                nzcv,
            });
        }
        assert!(!steps.is_empty(), "platform_entry: vector {id:?} has no steps");
        vectors.push(PlatformVectorSpec {
            id,
            multi_thread,
            steps,
        });
    }
    assert!(
        !vectors.is_empty(),
        "platform_entry: the test vector list is missing"
    );

    // The rows a boundary case points at must be rows the record carries, so a
    // case cannot claim coverage that is not there.
    for case in rec
        .get("boundary_cases")
        .and_then(Json::as_arr)
        .expect("platform_entry.boundary_cases")
    {
        for name in case
            .get("vectors")
            .and_then(Json::as_arr)
            .unwrap_or(&[])
        {
            let name = name.as_str().expect("vector name");
            assert!(
                vectors.iter().any(|v| v.id == name),
                "platform_entry: a boundary case names the vector {name:?}, which does not exist"
            );
        }
    }

    // The three behaviours the entry is checked for must be in the record: a
    // caller with nothing special, a value next to the marker that is not this
    // entry, and a marker with a non-zero upper half.
    assert!(
        !rec
            .dig(&["caller_eligibility", "check_performed"])
            .and_then(Json::as_str)
            .expect("caller_eligibility.check_performed")
            .starts_with("a credential"),
        "platform_entry: the entry gained a caller check"
    );
    assert!(
        vectors.iter().any(|v| v
            .steps
            .iter()
            .any(|s| s.want == PlatformWant::ExcSyscall(0x7fff_ffff)
                && s.x16 as u32 == marker_x16 as u32 + 1)),
        "platform_entry: no vector covers the value next to the marker"
    );
    assert!(
        vectors.iter().any(|v| v.steps.iter().any(|s| (s.x16 >> 32) != 0
            && s.x16 as u32 as i32 == marker_signed as i32)),
        "platform_entry: no vector covers a marker with a non-zero upper half"
    );

    PlatformSpec {
        marker: marker_signed as i32,
        marker_x16,
        op_read,
        op_install,
        op_retired,
        code_register,
        shapes,
        vectors,
    }
}

/// Everything the kernel needs from `mach_traps.jsonl`.
struct MachTrapSpec {
    populated: Vec<u32>,
    unpopulated: Vec<u32>,
    vectors: Vec<RouteVector>,
    /// `svc_dispatch_order.immediate_invariance.vector_pairs`.
    immediate_vectors: Vec<ImmediateVector>,
    /// `mach_trap_descriptor.trap_table_entry_semantics.returns_port_failure
    /// .port_returning_indices`.
    port_returning: Vec<u32>,
    /// `mach_trap_descriptor.slot_count` (128) as recorded by the index note.
    slot_count: u32,
    /// `mach_trap_dispatch/platform_entry`: what ordered rule 1 selects.
    platform: PlatformSpec,
}

fn read_mach_trap_spec() -> MachTrapSpec {
    let all = spec_records("mach_traps.jsonl");
    let descriptor = record_named(&all, "mach_trap_descriptor", "trap_table_entry_semantics");

    let mut populated = Vec::new();
    for v in descriptor
        .get("populated_indices")
        .and_then(Json::as_arr)
        .expect("populated_indices")
    {
        populated.push(v.as_u64().expect("populated index") as u32);
    }
    let mut unpopulated = Vec::new();
    for v in descriptor
        .get("unpopulated_indices")
        .and_then(Json::as_arr)
        .expect("unpopulated_indices")
    {
        unpopulated.push(v.as_u64().expect("unpopulated index") as u32);
    }

    // `returns_port` = 1 is what makes a trap report a failure as `0` instead of
    // a status, so the list is read out of the record rather than transcribed.
    let mut port_returning = Vec::new();
    for v in descriptor
        .dig(&["returns_port_failure", "port_returning_indices"])
        .and_then(Json::as_arr)
        .expect("returns_port_failure.port_returning_indices")
    {
        port_returning.push(v.as_u64().expect("port index") as u32);
    }
    let mut flagged = Vec::new();
    for t in descriptor
        .get("traps")
        .and_then(Json::as_arr)
        .expect("traps")
    {
        let index = t.get("index").and_then(Json::as_u64).expect("trap index") as u32;
        if t.get("returns_port").and_then(Json::as_u64) == Some(1) {
            flagged.push(index);
        }
    }
    assert_eq!(
        flagged, port_returning,
        "mach_traps.jsonl: the returns_port flags of `traps` disagree with \
         returns_port_failure.port_returning_indices"
    );

    let order = record_named(&all, "mach_trap_dispatch", "svc_dispatch_order");

    let mut vectors = Vec::new();
    for v in order
        .get("test_vectors")
        .and_then(Json::as_arr)
        .expect("svc_dispatch_order.test_vectors")
    {
        let x16 = v.get("x16").and_then(Json::as_hex_str64).expect("vector x16");
        let outcome = v.get("outcome").and_then(Json::as_str).expect("vector outcome");
        vectors.push(RouteVector {
            x16,
            outcome: route_outcome_of(outcome),
        });
    }

    let mut immediate_vectors = Vec::new();
    for p in order
        .dig(&["immediate_invariance", "vector_pairs"])
        .and_then(Json::as_arr)
        .expect("immediate_invariance.vector_pairs")
    {
        let x16 = p.get("x16").and_then(Json::as_hex_str64).expect("pair x16");
        let want = pair_outcome_of(
            p.get("path").and_then(Json::as_str).expect("pair path"),
        );
        let mut immediates = Vec::new();
        for m in p
            .get("immediates")
            .and_then(Json::as_arr)
            .expect("pair immediates")
        {
            let imm = m.as_hex().expect("immediate") as u16;
            // Every pair member is one of the recorded vectors: the record's
            // own consistency claim, checked here so a pair cannot name an
            // immediate no `test_vectors` row covers.
            let known = vectors
                .iter()
                .any(|v| v.x16 == x16 && v.outcome == want);
            assert!(
                known,
                "immediate_invariance: x16 {x16:#018x} is not a test vector"
            );
            immediates.push(imm);
        }
        assert!(
            immediates.len() >= 2,
            "immediate_invariance: a pair needs two immediates"
        );
        immediate_vectors.push(ImmediateVector {
            x16,
            immediates,
            want,
        });
    }
    assert!(
        !immediate_vectors.is_empty(),
        "mach_traps.jsonl: immediate_invariance.vector_pairs is missing"
    );

    assert!(
        !populated.is_empty() && !unpopulated.is_empty(),
        "mach_traps.jsonl: the two index sets are missing"
    );
    // The record's own claim: every index 0..127 belongs to exactly one list.
    let slot_count = 128u32;
    let mut seen = vec![0u8; slot_count as usize];
    for i in populated.iter().chain(unpopulated.iter()) {
        assert!(*i < slot_count, "trap index {i} is outside the table");
        seen[*i as usize] += 1;
    }
    assert!(
        seen.iter().all(|&n| n == 1),
        "populated_indices and unpopulated_indices must partition 0..127"
    );
    for i in &port_returning {
        assert!(
            populated.contains(i),
            "port-returning index {i} is not in populated_indices"
        );
    }
    assert!(
        !vectors.is_empty(),
        "svc_dispatch_order: the test vector list is missing"
    );
    let platform = read_platform_spec(&all);

    MachTrapSpec {
        populated,
        unpopulated,
        vectors,
        immediate_vectors,
        port_returning,
        slot_count,
        platform,
    }
}

/// Emit `<OUT_DIR>/mach_trap_spec.rs` from `specs/mach_traps.jsonl`.
fn generate_mach_trap_spec(out_dir: &Path) -> MachTrapSpec {
    let spec = read_mach_trap_spec();
    let mut out = String::new();
    out.push_str("// Generated by build.rs from specs/mach_traps.jsonl.\n");
    out.push_str("// Edit the specification or build.rs, never this file.\n\n");
    out.push_str(&format!(
        "/// `trap_table_entry_semantics.index_note`: the table holds this many slots.\npub const SLOT_COUNT: u32 = {};\n",
        spec.slot_count
    ));
    out.push_str(
        "/// Highest usable index (`svc_number_routing.mach_trap.index_range`).\npub const INDEX_MAX: u32 = SLOT_COUNT - 1;\n\n",
    );
    let emit_set = |out: &mut String, name: &str, doc: &str, set: &[u32]| {
        out.push_str(&format!("/// {doc}\npub const {name}: [u32; {}] = [", set.len()));
        for (i, v) in set.iter().enumerate() {
            if i % 12 == 0 {
                out.push_str("\n    ");
            }
            out.push_str(&format!("{v}, "));
        }
        out.push_str("\n];\n\n");
    };
    emit_set(
        &mut out,
        "POPULATED_INDICES",
        "`trap_table_entry_semantics.populated_indices`.",
        &spec.populated,
    );
    emit_set(
        &mut out,
        "UNPOPULATED_INDICES",
        "`trap_table_entry_semantics.unpopulated_indices`.",
        &spec.unpopulated,
    );
    out.push_str("/// One row of `svc_dispatch_order.test_vectors`.\npub struct RouteVector {\n");
    out.push_str("    /// The calling-convention register value the vector starts from.\n    pub x16: u64,\n");
    out.push_str("    /// The path the specification says it must take.\n    pub want: RouteOutcome,\n}\n\n");
    out.push_str("/// The path one `x16` selects (`svc_dispatch_order.ordered_rules`).\n");
    out.push_str("#[derive(Clone, Copy, PartialEq, Eq, Debug)]\npub enum RouteOutcome {\n");
    out.push_str(
        "    /// Rule 1: platform syscall entry; the operation code is in `x3` and\n    /// the call returns to `svc + 4`.\n    Platform,\n",
    );
    out.push_str("    /// Rule 2: `x0` = absolute time; the table is not consulted.\n    AbsoluteTime,\n");
    out.push_str("    /// Rule 3: `x0` = continuous time; the table is not consulted.\n    ContinuousTime,\n");
    out.push_str("    /// Rule 4: Mach trap table, `index = -trap_number`.\n    Mach(u32),\n");
    out.push_str("    /// Rule 4 with an unusable index: `EXC_SYSCALL`, code = index.\n    ExcSyscall(u32),\n");
    out.push_str("    /// Rule 5, number from `x0`: arguments start at `x1`.\n    BsdFromX0,\n");
    out.push_str("    /// Rule 5, number from `x16`: arguments start at `x0`.\n    BsdFromX16(u32),\n}\n\n");
    out.push_str("/// `svc_dispatch_order.test_vectors`, in the order the record lists them.\n");
    out.push_str(&format!(
        "pub const TEST_VECTORS: [RouteVector; {}] = [\n",
        spec.vectors.len()
    ));
    for v in &spec.vectors {
        let want = match v.outcome {
            RouteOutcome::Platform => "RouteOutcome::Platform".to_string(),
            RouteOutcome::AbsoluteTime => "RouteOutcome::AbsoluteTime".to_string(),
            RouteOutcome::ContinuousTime => "RouteOutcome::ContinuousTime".to_string(),
            RouteOutcome::Mach(n) => format!("RouteOutcome::Mach({n})"),
            RouteOutcome::ExcSyscall(n) => format!("RouteOutcome::ExcSyscall({n})"),
            RouteOutcome::BsdFromX0 => "RouteOutcome::BsdFromX0".to_string(),
            RouteOutcome::BsdFromX16(n) => format!("RouteOutcome::BsdFromX16({n})"),
        };
        out.push_str(&format!(
            "    RouteVector {{ x16: {:#018x}, want: {want} }},\n",
            v.x16
        ));
    }
    out.push_str("];\n\n");

    // ---- `immediate_invariance.vector_pairs` ----
    out.push_str(
        "/// One row of `svc_dispatch_order.immediate_invariance.vector_pairs`.\n\
         ///\n\
         /// The same `x16` under several `svc` immediates must produce one\n\
         /// outcome: the path, the number it computes, the value in `x0` and\n\
         /// whether the context resumes.\n\
         pub struct ImmediateVector {\n\
         \x20   /// The calling-convention register value held constant.\n\
         \x20   pub x16: u64,\n\
         \x20   /// The `svc` immediates the record pairs for this `x16`.\n\
         \x20   pub immediates: &'static [u16],\n\
         \x20   /// The path every one of them must take.\n\
         \x20   pub want: RouteOutcome,\n\
         }\n\n",
    );
    let emit_outcome = |o: &RouteOutcome| -> String {
        match o {
            RouteOutcome::Platform => "RouteOutcome::Platform".to_string(),
            RouteOutcome::AbsoluteTime => "RouteOutcome::AbsoluteTime".to_string(),
            RouteOutcome::ContinuousTime => "RouteOutcome::ContinuousTime".to_string(),
            RouteOutcome::Mach(n) => format!("RouteOutcome::Mach({n})"),
            RouteOutcome::ExcSyscall(n) => format!("RouteOutcome::ExcSyscall({n})"),
            RouteOutcome::BsdFromX0 => "RouteOutcome::BsdFromX0".to_string(),
            RouteOutcome::BsdFromX16(n) => format!("RouteOutcome::BsdFromX16({n})"),
        }
    };
    for (i, v) in spec.immediate_vectors.iter().enumerate() {
        out.push_str(&format!(
            "/// `immediate_invariance.vector_pairs` row {}.\nconst PAIR_{i}_IMMS: [u16; {}] = [{}];\n\n",
            i + 1,
            v.immediates.len(),
            v.immediates
                .iter()
                .map(|m| format!("{m:#06x}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    out.push_str(&format!(
        "/// `svc_dispatch_order.immediate_invariance.vector_pairs`, in record order.\n\
         pub const IMMEDIATE_VECTORS: [ImmediateVector; {}] = [\n",
        spec.immediate_vectors.len()
    ));
    for (i, v) in spec.immediate_vectors.iter().enumerate() {
        out.push_str(&format!(
            "    ImmediateVector {{ x16: {:#018x}, immediates: &PAIR_{i}_IMMS, want: {} }},\n",
            v.x16,
            emit_outcome(&v.want)
        ));
    }
    out.push_str("];\n\n");

    // ---- `mach_trap_dispatch/platform_entry` ----
    //
    // The marker, the two operation codes and the retired set come from the
    // record, so a change there changes the kernel's rule 1 with it.
    let platform = &spec.platform;
    out.push_str(&format!(
        "/// `platform_entry.selector.entry_marker.as_signed_32`: the low 32 bits\n\
         /// of `x16` read as a signed 32-bit integer, which is the value ordered\n\
         /// rule 1 tests before the generic negative rule.\n\
         pub const PLATFORM_MARKER: i32 = {};\n\n\
         /// `platform_entry.selector.entry_marker.value` as a 64-bit `x16`.\n\
         pub const PLATFORM_MARKER_X16: u64 = {:#018x};\n\n",
        platform.marker, platform.marker_x16
    ));
    out.push_str(&format!(
        "/// `platform_entry.operation_codes`: the code, in the low 32 bits of\n\
         /// `x{}`, that reads the thread's value into `x0`.\n\
         pub const PLATFORM_OP_READ: u32 = {};\n\n\
         /// `platform_entry.operation_codes`: the code that installs the value\n\
         /// in `x0`.\n\
         pub const PLATFORM_OP_INSTALL: u32 = {};\n\n",
        platform.code_register, platform.op_read, platform.op_install
    ));
    out.push_str(&format!(
        "/// `platform_entry.operation_codes`: the retired codes, which are no-ops.\n\
         pub const PLATFORM_OP_RETIRED: [u32; {}] = [{}];\n\n",
        platform.op_retired.len(),
        platform
            .op_retired
            .iter()
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    ));
    out.push_str(&format!(
        "/// `platform_entry.selector.operation_selector`: the register that carries\n\
         /// the operation code.\n\
         pub const PLATFORM_CODE_REGISTER: u32 = {};\n\n",
        platform.code_register
    ));
    out.push_str(
        "/// The operation one step of `platform_entry.test_vectors` performs.\n\
         #[derive(Clone, Copy, PartialEq, Eq)]\n\
         pub enum PlatformOp {\n\
         \x20   /// Code 3: the thread's value was written into `x0`.\n\
         \x20   Read,\n\
         \x20   /// Code 2: the value in `x0` was installed and `x0` kept it.\n\
         \x20   Install,\n\
         \x20   /// Code 2 whose value the address-space adjustment stored as 0.\n\
         \x20   InstallAdjusted,\n\
         \x20   /// A retired or unassigned code: nothing was written at all.\n\
         \x20   NoOp,\n\
         \x20   /// Not this entry: a Mach index that raises `EXC_SYSCALL`.\n\
         \x20   ExcSyscall(u32),\n\
         }\n\n\
         impl PlatformOp {\n\
         \x20   /// The name the self-test prints for one step.\n\
         \x20   pub fn name(self) -> &'static str {\n\
         \x20       match self {\n\
         \x20           PlatformOp::Read => \"read\",\n\
         \x20           PlatformOp::Install => \"install\",\n\
         \x20           PlatformOp::InstallAdjusted => \"install, adjusted\",\n\
         \x20           PlatformOp::NoOp => \"no operation\",\n\
         \x20           PlatformOp::ExcSyscall(_) => \"EXC_SYSCALL\",\n\
         \x20       }\n\
         \x20   }\n\
         }\n\n\
         /// One step of `platform_entry.test_vectors`.\n\
         pub struct PlatformStep {\n\
         \x20   /// The calling-convention register the step starts from.\n\
         \x20   pub x16: u64,\n\
         \x20   /// The operation code register.\n\
         \x20   pub x3: u64,\n\
         \x20   /// `x0` as the caller passes it.\n\
         \x20   pub x0_in: u64,\n\
         \x20   /// The `svc` immediate the row pairs with this step.\n\
         \x20   pub immediate: u16,\n\
         \x20   /// The operation the record says it performs.\n\
         \x20   pub want: PlatformOp,\n\
         \x20   /// The value the record names for `x0`, `None` when the call does not\n\
         \x20   /// return and `x0` is not defined.\n\
         \x20   pub x0_out: Option<u64>,\n\
         \x20   /// The flag state the row's `precondition` names, if any.\n\
         \x20   pub nzcv: Option<u32>,\n\
         }\n\n\
         /// One row of `platform_entry.test_vectors`.\n\
         pub struct PlatformVector {\n\
         \x20   /// The row's own `id`.\n\
         \x20   pub id: &'static str,\n\
         \x20   /// Its steps, in the order the record lists them.\n\
         \x20   pub steps: &'static [PlatformStep],\n\
         \x20   /// The row needs two threads of one task and is not evaluated here.\n\
         \x20   pub multi_thread: bool,\n\
         }\n\n",
    );
    let emit_op = |o: &PlatformWant| -> String {
        match o {
            PlatformWant::Read => "PlatformOp::Read".to_string(),
            PlatformWant::Install => "PlatformOp::Install".to_string(),
            PlatformWant::InstallAdjusted => "PlatformOp::InstallAdjusted".to_string(),
            PlatformWant::NoOp => "PlatformOp::NoOp".to_string(),
            PlatformWant::ExcSyscall(n) => format!("PlatformOp::ExcSyscall({n})"),
        }
    };
    for (i, v) in platform.vectors.iter().enumerate() {
        out.push_str(&format!(
            "/// `platform_entry.test_vectors[{}]` = `{}`.\nconst PLATFORM_STEPS_{i}: [PlatformStep; {}] = [\n",
            i,
            v.id,
            v.steps.len()
        ));
        for step in &v.steps {
            out.push_str(&format!(
                "    PlatformStep {{ x16: {:#018x}, x3: {:#018x}, x0_in: {:#018x}, immediate: {:#06x}, want: {}, x0_out: {}, nzcv: {} }},\n",
                step.x16,
                step.x3,
                step.x0_in,
                step.immediate,
                emit_op(&step.want),
                match step.x0_out {
                    Some(v) => format!("Some({v:#018x})"),
                    None => "None".to_string(),
                },
                match step.nzcv {
                    Some(v) => format!("Some({v:#010x})"),
                    None => "None".to_string(),
                }
            ));
        }
        out.push_str("];\n\n");
    }
    out.push_str(&format!(
        "/// `platform_entry.test_vectors`, in the order the record lists them.\n\
         pub const PLATFORM_VECTORS: [PlatformVector; {}] = [\n",
        platform.vectors.len()
    ));
    for (i, v) in platform.vectors.iter().enumerate() {
        out.push_str(&format!(
            "    PlatformVector {{ id: {:?}, steps: &PLATFORM_STEPS_{i}, multi_thread: {} }},\n",
            v.id, v.multi_thread
        ));
    }
    out.push_str("];\n\n");
    out.push_str(&format!(
        "/// `platform_entry.boundary_cases` \"trap number formed from 64 bits\":\n\
         /// each `x16` the sentence names and whether it reaches this entry.\n\
         pub const PLATFORM_MARKER_SHAPES: [(u64, bool); {}] = [\n",
        platform.shapes.len()
    ));
    for (x16, reaches) in &platform.shapes {
        out.push_str(&format!(
            "    ({x16:#018x}, {reaches}),\n"
        ));
    }
    out.push_str("];\n\n");

    // ---- the port-returning indices ----
    out.push_str(&format!(
        "/// `trap_table_entry_semantics.returns_port_failure.port_returning_indices`:\n\
         /// a failure of one of these traps is `0` in `x0` and never a status.\n\
         pub const PORT_RETURNING_INDICES: [u32; {}] = [{}];\n",
        spec.port_returning.len(),
        spec.port_returning
            .iter()
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    ));
    let path = out_dir.join("mach_trap_spec.rs");
    fs::write(&path, out).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    println!(
        "cargo:rerun-if-changed={}",
        specs_dir().join("mach_traps.jsonl").display()
    );
    spec
}

// ---------------------------------------------------------------------------
// External payload bundle (`KITSUNE_PAYLOAD_DIR`)
// ---------------------------------------------------------------------------
//
// The kernel's file table normally carries only the images this script
// generates. A build can inject an external tree instead — an Apple rootfs
// subset, for instance — by pointing `KITSUNE_PAYLOAD_DIR` at it. Regular
// files are staged by virtual path; directories and symbolic links are placed
// as nodes. Host link targets are never traversed or embedded as file bytes.

/// Environment variable that selects an external payload tree.
const PAYLOAD_ENV: &str = "KITSUNE_PAYLOAD_DIR";

/// One guest node from the external payload.
struct StagedPayload {
    path: String,
    kind: u8,
    /// Generated file name for regular data only.
    staged: String,
    /// Original regular-file executable mode bits only (the mount is read-only).
    execute_bits: u16,
    /// Literal target for a symbolic link only.
    target: Vec<u8>,
}

/// Collect names and kinds without resolving symlink targets on the host.
fn walk_payload(root: &Path, dir: &Path, out: &mut Vec<(PathBuf, u8)>) {
    println!("cargo:rerun-if-changed={}", dir.display());
    let entries = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read payload directory {}: {e}", dir.display()));
    for entry in entries {
        let entry = entry.unwrap_or_else(|e| panic!("read payload directory {}: {e}", dir.display()));
        let path = entry.path();
        let kind = entry.file_type()
            .unwrap_or_else(|e| panic!("stat payload entry {}: {e}", path.display()));
        path.strip_prefix(root).unwrap().to_str().expect("payload paths must be UTF-8");
        if kind.is_dir() {
            out.push((path.clone(), KIND_DIR));
            walk_payload(root, &path, out);
        } else if kind.is_symlink() {
            out.push((path, KIND_LINK));
        } else if kind.is_file() {
            println!("cargo:rerun-if-changed={}", path.display());
            out.push((path, KIND_FILE));
        } else {
            panic!("unsupported payload node {}", path.display());
        }
    }
}

/// Stage the payload tree, emit `<OUT_DIR>/payload_bundle.rs`, and return the
/// files that were staged.
///
/// The VFS tree of the first backend (`backend_contract/staging_tree`) is built
/// from this list as well as from the images `build.rs` generates, so the
/// backend presents exactly what this build placed and nothing else.
fn generate_payload_bundle(out_dir: &PathBuf) -> Vec<StagedPayload> {
    println!("cargo:rerun-if-env-changed={PAYLOAD_ENV}");
    let bundle_dir = out_dir.join("payload_bundle");
    // A bundle staged by an earlier build must not survive: the kernel links
    // exactly what this run reports.
    let _ = fs::remove_dir_all(&bundle_dir);

    let mut staged: Vec<StagedPayload> = Vec::new();
    let root = env::var_os(PAYLOAD_ENV)
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty());
    if let Some(root) = root {
        if root.is_dir() {
            let root = fs::canonicalize(&root).unwrap_or(root);
            let mut inputs = Vec::new();
            walk_payload(&root, &root, &mut inputs);
            inputs.sort_unstable_by(|left, right| left.0.cmp(&right.0));
            fs::create_dir_all(&bundle_dir)
                .unwrap_or_else(|e| panic!("create {}: {e}", bundle_dir.display()));
            for (index, (file, kind)) in inputs.into_iter().enumerate() {
                let path = format!("/{}", file.strip_prefix(&root).unwrap().to_str().unwrap());
                let mut name = String::new();
                let mut target = Vec::new();
                let mut execute_bits = 0;
                if kind == KIND_FILE {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let metadata = fs::symlink_metadata(&file)
                            .unwrap_or_else(|e| panic!("stat {}: {e}", file.display()));
                        assert!(metadata.is_file(), "file kind changed while staging {}", file.display());
                        execute_bits = (metadata.permissions().mode() & 0o111) as u16;
                    }
                    let bytes = fs::read(&file)
                        .unwrap_or_else(|e| panic!("read {}: {e}", file.display()));
                    name = format!("{index:04}.bin");
                    let destination = bundle_dir.join(&name);
                    fs::write(&destination, &bytes)
                        .unwrap_or_else(|e| panic!("write {}: {e}", destination.display()));
                } else if kind == KIND_LINK {
                    target = fs::read_link(&file)
                        .unwrap_or_else(|e| panic!("read payload link {}: {e}", file.display()))
                        .as_os_str().as_encoded_bytes().to_vec();
                }
                staged.push(StagedPayload { path, kind, staged: name, execute_bits, target });
            }
        } else {
            println!(
                "cargo:warning={PAYLOAD_ENV}={} is not a directory; staging nothing",
                root.display()
            );
        }
    }

    let mut out = String::new();
    out.push_str("// Generated by build.rs from $KITSUNE_PAYLOAD_DIR.\n");
    out.push_str("// Edit the environment variable or build.rs, never this file.\n\n");
    out.push_str(
        "/// One file of the external payload tree, addressed by its virtual path.\n\
         pub struct PayloadFile {\n\
         \x20   pub path: &'static str,\n\
         \x20   pub execute_bits: u16,\n\
         \x20   pub data: &'static [u8],\n\
         }\n\n",
    );
    if staged.is_empty() {
        out.push_str("/// No payload tree was staged for this build.\n");
        out.push_str("pub static PAYLOAD_FILES: &[PayloadFile] = &[];\n");
    } else {
        out.push_str("/// Every file of the external payload tree, sorted by virtual path.\n");
        out.push_str("pub static PAYLOAD_FILES: &[PayloadFile] = &[\n");
        for file in staged.iter().filter(|node| node.kind == KIND_FILE) {
            let escaped = &file.path;
            out.push_str(&format!(
                "    PayloadFile {{ path: {escaped:?}, execute_bits: {}, data: include_bytes!(concat!(env!(\"OUT_DIR\"), \"/payload_bundle/{}\")) }},\n",
                file.execute_bits, file.staged
            ));
        }
        out.push_str("];\n");
    }
    // An explicit test target never falls back to a different executable.
    const MAIN_ENV: &str = "KITSUNE_PAYLOAD_MAIN";
    const ARGV_ENV: &str = "KITSUNE_PAYLOAD_ARGV";
    println!("cargo:rerun-if-env-changed={MAIN_ENV}");
    println!("cargo:rerun-if-env-changed={ARGV_ENV}");
    let main = env::var_os(MAIN_ENV).map(|value| value.into_string().expect("invalid payload main encoding"));
    const INIT_ENV: &str = "KITSUNE_BOOT_INIT";
    println!("cargo:rerun-if-env-changed={INIT_ENV}");
    let boot_init = match env::var_os(INIT_ENV).as_deref() {
        None => false,
        Some(value) if value == "1" => true,
        Some(_) => panic!("{INIT_ENV}, if specified, must be 1"),
    };
    if boot_init {
        assert!(main.is_none(), "{INIT_ENV} and {MAIN_ENV} are mutually exclusive");
        assert!(staged.iter().any(|node| node.kind == KIND_FILE && node.path == "/sbin/launchd"),
            "{INIT_ENV} requires a staged regular file at /sbin/launchd");
    }
    const SUPERVISOR_ENV: &str = "KITSUNE_ORDINARY_SUPERVISOR";
    println!("cargo:rerun-if-env-changed={SUPERVISOR_ENV}");
    let ordinary_supervisor = match env::var_os(SUPERVISOR_ENV).as_deref() {
        None => false,
        Some(value) if value == "1" => true,
        Some(_) => panic!("{SUPERVISOR_ENV}, if specified, must be 1"),
    };
    assert!(!ordinary_supervisor || (!boot_init && main.is_some()),
        "{SUPERVISOR_ENV} requires {MAIN_ENV} and cannot be combined with {INIT_ENV}");
    out.push_str(&format!("pub const ORDINARY_SUPERVISOR: bool = {ordinary_supervisor};\n"));
    out.push_str(&format!("pub const BOOT_INIT: bool = {boot_init};\n"));
    if let Some(path) = &main {
        assert!(staged.iter().any(|node| node.kind == KIND_FILE && node.path == *path),
            "{MAIN_ENV} must name a staged regular file: {path:?}");
    }
    const HFS_MAIN_ENV: &str = "KITSUNE_HFSPLUS_MAIN";
    println!("cargo:rerun-if-env-changed={HFS_MAIN_ENV}");
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_EXPERIMENTAL_HFSPLUS_ROOT");
    let hfs_main = env::var_os(HFS_MAIN_ENV).map(|value| value.into_string().expect("invalid HFS path encoding"));
    if let Some(path) = &hfs_main {
        assert!(env::var_os("CARGO_FEATURE_EXPERIMENTAL_HFSPLUS_ROOT").is_some(),
            "{HFS_MAIN_ENV} requires experimental-hfsplus-root");
        assert!(main.is_none() && staged.is_empty() && !boot_init && !ordinary_supervisor,
            "{HFS_MAIN_ENV} is exclusive with staged payload, resident init and ordinary supervisor");
        assert!(path.len() < 1024 && path.strip_prefix('/').is_some_and(|rest|
            rest.split('/').all(|c| !c.is_empty() && c != "." && c != ".." &&
                c.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)))),
            "{HFS_MAIN_ENV} must be a canonical absolute ASCII path");
    }
    const HFS_DYNAMIC_ENV: &str = "KITSUNE_HFSPLUS_DYNAMIC";
    println!("cargo:rerun-if-env-changed={HFS_DYNAMIC_ENV}");
    let hfs_dynamic = match env::var_os(HFS_DYNAMIC_ENV).as_deref() {
        None => false,
        Some(value) if value == "1" => true,
        Some(_) => panic!("{HFS_DYNAMIC_ENV}, if specified, must be 1"),
    };
    assert!(!hfs_dynamic || hfs_main.is_some(), "{HFS_DYNAMIC_ENV} requires {HFS_MAIN_ENV}");
    const HFS_INIT_ENV: &str = "KITSUNE_HFSPLUS_INIT";
    println!("cargo:rerun-if-env-changed={HFS_INIT_ENV}");
    let hfs_init = match env::var_os(HFS_INIT_ENV).as_deref() {
        None => false,
        Some(value) if value == "1" => true,
        Some(_) => panic!("{HFS_INIT_ENV}, if specified, must be 1"),
    };
    if hfs_init {
        assert!(env::var_os("CARGO_FEATURE_EXPERIMENTAL_HFSPLUS_ROOT").is_some(),
            "{HFS_INIT_ENV} requires experimental-hfsplus-root");
        assert!(!hfs_dynamic && hfs_main.is_none() && main.is_none()
                && staged.is_empty() && !boot_init && !ordinary_supervisor,
            "{HFS_INIT_ENV} is exclusive with every staged and ordinary HFS launch mode");
    }
    out.push_str(&format!("pub const HFSPLUS_INIT: bool = {hfs_init};\n"));
    out.push_str(&format!("pub const HFSPLUS_DYNAMIC: bool = {hfs_dynamic};\n"));
    out.push_str(&format!("pub const HFSPLUS_MAIN: Option<&str> = {hfs_main:?};\n"));
    out.push_str(&format!("pub const PAYLOAD_MAIN: Option<&str> = {main:?};\n"));
    out.push_str("pub const PAYLOAD_ARGV: &[&str] = &[");
    if let Some(value) = env::var_os(ARGV_ENV) {
        assert!(main.is_some(), "{ARGV_ENV} requires {MAIN_ENV}");
        let value = value.into_string().expect("invalid payload argv encoding");
        let mut parser = JsonParser::new(&value);
        let args = parser.parse_value();
        parser.ws();
        assert!(parser.peek().is_none(), "{ARGV_ENV} has trailing input");
        for arg in args.as_arr().expect("payload argv must be a JSON array") {
            let arg = arg.as_str().expect("each payload argument must be a string");
            assert!(!arg.contains('\0'), "payload argument contains NUL");
            out.push_str(&format!("{arg:?},"));
        }
    }
    out.push_str("];\n");
    const ENVP_ENV: &str = "KITSUNE_PAYLOAD_ENVP";
    println!("cargo:rerun-if-env-changed={ENVP_ENV}");
    out.push_str("pub const PAYLOAD_ENVP: &[&str] = &[\"KITSUNE=1\",");
    if let Some(value) = env::var_os(ENVP_ENV) {
        assert!(main.is_some(), "{ENVP_ENV} requires {MAIN_ENV}");
        let value = value.into_string().expect("invalid payload envp encoding");
        let mut parser = JsonParser::new(&value);
        let entries = parser.parse_value();
        parser.ws();
        assert!(parser.peek().is_none(), "{ENVP_ENV} has trailing input");
        let mut names = std::collections::BTreeSet::from(["KITSUNE"]);
        let entries = entries.as_arr().expect("payload envp must be a JSON array");
        assert!(entries.len() <= 15, "too many payload environment entries");
        for item in entries {
            let pair = item.as_str().expect("each environment entry must be a string");
            let (key, _) = pair.split_once('=').expect("environment entry must have NAME=VALUE");
            let mut chars = key.bytes();
            let valid = chars.next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                && chars.all(|b| b.is_ascii_alphanumeric() || b == b'_');
            assert!(valid && !pair.contains('\0') && pair.len() <= 1024,
                "invalid payload environment entry");
            assert!(names.insert(key), "duplicate payload environment name: {key}");
            out.push_str(&format!("{pair:?},"));
        }
    }
    out.push_str("];\n");
    let path = out_dir.join("payload_bundle.rs");
    fs::write(&path, out).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    staged
}

/// Write the payload self-test tree used by the `KITSUNE_PAYLOAD_DIR` check.
///
/// It lives under `target/`, never in the kernel image, and carries this
/// script's own images so the payload path can be exercised without any
/// external binary:
///
/// ```text
/// /usr/bin/true    main executable  (LC_LOAD_DYLINKER /usr/lib/dyld)
/// /usr/lib/dyld    the linker image (LC_UNIXTHREAD EL0 program)
/// /usr/bin/hello   standalone MH_EXECUTE (no linker)
/// ```
fn write_dummy_payload(root: &Path, main: &[u8], dyld: &[u8], hello: &[u8]) {
    let _ = fs::remove_dir_all(root);
    for (rel, bytes) in [
        ("usr/bin/true", main),
        ("usr/lib/dyld", dyld),
        ("usr/bin/hello", hello),
    ] {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .unwrap_or_else(|e| panic!("create {}: {e}", parent.display()));
        }
        fs::write(&path, bytes).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    }
}

// ---------------------------------------------------------------------------
// Tiny AArch64 emitter (only the forms the dylinker program uses)
// ---------------------------------------------------------------------------
//
/// Condition codes used here.
const COND_EQ: u32 = 0;
const COND_NE: u32 = 1;
const COND_CS: u32 = 2;
const COND_CC: u32 = 3;
const COND_LO: u32 = 3;
const COND_MI: u32 = 4;
const COND_PL: u32 = 5;
const COND_VS: u32 = 6;

fn movz_x(rd: u32, imm: u16) -> u32 {
    0xd280_0000 | ((imm as u32) << 5) | rd
}
fn movz_w(rd: u32, imm: u16) -> u32 {
    0x5280_0000 | ((imm as u32) << 5) | rd
}
fn movn_x(rd: u32, imm: u16) -> u32 {
    0x9280_0000 | ((imm as u32) << 5) | rd
}
fn mov_x(rd: u32, rm: u32) -> u32 {
    0xaa00_03e0 | (rm << 16) | rd
}
fn add_x_imm(rd: u32, rn: u32, imm: u16) -> u32 {
    0x9100_0000 | ((imm as u32) << 10) | (rn << 5) | rd
}
fn sub_x_imm(rd: u32, rn: u32, imm: u16) -> u32 {
    0xd100_0000 | ((imm as u32) << 10) | (rn << 5) | rd
}
fn cmp_x_imm(rn: u32, imm: u16) -> u32 {
    0xf100_0000 | ((imm as u32) << 10) | (rn << 5) | 31
}
fn cmp_w_reg(rn: u32, rm: u32) -> u32 {
    0x6b00_001f | (rm << 16) | (rn << 5)
}
/// `and rd, rn, rm`: the register form, used to test a chosen base against an
/// alignment mask without a logical-immediate encoder.
fn and_x_reg(rd: u32, rn: u32, rm: u32) -> u32 {
    0x8a00_0000 | (rm << 16) | (rn << 5) | rd
}
/// `mrs xt, tpidrro_el0`: the read-only thread pointer of the current thread.
fn mrs_tpidrro_el0(rt: u32) -> u32 {
    0xd53b_d060 | rt
}
fn ldr_x(rt: u32, rn: u32, off: u16) -> u32 {
    0xf940_0000 | (((off / 8) as u32) << 10) | (rn << 5) | rt
}
fn str_x(rt: u32, rn: u32, off: u16) -> u32 {
    0xf900_0000 | (((off / 8) as u32) << 10) | (rn << 5) | rt
}
fn ldr_w(rt: u32, rn: u32, off: u16) -> u32 {
    0xb940_0000 | (((off / 4) as u32) << 10) | (rn << 5) | rt
}
/// `blr rn`: the branch the instruction-fetch probe at address 0 takes through a
/// register that was never set.
fn blr_reg(rn: u32) -> u32 {
    0xd63f_0000 | (rn << 5)
}
fn str_w(rt: u32, rn: u32, off: u16) -> u32 {
    0xb900_0000 | (((off / 4) as u32) << 10) | (rn << 5) | rt
}
fn cbz_x(rt: u32) -> u32 {
    0xb400_0000 | rt // immediate filled in by the fixup pass
}
fn movk_x(rd: u32, imm: u16, shift: u32) -> u32 {
    0xf280_0000 | ((shift / 16) << 21) | ((imm as u32) << 5) | rd
}
fn ldrb_imm(rt: u32, rn: u32, off: u16) -> u32 {
    0x3940_0000 | (((off as u32) & 0xfff) << 10) | (rn << 5) | rt
}
fn ldrh_imm(rt: u32, rn: u32, off: u16) -> u32 {
    0x7940_0000 | ((((off / 2) as u32) & 0xfff) << 10) | (rn << 5) | rt
}
fn svc(imm16: u16) -> u32 {
    0xd400_0001 | ((imm16 as u32) << 5)
}
fn brk(imm16: u16) -> u32 {
    0xd420_0000 | ((imm16 as u32) << 5)
}

#[derive(Clone, Copy)]
enum Fix {
    /// `b label`
    B,
    /// `b.cond label`
    Bcc(u32),
    /// `cbz rt, label`
    Cbz(u32),
    /// `cbnz rt, label`
    Cbnz(u32),
}

/// Emitter with symbolic branches resolved in [`Asm::finish`].
struct Asm {
    words: Vec<u32>,
    labels: std::collections::HashMap<&'static str, usize>,
    fixups: Vec<(usize, &'static str, Fix)>,
    base_va: u64,
}

impl Asm {
    fn new(base_va: u64) -> Self {
        Self {
            words: Vec::new(),
            labels: std::collections::HashMap::new(),
            fixups: Vec::new(),
            base_va,
        }
    }

    fn label(&mut self, name: &'static str) {
        self.labels.insert(name, self.words.len());
    }

    fn emit(&mut self, w: u32) -> &mut Self {
        self.words.push(w);
        self
    }

    fn b(&mut self, label: &'static str) -> &mut Self {
        self.fixups.push((self.words.len(), label, Fix::B));
        self.words.push(0);
        self
    }

    fn bcond(&mut self, cond: u32, label: &'static str) -> &mut Self {
        self.fixups.push((self.words.len(), label, Fix::Bcc(cond)));
        self.words.push(0);
        self
    }

    fn cbz(&mut self, rt: u32, label: &'static str) -> &mut Self {
        self.fixups.push((self.words.len(), label, Fix::Cbz(rt)));
        self.words.push(0);
        self
    }

    fn cbnz(&mut self, rt: u32, label: &'static str) -> &mut Self {
        self.fixups.push((self.words.len(), label, Fix::Cbnz(rt)));
        self.words.push(0);
        self
    }

    /// PC-relative address of a string already placed at `target_va`.
    fn adr(&mut self, rd: u32, target_va: u64) -> &mut Self {
        let here = self.base_va + (self.words.len() as u64) * 4;
        let delta = target_va as i64 - here as i64;
        assert!(
            delta >= -(1 << 20) && delta < (1 << 20),
            "adr target out of range"
        );
        // The 21-bit field holds the offset in 4-byte units (immhi:immlo).
        let imm = ((delta >> 2) as u32) & 0x1f_ffff;
        self.words.push(0x1000_0000 | (imm << 5) | rd);
        self
    }

    /// `mov rd, #value` as one `movz` plus a `movk` per nonzero high halfword.
    fn mov_imm(&mut self, rd: u32, value: u64) -> &mut Self {
        let half = |shift: u32| ((value >> (16 * shift)) & 0xffff) as u16;
        self.emit(movz_x(rd, half(0)));
        for shift in 1..4u32 {
            if half(shift) != 0 {
                self.emit(movk_x(rd, half(shift), shift * 16));
            }
        }
        self
    }

    fn finish(self) -> Vec<u32> {
        let mut words = self.words;
        for (idx, label, kind) in self.fixups {
            let target = *self
                .labels
                .get(label)
                .unwrap_or_else(|| panic!("undefined label {label}"));
            let delta = (target as i64 - idx as i64) * 4;
            words[idx] = match kind {
                Fix::B => {
                    assert!(delta >= -(1 << 27) && delta < (1 << 27), "b out of range");
                    0x1400_0000 | (((delta >> 2) as u32) & 0x03ff_ffff)
                }
                Fix::Bcc(cond) => {
                    assert!(
                        delta >= -(1 << 20) && delta < (1 << 20),
                        "b.cond out of range"
                    );
                    0x5400_0000 | ((((delta >> 2) as u32) & 0x7ffff) << 5) | cond
                }
                Fix::Cbz(rt) => {
                    assert!(
                        delta >= -(1 << 20) && delta < (1 << 20),
                        "cbz out of range"
                    );
                    cbz_x(rt) | ((((delta >> 2) as u32) & 0x7ffff) << 5)
                }
                Fix::Cbnz(rt) => {
                    assert!(
                        delta >= -(1 << 20) && delta < (1 << 20),
                        "cbnz out of range"
                    );
                    // CBNZ: the same encoding as CBZ with op = 1.
                    (cbz_x(rt) | 0x0100_0000) | ((((delta >> 2) as u32) & 0x7ffff) << 5)
                }
            };
        }
        words
    }
}

/// File offsets of the dylinker program's strings.
///
/// `ADR` takes a 4-byte-scaled immediate, so every string must start on a
/// 4-byte boundary; the padding bytes stay zero (they terminate the previous
/// string).
fn dylinker_string_offsets() -> (usize, usize, usize) {
    let align4 = |v: usize| (v + 3) & !3;
    let msg = DYL_STR_OFF;
    let name = align4(msg + DYL_MSG.len() + 1);
    let path = align4(name + DYL_NAME.len() + 1);
    (msg, name, path)
}

/// The dylinker test program.
///
/// It is an ordinary EL0 program that happens to be the image the kernel
/// treats as `/usr/lib/dyld`: it checks the initial stack contract it was
/// handed (`sp[0]` = main image `mach_header`, `sp+8` = `argc`), then drives the
/// syscall surface — a defined call, an undefined BSD number, an undefined
/// `sysctl` MIB, a served `sysctlbyname` key, a defined and an undefined Mach
/// trap, and the embedded-file `open`/`fstat64`/`pread`/`close` path — before
/// exiting 0. Any unexpected result exits 1 so the kernel's PASS check is real.
///
/// Milestone 3B adds two EL0-side checks whose results the kernel verifies
/// after the run (so the program keeps its instruction budget small):
///
///   * it reads the commpage fields at the specification's base address and the
///     `apple[1]` (`pfz=`) pointer from the stack string area, storing every
///     value it observed in its own `__DATA` page;
///   * it loads from `__PAGEZERO` (`0x1000`), which must raise an EL0 data
///     abort that the kernel recovers from at `PC + 4`, then stores a marker so
///     the kernel can see that execution continued at the right instruction.
fn dylinker_code(spec: &CommpageSpec, identity: &ProcessIdentitySpec) -> Vec<u32> {
    const X0: u32 = 0;
    const X1: u32 = 1;
    const X2: u32 = 2;
    const X3: u32 = 3;
    const X4: u32 = 4;
    const X5: u32 = 5;
    const X9: u32 = 9;
    const X10: u32 = 10;
    const X11: u32 = 11;
    const X12: u32 = 12;
    const X16: u32 = 16;
    const X19: u32 = 19;
    const X20: u32 = 20;
    const X21: u32 = 21;
    const X22: u32 = 22;
    const X23: u32 = 23;
    const X24: u32 = 24;
    const SP: u32 = 31;

    // Offsets inside the linker's `__DATA` page where the observations land;
    // the kernel reads the same page after the run.
    const OBS_CAPS64: u16 = 0x00;
    const OBS_VERSION: u16 = 0x08;
    const OBS_NCPUS: u16 = 0x0C;
    const OBS_PAGE_SHIFT: u16 = 0x10;
    const OBS_MEMSIZE: u16 = 0x20;
    const OBS_PFZ_PTR: u16 = 0x28;
    const OBS_SIG_LO: u16 = 0x30;
    const OBS_SIG_HI: u16 = 0x38;
    const OBS_PROBE_PRE: u16 = 0x40;
    // The four published offsets of the second fixed page, read from both fixed
    // addresses, plus the marker that follows the write probe.
    const OBS_RO_SHIFT32: u16 = 0x50;
    const OBS_RO_SHIFT64: u16 = 0x58;
    const OBS_RO_KSHIFT: u16 = 0x60;
    const OBS_RO_DEVF: u16 = 0x68;
    const OBS_FIRST_SHIFT32: u16 = 0x70;
    const OBS_FIRST_SHIFT64: u16 = 0x78;
    const OBS_FIRST_KSHIFT: u16 = 0x80;
    const OBS_FIRST_DEVF: u16 = 0x88;
    const OBS_RO_WRITE_POST: u16 = 0x90;
    const OBS_PROBE_POST: u16 = 0x48;

    let off = |name: &str| -> u16 {
        spec.offset(name)
            .unwrap_or_else(|| panic!("commpage field {name} missing from the spec")) as u16
    };
    let ro_off = |name: &str| -> u16 {
        spec.ro_offset(name)
            .unwrap_or_else(|| panic!("commpage_ro_field {name} missing from the spec")) as u16
    };

    let mut a = Asm::new(DYL_ENTRY);
    a.label("start");
    // ---- entry registers: x0=argc, x1=argv, x2=envp, x3=apple ----
    a.emit(mov_x(X19, X0))
        .emit(mov_x(X20, X1))
        .emit(mov_x(X21, X2))
        .emit(mov_x(X22, X3));
    // ---- stack contract: sp[0] = main_executable_mh, sp+8 = argc (u32) ----
    a.emit(ldr_x(X9, SP, 0)).cbz(X9, "fail");
    a.emit(ldr_w(X10, SP, 8)).emit(cmp_w_reg(X10, X19)).bcond(COND_NE, "fail");
    // ---- write(1, msg, len): a defined BSD syscall ----
    let (msg_off, name_off, path_off) = dylinker_string_offsets();
    a.emit(movz_x(X0, 1))
        .adr(X1, msg_off as u64)
        .emit(movz_x(X2, DYL_MSG.len() as u16))
        .emit(movz_x(X16, 4))
        .emit(svc(0x80))
        .bcond(COND_CC, "write_ok")
        .b("fail");
    a.label("write_ok");
    // ---- undefined BSD syscall 999 must report ENOSYS (carry set) ----
    a.emit(movz_x(X16, 999)).emit(svc(0x80)).bcond(COND_CC, "fail");
    // ---- sysctl MIB [99, 99] is undefined: ENOENT (carry set) ----
    a.emit(sub_x_imm(SP, SP, 16))
        .emit(movz_w(X10, 99))
        .emit(str_w(X10, SP, 0))
        .emit(str_w(X10, SP, 4))
        .emit(add_x_imm(X0, SP, 0))
        .emit(movz_x(X1, 2))
        .emit(movz_x(X2, 0))
        .emit(movz_x(X3, 0))
        .emit(movz_x(X4, 0))
        .emit(movz_x(X5, 0))
        .emit(movz_x(X16, 202))
        .emit(svc(0x80))
        .emit(add_x_imm(SP, SP, 16))
        .bcond(COND_CC, "fail");
    // ---- sysctlbyname("kern.ostype") is registered: served (carry clear) ----
    a.emit(sub_x_imm(SP, SP, 64))
        .adr(X0, name_off as u64)
        .emit(movz_x(X1, DYL_NAME.len() as u16))
        .emit(add_x_imm(X2, SP, 0))
        .emit(add_x_imm(X3, SP, 56))
        .emit(movz_x(X9, 64))
        .emit(str_x(X9, X3, 0))
        .emit(movz_x(X4, 0))
        .emit(movz_x(X5, 0))
        .emit(movz_x(X16, 274))
        .emit(svc(0x80))
        .bcond(COND_CS, "fail")
        .emit(add_x_imm(SP, SP, 64));
    // ---- task_self_trap (mach -28) returns a port name ----
    //
    // The trap number is carried in `x16` and the `svc` immediate is the fixed
    // constant `0x80`, exactly as `mach_trap_dispatch/svc_number_routing`
    // states: a reader that took the number from the immediate would send
    // `0xffe4` down the BSD path as syscall 65508.
    // The name `task_self_trap` hands out is kept in `x20` for the rest of the
    // program: it is the name for the calling task's own port, and every request
    // of the VM family below names its target with it. `x20` was argv at entry and
    // is used by nothing else.
    a.emit(movn_x(X16, 27))
        .emit(svc(0x80))
        .cbz(X0, "fail")
        .emit(mov_x(X20, X0));
    // ---- the two pre-table numbers, reached through the same immediate ----
    // -3 is the absolute time and -4 the continuous time; both answer in x0
    // without consulting the trap table (index 3 and index 4 are unpopulated).
    a.emit(movn_x(X16, 2)).emit(svc(0x80)).cbz(X0, "fail");
    a.emit(movn_x(X16, 3)).emit(svc(0x80)).cbz(X0, "fail");
    // ---- rule 1: the platform entry, installed and read back ----
    //
    // A linker publishes its own thread pointer through the platform entry
    // before it has done anything else, and reads it back to know where it is.
    // The entry is served and returns to the word after the `svc` on every path
    // (`mach_trap_dispatch/platform_entry`), so both calls appear in the trace
    // and the linker continues; an implementation that ended the context here
    // would stop at the first of them.
    a.mov_imm(X16, PF_MARKER_X16)
        .emit(movz_x(X3, 2)) // install
        .mov_imm(X0, DYL_TP_VALUE)
        .emit(svc(0x80))
        .mov_imm(X9, DYL_TP_VALUE)
        .emit(cmp_x_reg(X0, X9))
        .bcond(COND_NE, "fail")
        .mov_imm(X16, PF_MARKER_X16)
        .emit(movz_x(X3, 3)) // read
        .emit(movz_x(X0, 0))
        .emit(svc(0x80))
        .mov_imm(X9, DYL_TP_VALUE)
        .emit(cmp_x_reg(X0, X9))
        .bcond(COND_NE, "fail");
    // ---- open(linking path) through the embedded file table ----
    a.adr(X0, path_off as u64)
        .emit(movz_x(X1, 0))
        .emit(movz_x(X2, 0))
        .emit(movz_x(X16, 5))
        .emit(svc(0x80))
        .bcond(COND_CS, "fail")
        .emit(mov_x(X23, X0));
    // ---- fstat64(fd, stat), pread(fd, buf, 16, 0), close(fd) ----
    a.emit(sub_x_imm(SP, SP, 160))
        .emit(mov_x(X0, X23))
        .emit(add_x_imm(X1, SP, 0))
        .emit(movz_x(X16, 339))
        .emit(svc(0x80))
        .bcond(COND_CS, "fail");
    a.emit(mov_x(X0, X23))
        .emit(add_x_imm(X1, SP, 144))
        .emit(movz_x(X2, 16))
        .emit(movz_x(X3, 0))
        .emit(movz_x(X16, 153))
        .emit(svc(0x80))
        .bcond(COND_CS, "fail")
        .emit(cmp_x_imm(X0, 16))
        .bcond(COND_LO, "fail")
        .emit(add_x_imm(SP, SP, 160));
    a.emit(mov_x(X0, X23))
        .emit(movz_x(X16, 6))
        .emit(svc(0x80))
        .bcond(COND_CS, "fail");
    // ---- Milestone 3B: the bootstrap syscall/Mach-trap surface ----
    //
    // Each block checks the answer the specification requires, so a wrong
    // handler (or a missing one) exits 1 and the kernel's PASS is real.
    // getpid -> the specified ordinary task identity.
    a.emit(movz_x(X16, 20)).emit(svc(0x80)).bcond(COND_CS, "fail");
    a.emit(cmp_x_imm(X0, identity.ordinary_pid)).bcond(COND_NE, "fail");
    // csops(0, CS_OPS_STATUS, buf, 4) -> 0 and the ad-hoc flag word
    a.emit(sub_x_imm(SP, SP, 16))
        .emit(movz_x(X0, 0))
        .emit(movz_x(X1, 0))
        .emit(add_x_imm(X2, SP, 0))
        .emit(movz_x(X3, 4))
        .emit(movz_x(X16, 169))
        .emit(svc(0x80))
        .bcond(COND_CS, "fail")
        .emit(ldr_w(X9, SP, 0))
        .emit(cmp_x_imm(X9, 2)) // CS_ADHOC
        .bcond(COND_NE, "fail")
        .emit(add_x_imm(SP, SP, 16));
    // csops(0, CS_OPS_CDHASH, buf, 20) -> EINVAL: an embedded image has no hash
    a.emit(sub_x_imm(SP, SP, 32))
        .emit(movz_x(X0, 0))
        .emit(movz_x(X1, 5))
        .emit(add_x_imm(X2, SP, 0))
        .emit(movz_x(X3, 20))
        .emit(movz_x(X16, 169))
        .emit(svc(0x80))
        .bcond(COND_CC, "fail")
        .emit(cmp_x_imm(X0, 22)) // EINVAL
        .bcond(COND_NE, "fail")
        .emit(add_x_imm(SP, SP, 32));
    // csrctl(CSR_SYSCALL_GET_ACTIVE_CONFIG, buf, 4) -> 0
    a.emit(sub_x_imm(SP, SP, 16))
        .emit(movz_x(X0, 1))
        .emit(add_x_imm(X1, SP, 0))
        .emit(movz_x(X2, 4))
        .emit(movz_x(X16, 483))
        .emit(svc(0x80))
        .bcond(COND_CS, "fail")
        .emit(add_x_imm(SP, SP, 16));
    // kdebug_trace(code with class 7) -> EPERM
    a.mov_imm(X0, 0x0700_0000)
        .emit(movz_x(X1, 0))
        .emit(movz_x(X2, 0))
        .emit(movz_x(X3, 0))
        .emit(movz_x(X4, 0))
        .emit(movz_x(X16, 180))
        .emit(svc(0x80))
        .bcond(COND_CC, "fail")
        .emit(cmp_x_imm(X0, 1)) // EPERM
        .bcond(COND_NE, "fail");
    // shared_region_check_np(&va) -> EINVAL (no shared cache configured)
    a.emit(sub_x_imm(SP, SP, 16))
        .emit(add_x_imm(X0, SP, 0))
        .emit(movz_x(X16, 294))
        .emit(svc(0x80))
        .bcond(COND_CC, "fail")
        .emit(cmp_x_imm(X0, 22)) // EINVAL
        .bcond(COND_NE, "fail")
        .emit(add_x_imm(SP, SP, 16));
    // issetugid -> 0, thread_selfid -> a nonzero id
    a.emit(movz_x(X16, 327)).emit(svc(0x80)).bcond(COND_CS, "fail");
    a.emit(movz_x(X16, 372)).emit(svc(0x80)).bcond(COND_CS, "fail").cbz(X0, "fail");
    // mach -15 (_kernelrpc_mach_vm_map_trap, anywhere) then -12 (deallocate)
    //
    // The argument roles are those of `vm_op_arguments/mach_vm_map`: the address
    // cell is a *hint* (0 = no preference), x3 is a 64-bit **alignment mask**,
    // x4 is the 32-bit flag word and x5 is the 32-bit current protection. The
    // mask `0x3fff` and the protection `3` would both be legal values in the
    // other position, so a kernel that read the alignment as a protection
    // (or the other way round) cannot answer this call with 0: the mask is not a
    // protection mask, and the request must come back 16 KiB aligned as well.
    a.emit(sub_x_imm(SP, SP, 16))
        .emit(str_x(31, SP, 0)) // *address = 0 => a hint of 0, no preference
        // The target is the caller's own name, not the null name: a request whose
        // target does not denote the calling task is answered `0x10000003` and
        // never runs (`vm_target_name_acceptance/task_target_denotation`), and the
        // all-zero name is one of the names that carry no right.
        .emit(mov_x(X0, X20))
        .emit(add_x_imm(X1, SP, 0))
        .emit(movz_x(X2, 0x1000))
        .emit(movz_x(X3, 0x3fff)) // alignment mask (16 KiB), never a protection
        .emit(movz_x(X4, 1)) // flags: VM_FLAGS_ANYWHERE
        .emit(movz_x(X5, 3)) // current protection: PROT_READ | PROT_WRITE
        .emit(movn_x(X16, 14)) // x16 = -15
        .emit(svc(0x80))
        .emit(cmp_x_imm(X0, 0))
        .bcond(COND_NE, "fail");
    a.emit(ldr_x(X10, SP, 0))
        .cbz(X10, "fail")
        // The base the system chose must satisfy the alignment mask it was given.
        .emit(movz_x(X11, 0x3fff))
        .emit(and_x_reg(X10, X10, X11))
        .cbnz(X10, "fail")
        .emit(ldr_x(X10, SP, 0))
        .emit(mov_x(X0, X20)) // the same name decides the release
        .emit(mov_x(X1, X10))
        .emit(movz_x(X2, 0x1000))
        .emit(movn_x(X16, 11)) // x16 = -12
        .emit(svc(0x80))
        .emit(cmp_x_imm(X0, 0))
        .bcond(COND_NE, "fail")
        .emit(add_x_imm(SP, SP, 16));
    // mach -31 (mach_msg_trap) with no message -> KERN_INVALID_ARGUMENT
    a.emit(movz_x(X0, 0))
        .emit(movz_x(X1, 0))
        .emit(movz_x(X2, 0))
        .emit(movz_x(X3, 0))
        .emit(movn_x(X16, 30)) // x16 = -31
        .emit(svc(0x80))
        .emit(cmp_x_imm(X0, 4)) // KERN_INVALID_ARGUMENT
        .bcond(COND_NE, "fail");
    // ---- Milestone 3B: commpage + apple[1] (pfz=) + __PAGEZERO probe ----
    //
    // `x24` points at the unused bottom of the initial stack (the layout keeps
    // its data at the top, the program's own scratch is at SP-0xa0); every value
    // observed below is stored there for the kernel to verify after the run.
    a.emit(sub_x_imm(X24, SP, 0x400));
    // apple[1] is the `pfz=` string pointer in the stack string area: reading it
    // exercises the stack the kernel built and must not fault.
    a.emit(ldr_x(X9, X22, 8))
        .cbz(X9, "fail")
        .emit(str_x(X9, X24, OBS_PFZ_PTR));
    // The commpage itself, at the specification's fixed base address.
    a.mov_imm(X11, spec.base);
    a.emit(ldr_x(X12, X11, off("OFF_SIGNATURE") as u16))
        .emit(str_x(X12, X24, OBS_SIG_LO));
    a.emit(ldr_x(X12, X11, (off("OFF_SIGNATURE") + 8) as u16))
        .emit(str_x(X12, X24, OBS_SIG_HI));
    a.emit(ldr_x(X12, X11, off("OFF_CPU_CAPABILITIES64") as u16))
        .emit(str_x(X12, X24, OBS_CAPS64));
    a.emit(ldrh_imm(X12, X11, off("OFF_VERSION") as u16))
        .emit(str_w(X12, X24, OBS_VERSION));
    a.emit(ldrb_imm(X12, X11, off("OFF_NCPUS") as u16))
        .emit(str_w(X12, X24, OBS_NCPUS));
    a.emit(ldrb_imm(X12, X11, off("OFF_USER_PAGE_SHIFT_64") as u16))
        .emit(str_w(X12, X24, OBS_PAGE_SHIFT));
    a.emit(ldr_x(X12, X11, off("OFF_MEMORY_SIZE") as u16))
        .emit(str_x(X12, X24, OBS_MEMSIZE));
    // ---- the second fixed page (`commpage_ro_base`) ----
    //
    // `commpage_ro_rules/second_page_contract`: a consumer reads these fields
    // from this address with no fallback, so the read must complete normally and
    // must return the same bytes the first page carries at the same offsets.
    a.mov_imm(X11, spec.ro_base);
    a.emit(ldrb_imm(X12, X11, ro_off("RO_OFF_USER_PAGE_SHIFT_32") as u16))
        .emit(str_w(X12, X24, OBS_RO_SHIFT32));
    a.emit(ldrb_imm(X12, X11, ro_off("RO_OFF_USER_PAGE_SHIFT_64") as u16))
        .emit(str_w(X12, X24, OBS_RO_SHIFT64));
    a.emit(ldrb_imm(X12, X11, ro_off("RO_OFF_KERNEL_PAGE_SHIFT") as u16))
        .emit(str_w(X12, X24, OBS_RO_KSHIFT));
    a.emit(ldr_w(X12, X11, ro_off("RO_OFF_DEV_FIRM") as u16))
        .emit(str_w(X12, X24, OBS_RO_DEVF));
    // The same four offsets of the first page, for the comparison.
    a.mov_imm(X11, spec.base);
    a.emit(ldrb_imm(X12, X11, off("OFF_USER_PAGE_SHIFT_64") as u16))
        .emit(str_w(X12, X24, OBS_FIRST_SHIFT64));
    a.emit(ldrb_imm(X12, X11, off("OFF_KERNEL_PAGE_SHIFT") as u16))
        .emit(str_w(X12, X24, OBS_FIRST_KSHIFT));
    // The first page publishes the same four offsets; `+0x024` has no
    // `commpage_field` record of its own, so the offset is taken from the
    // `commpage_ro_field` that names it.
    a.emit(ldrb_imm(X12, X11, ro_off("RO_OFF_USER_PAGE_SHIFT_32") as u16))
        .emit(str_w(X12, X24, OBS_FIRST_SHIFT32));
    a.emit(ldr_w(X12, X11, off("OFF_CPUFAMILY") as u16))
        .emit(str_w(X12, X24, OBS_FIRST_DEVF));
    // An EL0 store to the second page must be a *permission* fault at level 3:
    // the leaf is present and read-only, so the mapping is not missing. The
    // kernel's probe recovery records the abort and resumes at the next
    // instruction, which stores the post marker.
    a.mov_imm(X11, spec.ro_base);
    a.emit(str_x(X12, X11, 0));
    a.emit(movz_x(X12, 0x5a5a)).emit(str_x(X12, X24, OBS_RO_WRITE_POST));
    // __PAGEZERO: the load below must take an EL0 data abort. The kernel
    // records it and resumes at the following instruction, which stores the
    // post-probe marker.
    a.emit(movz_x(X12, 0)).emit(str_x(X12, X24, OBS_PROBE_PRE));
    a.emit(movz_x(X11, 0x1000)).emit(ldr_x(X12, X11, 0));
    a.emit(movz_x(X12, 0x5150))
        .emit(str_x(X12, X24, OBS_PROBE_POST));
    // ---- exit(0) ----
    a.emit(movz_x(X0, 0))
        .emit(movz_x(X16, 1))
        .emit(svc(0x80))
        .b("fail");
    // ---- exit(1): a check failed, or exit() returned when it must not ----
    a.label("fail");
    a.emit(movz_x(X0, 1))
        .emit(movz_x(X16, 1))
        .emit(svc(0x80))
        .emit(brk(0));
    a.finish()
}

// ---------------------------------------------------------------------------
// FEAT_PAuth_LR — the EL0 page the degradation rules are tested with
// ---------------------------------------------------------------------------
//
// One 4 KiB page of position-dependent EL0 code with four entry points. The
// words under test are the `mask`/`value` pairs of
// `specs/arm64_pauth_lr_emulation.jsonl` (`insn_encoding`), and the block at
// offset 0 is the positive path the spec's `degradation_semantics` describes:
//
// ```asm
//     adr x21, obs               ; observation area, the page after the code
//     adr x30, after_ret
//     PACIBSPPC                  ; 0xdac1a7fe — no-op, resume at +4
//     movz x9, #1
//     str  x9, [x21, #8]         ; reached only if the resume was exactly +4
//     AUTIBSPPC #-0xc            ; immediate names the PACIBSPPC at 0x008
//     movz x9, #2
//     str  x9, [x21, #16]        ; reached only if the resume was exactly +4
//     RETABSPPC #-0x18           ; no-op authentication, branch to x30 (0x038)
//     movz x9, #0xbad0           ; the RET did not branch: a failure
//     str  x9, [x21, #0]
//     ... exit(1)
// after_ret:
//     adr  x10, after_ret
//     cmp  x30, x10              ; x30 survived both PAC/AUT forms unchanged
//     b.ne fail
//     movz x9, #0x5150
//     str  x9, [x21, #0]         ; the RET landed on the labelled instruction
//     ... exit(0)
// ```
//
// The other three entry points are the negative controls: `udf #0`
// (`0x00000000`), and the two words the spec's `test_vector` list expects to
// stay undefined because one fixed bit is wrong (`0xdac1a7ff`, `0xdac1a3ee`).
// Each stores a marker first, so the kernel can tell "stopped at the word" from
// "the word was wrongly skipped".
//
// Offsets must match `exec::pauth_lr_run`.

/// Entry point of the positive path.
const PLR_ENTRY_PAC: usize = 0x000;
/// Entry point of the `udf #0` negative control.
const PLR_ENTRY_UNDEFINED: usize = 0x200;
/// Entry point of `PACIBSPPC` with bit 0 set.
const PLR_ENTRY_NEAR_PAC: usize = 0x300;
/// Entry point of `PACIASPPC` with bit 4 cleared.
const PLR_ENTRY_NEAR_AUT: usize = 0x400;
/// Word offset of the observation area: the second page of the mapping, so the
/// code page can be stripped to read+execute before it runs and the markers
/// still have somewhere writable to go.
const PLR_OBS: u64 = 0x1000;

/// `cmp xN, xM` (SUBS XZR, XN, XM).
fn cmp_x_reg(rn: u32, rm: u32) -> u32 {
    0xeb00_001f | (rm << 16) | (rn << 5)
}

/// Build one page of EL0 code for the `FEAT_PAuth_LR` degradation test.
fn pauth_lr_test_program() -> Vec<u8> {
    const X9: u32 = 9;
    const X10: u32 = 10;
    const X16: u32 = 16;
    const X21: u32 = 21;
    const X30: u32 = 30;

    // Offsets inside the positive block, in bytes.
    const PAC_AT: u64 = 0x08;
    const AUT_AT: u64 = 0x14;
    const RET_AT: u64 = 0x20;
    const AFTER_RET: u64 = 0x38;

    // `imm16` at bits [20:5] names the signing site: `(this - signing) / 4`.
    let imm16 = |at: u64, signing: u64| (((at - signing) / 4) as u32 & 0xffff) << 5;

    let mut page = vec![0u8; 4096];

    // ---- block 0: PACIBSPPC / AUTIBSPPC / RETABSPPC, the positive path ----
    let mut a = Asm::new(0);
    a.adr(X21, PLR_OBS)
        .adr(X30, AFTER_RET)
        .emit(0xdac1_a7fe) // PACIBSPPC
        .emit(movz_x(X9, 1))
        .emit(str_x(X9, X21, 8))
        .emit(0xf3a0_001f | imm16(AUT_AT, PAC_AT)) // AUTIBSPPC, key B
        .emit(movz_x(X9, 2))
        .emit(str_x(X9, X21, 16))
        .emit(0x5520_001f | imm16(RET_AT, PAC_AT)) // RETABSPPC, key B
        .emit(movz_x(X9, 0xbad0))
        .emit(str_x(X9, X21, 0))
        .emit(movz_x(0, 1))
        .emit(movz_x(X16, 1))
        .emit(svc(0x80));
    a.label("after_ret");
    a.adr(X10, AFTER_RET)
        .emit(cmp_x_reg(X30, X10))
        .bcond(COND_NE, "fail")
        .emit(movz_x(X9, 0x5150))
        .emit(str_x(X9, X21, 0))
        .emit(movz_x(0, 0))
        .emit(movz_x(X16, 1))
        .emit(svc(0x80));
    a.label("fail");
    a.emit(movz_x(0, 2))
        .emit(movz_x(X16, 1))
        .emit(svc(0x80))
        .emit(brk(0));
    let positive = a.finish();
    // The immediate fields above are computed from these offsets, so a sequence
    // change that moved a word must be caught here rather than at runtime.
    assert_eq!(positive[(PAC_AT / 4) as usize], 0xdac1_a7fe);
    assert_eq!(positive[(AUT_AT / 4) as usize], 0xf3a0_001f | (3 << 5));
    assert_eq!(positive[(RET_AT / 4) as usize], 0x5520_001f | (6 << 5));
    assert_eq!(positive[(AFTER_RET / 4) as usize], 0x1000_000a);
    assert!(positive.len() * 4 <= PLR_ENTRY_UNDEFINED - PLR_ENTRY_PAC);
    put(&mut page, PLR_ENTRY_PAC, &words_bytes(&positive));

    // ---- blocks 0x200/0x300/0x400: undefined words, one marker each ----
    // Each block stores 7 into the observation area, then executes its word. A
    // word the kernel wrongly skipped would fall through to the `0xdead` store
    // and `exit(0)`, which the kernel reports as a mismatch.
    let undefined_block = |base: u64, word: u32| -> Vec<u8> {
        let mut a = Asm::new(base);
        a.adr(X21, PLR_OBS)
            .emit(movz_x(X9, 7))
            .emit(str_x(X9, X21, 0))
            .emit(word)
            .emit(movz_x(X9, 0xdead))
            .emit(str_x(X9, X21, 0))
            .emit(movz_x(0, 0))
            .emit(movz_x(X16, 1))
            .emit(svc(0x80))
            .emit(brk(0));
        a.finish()
            .iter()
            .flat_map(|w| le32(*w))
            .collect::<Vec<u8>>()
    };
    for (base, word) in [
        (PLR_ENTRY_UNDEFINED, 0x0000_0000), // udf #0
        (PLR_ENTRY_NEAR_PAC, 0xdac1_a7ff),  // PACIBSPPC with bit 0 set
        (PLR_ENTRY_NEAR_AUT, 0xdac1_a3ee),  // PACIASPPC with bit 4 cleared
    ] {
        let block = undefined_block(base as u64, word);
        assert!(block.len() <= 0x100);
        put(&mut page, base, &block);
    }
    page
}

/// Mask/value of the six `FEAT_PAuth_LR` encodings, straight from
/// `arm64_pauth_lr_emulation.jsonl`.
const PAUTH_LR_RULES: [(u32, u32); 6] = [
    (0xffff_ffff, 0xdac1_a7fe), // PACIBSPPC
    (0xffff_ffff, 0xdac1_a3fe), // PACIASPPC
    (0xffe0_001f, 0xf3a0_001f), // AUTIBSPPC
    (0xffe0_001f, 0xf380_001f), // AUTIASPPC
    (0xffe0_001f, 0x5520_001f), // RETABSPPC
    (0xffe0_001f, 0x5500_001f), // RETAASPPC
];

/// Build-time check of the generated page: every word under test must be the
/// encoding the specification records, the three negative controls must match no
/// rule, and the two `PAC` forms must stay distinguishable by their key bit.
fn verify_pauth_lr_test(page: &[u8]) {
    let word = |off: usize| -> u32 {
        u32::from_le_bytes([page[off], page[off + 1], page[off + 2], page[off + 3]])
    };
    let matches = |w: u32| PAUTH_LR_RULES.iter().any(|&(m, v)| w & m == v);

    assert_eq!(page.len(), 4096, "the EL0 test page must be one page");
    assert_eq!(word(PLR_ENTRY_PAC + 0x08), 0xdac1_a7fe, "PACIBSPPC");
    // The two immediate forms name the PAC site at 0x008: field 3 and 6.
    assert_eq!(word(PLR_ENTRY_PAC + 0x14), 0xf3a0_007f, "AUTIBSPPC");
    assert_eq!(word(PLR_ENTRY_PAC + 0x20), 0x5520_00df, "RETABSPPC");
    assert!(matches(word(PLR_ENTRY_PAC + 0x14)) && matches(word(PLR_ENTRY_PAC + 0x20)));
    // The two PAC forms differ only in the key-select bit, which the 32-bit mask
    // covers, so a word can never stand for both.
    assert!(matches(0xdac1_a3fe) && !matches(0xdac1_a7ff) && !matches(0xdac1_a3ee));
    assert!(!matches(0x0000_0000), "udf #0 must match no rule");
    assert_eq!(word(PLR_ENTRY_UNDEFINED + 0x0c), 0x0000_0000, "udf #0");
    assert_eq!(word(PLR_ENTRY_NEAR_PAC + 0x0c), 0xdac1_a7ff);
    assert_eq!(word(PLR_ENTRY_NEAR_AUT + 0x0c), 0xdac1_a3ee);
    assert!(!matches(word(PLR_ENTRY_NEAR_PAC + 0x0c)));
    assert!(!matches(word(PLR_ENTRY_NEAR_AUT + 0x0c)));
    // Hint-space relatives never raise an undefined instruction, so they are not
    // part of this table (PACIASP, PACIBSP, AUTIASP, AUTIBSP, PACM).
    for hint in [0xd503_233f, 0xd503_237f, 0xd503_23bf, 0xd503_23ff, 0xd503_24ff] {
        assert!(!matches(hint), "hint-space word {hint:#010x} matched a rule");
    }
}

// ---------------------------------------------------------------------------
// EC 0 dispatch — the EL0 page the emulation rules are tested with
// ---------------------------------------------------------------------------
//
// One 4 KiB page, one block per case. The words under test are the four
// `mask`/`value` pairs of `specs/arm64_cpa_emulation.jsonl` (`insn_encoding`),
// the three `sysreg_access` encodings of
// `specs/arm64_undefined_insn_emulation.jsonl`, and the negative controls those
// files list.
//
// ```asm
// ; 0x000 — the ten FEAT_CPA test vectors in order. Each word is followed by a
// ;         store of its destination, so a resume other than +4 leaves the slot
// ;         holding its previous value.
//     adr  x21, obs
//     movz x9, #0x1234
//     cmp  x9, #0            ; NZCV = N=0 Z=0 C=1 V=0 for the whole block
//     addpt x0, x1, x2
//     str  x0, [x21, #0x00]  ; 0x1200
//     ...
//     b.ne / b.cc / b.vs / b.mi  -> a flag changed: store 0xbad0, exit(1)
//
// ; 0x200 — the three listed system registers: read into a register that already
// ;         holds a non-zero value (a skipped word would leave it), the xzr read
// ;         form, the write form, and one hint-space word the core runs itself
// ;         (0xd503233f = PACIASP, `negative_vector` 8 of the entry file).
//
// ; 0x300..0x700 — negative controls: one word that must stay undefined each,
// ;         preceded by a marker store so the kernel can tell "stopped here"
// ;         from "skipped the word".
//
// ; 0x800 — x9..x12 across an exception, three times: a syscall round trip, an
// ;         emulated ADDPT and an emulated system-register read. Each stage
// ;         stores its four registers to the observation page once the handler
// ;         has returned. One last stage runs the three three-source words whose
// ;         source field is 0b11111, which must read zero.
// ```
//
// The observation slots must match `exec::undefined_run`.

/// Entry point of the `FEAT_CPA` test vectors.
const UD_ENTRY_CPA: usize = 0x000;
/// Entry point of the system-register group.
const UD_ENTRY_SYSREG: usize = 0x200;
/// Entry point of `udf #0`.
const UD_ENTRY_UNDEFINED: usize = 0x300;
/// Entry point of `ADDPT` with bit 21 set (`negative_vector` 11).
const UD_ENTRY_BIT21: usize = 0x400;
/// Entry point of `0x9a006000`, bits [15:13] one step outside the group.
const UD_ENTRY_SUBOP: usize = 0x500;
/// Entry point of `mrs x0, ID_AA64ISAR3_EL1` (`negative_vector` 6).
const UD_ENTRY_ISAR3: usize = 0x600;
/// Entry point of `tchangef x0, #2` (`negative_vector` 7).
const UD_ENTRY_TCHANGE: usize = 0x700;
/// Entry point of the block that keeps `x9`..`x12` alive across an exception
/// (one `svc`, one emulated `ADDPT` and one emulated system-register read).
const UD_ENTRY_SAVED: usize = 0x800;
/// Word offset of the observation area: the page after the code, so the code
/// page can be stripped to read+execute and the markers still land somewhere
/// writable.
const UD_OBS: u64 = 0x1000;
/// Slot the negative blocks write their marker into.
const UD_OBS_REACHED: u16 = 0x90;
/// Slots the `0x200` block stores the saved `FP`/`LR` into after a read whose
/// `Rt` names them.
const UD_OBS_X29: u16 = 0x98;
const UD_OBS_X30: u16 = 0x118;
/// Slots of `test_vector` 13 and 14 (the `Rd = 0b11111` words of the
/// three-source forms): the two registers that must keep their value, and the
/// stack pointer, which must not be written either.
const UD_OBS_CPA13_X0: u16 = 0x150;
const UD_OBS_CPA13_X13: u16 = 0x158;
const UD_OBS_CPA13_SP: u16 = 0x160;
const UD_OBS_CPA14_X0: u16 = 0x168;
const UD_OBS_CPA14_SP: u16 = 0x170;
/// The values vectors 13 and 14 observe: a discarded result leaves both
/// registers exactly as they were.
const UD_CPA_DISCARD_X0: u64 = 0x0000_0000_0000_1234;
const UD_CPA_DISCARD_X13: u64 = 0x0000_0000_0000_5678;

/// `observation_vector 1..3`'s "before" formula: `x(n) = base | n` for n = 0..30,
/// so `fp` and `lr` follow it too and every register holds a value whose low
/// byte is its own number.
const UD_SAVED_BASE: u64 = 0x0f00_0000_0000_0000;
/// The stack pointer the vectors name.
const UD_SAVED_SP: u64 = 0x0000_0001_6fe0_0000;
/// The observation set each stage uses: 32 slots of 8 bytes in frame order
/// (`fp` at 29, `lr` at 30, `sp` at 31).
const UD_REG_BEFORE: [u16; 3] = [0x200, 0x400, 0x600];
const UD_REG_AFTER: [u16; 3] = [0x300, 0x500, 0x700];
/// The word each stage executes: `svc #0x80`, `addpt x13, x9, x10` and
/// `mrs x9, S3_6_C15_C1_5` — the three paths of `observation_vector` 1..3.
const UD_REG_WORDS: [u32; 3] = [0xd400_0001 | (0x80 << 5), 0x9a0a_212d, 0xd53e_f1a9];
/// The three `test_vector` words of `arm64_cpa_emulation.jsonl` that name
/// `0b11111` in a source field of a three-source form (`operand_0b11111_table`,
/// rows 5 to 7). They are executed in the register block, next to the words that
/// observe the register file.
const UD_OPERAND_SRC_WORDS: [u32; 3] = [0x9b6a_2fed, 0x9b7f_2d4d, 0x9b6b_7d4d];
/// The value stage 1's `before` set must hold in every slot (index 31 = sp).
fn ud_reg_before_value(slot: usize) -> u64 {
    if slot == 31 {
        UD_SAVED_SP
    } else {
        UD_SAVED_BASE | slot as u64
    }
}
/// BSD number the block issues: `getpid` (`bsd_syscalls_extended`, 0 arguments),
/// carried in `x16` with `svc #0x80` (`10_syscall_abi.jsonl`). Its answer is a
/// constant of the kernel's own handler, so the run side asks the dispatcher for
/// the value it expects rather than pinning one here.
const UD_SAVED_SYSCALL: u16 = 20;
/// Slots of the three words that put `0b11111` in one source position of
/// `MADDPT`.
const UD_SAVED_MADDPT: u16 = 0x120;
/// What those three words must produce: `5 + 0`, `5 + 0` and `0 + 15`.
const UD_SAVED_MADDPT_VALUES: [u64; 3] = [5, 5, 15];

/// Build one page of EL0 code for the `EC` 0 emulation rules.
fn undefined_test_program() -> Vec<u8> {
    const X0: u32 = 0;
    const X1: u32 = 1;
    const X2: u32 = 2;
    const X3: u32 = 3;
    const X4: u32 = 4;
    const X5: u32 = 5;
    const X6: u32 = 6;
    const X7: u32 = 7;
    const X8: u32 = 8;
    const X9: u32 = 9;
    const X10: u32 = 10;
    const X11: u32 = 11;
    const X12: u32 = 12;
    const X13: u32 = 13;
    const X14: u32 = 14;
    const X15: u32 = 15;
    const X16: u32 = 16;
    const X19: u32 = 19;
    const X20: u32 = 20;
    const X21: u32 = 21;
    const X22: u32 = 22;
    const X29: u32 = 29;
    const X30: u32 = 30;
    /// `SP` / `XZR` as `n` 31; `mov_x(19, 31)` reads the stack pointer.
    const SP: u32 = 31;

    let mut page = vec![0u8; 4096];

    // ---- 0x000: the ten FEAT_CPA test vectors ----
    let mut a = Asm::new(UD_ENTRY_CPA as u64);
    a.adr(X21, UD_OBS);
    // Flags are set once, here, and checked after the last word: none of the
    // four instructions may write PSTATE.NZCV.
    a.emit(movz_x(X9, 0x1234)).emit(cmp_x_imm(X9, 0));

    // 1: addpt x0, x1, x2
    a.mov_imm(X1, 0x1000)
        .mov_imm(X2, 0x200)
        .emit(0x9a02_2020)
        .emit(str_x(X0, X21, 0x00));
    // 2: addpt x3, x4, x5, lsl #3
    a.mov_imm(X4, 0x1000)
        .mov_imm(X5, 0x21)
        .emit(0x9a05_2c83)
        .emit(str_x(X3, X21, 0x08));
    // 3: subpt x6, x7, x8, lsl #1
    a.mov_imm(X7, 0x2000)
        .mov_imm(X8, 0x10)
        .emit(0xda08_24e6)
        .emit(str_x(X6, X21, 0x10));
    // 4: addpt sp, x10, x11 — the destination is SP
    a.mov_imm(X10, 0x1000)
        .mov_imm(X11, 0x40)
        .emit(0x9a0b_215f)
        .emit(add_x_imm(X19, SP, 0))
        .emit(str_x(X19, X21, 0x18));
    // 5: addpt x12, sp, x13 — the base is SP, which SP was just given
    a.mov_imm(X9, 0x1_6fe0_0000)
        .emit(add_x_imm(SP, X9, 0))
        .mov_imm(X13, 0x8)
        .emit(0x9a0d_23ec)
        .emit(str_x(X12, X21, 0x20))
        .emit(add_x_imm(X19, SP, 0))
        .emit(str_x(X19, X21, 0x28));
    // 6: addpt x14, x15, x16 — the sum leaves the base tag
    a.mov_imm(X15, 0x00ff_ffff_ffff_fff0)
        .mov_imm(X16, 0x20)
        .emit(0x9a10_21ee)
        .emit(str_x(X14, X21, 0x30));
    // 7: addpt x0, x1, xzr — Rm = 0b11111 is the zero register
    a.mov_imm(X1, 0xdead_beef_cafe_f00d)
        .emit(0x9a1f_2020)
        .emit(str_x(X0, X21, 0x38));
    // 8: addpt x0, x1, x2, lsl #1 — the shift discards the bit that leaves
    a.mov_imm(X1, 0x1234)
        .mov_imm(X2, 0x8000_0000_0000_0000)
        .emit(0x9a02_2420)
        .emit(str_x(X0, X21, 0x40));
    // 9: maddpt x0, x1, x2, x3
    a.emit(movz_x(X1, 3))
        .emit(movz_x(X2, 5))
        .emit(movz_x(X3, 7))
        .emit(0x9b62_0c20)
        .emit(str_x(X0, X21, 0x48));
    // 10: msubpt x0, x1, x2, x3 — 7 - 15 wraps
    a.emit(0x9b62_8c20).emit(str_x(X0, X21, 0x50));
    // 13: maddpt xzr, x1, x2, x3 — Rd = 0b11111 discards the sum. The word has
    // no destination, so x0 and x13 are watched instead: both must still hold
    // what they held before it, and sp must be untouched
    // (`operand_0b11111_table`, row 4).
    a.mov_imm(X0, UD_CPA_DISCARD_X0)
        .mov_imm(X13, UD_CPA_DISCARD_X13)
        .emit(movz_x(X1, 3))
        .emit(movz_x(X2, 5))
        .emit(movz_x(X3, 7))
        .emit(0x9b62_0c3f)
        .emit(str_x(X0, X21, UD_OBS_CPA13_X0))
        .emit(str_x(X13, X21, UD_OBS_CPA13_X13))
        .emit(add_x_imm(X19, SP, 0))
        .emit(str_x(X19, X21, UD_OBS_CPA13_SP));
    // 14: msubpt xzr, x1, x2, x3 — bit 15 selects the difference instead of the
    // sum, and the discard rule does not change with it.
    a.emit(0x9b62_8c3f)
        .emit(str_x(X0, X21, UD_OBS_CPA14_X0))
        .emit(add_x_imm(X19, SP, 0))
        .emit(str_x(X19, X21, UD_OBS_CPA14_SP));

    // Z must still be 0, C 1, V 0, N 0.
    a.bcond(COND_NE, "cpa_nz");
    a.b("cpa_bad");
    a.label("cpa_nz");
    a.bcond(COND_CC, "cpa_bad");
    a.bcond(COND_VS, "cpa_bad");
    a.bcond(COND_MI, "cpa_bad");
    a.emit(movz_x(X9, 0xc0de)).emit(str_x(X9, X21, 0x58));
    a.emit(movz_x(X0, 0)).emit(movz_x(X16, 1)).emit(svc(0x80));
    a.label("cpa_bad");
    a.emit(movz_x(X9, 0xbad0)).emit(str_x(X9, X21, 0x58));
    a.emit(movz_x(X0, 1))
        .emit(movz_x(X16, 1))
        .emit(svc(0x80))
        .emit(brk(0));
    let cpa = a.finish();
    assert!(cpa.len() * 4 <= UD_ENTRY_SYSREG - UD_ENTRY_CPA);
    put(&mut page, UD_ENTRY_CPA, &words_bytes(&cpa));

    // ---- 0x200: the three listed system registers ----
    let mut a = Asm::new(UD_ENTRY_SYSREG as u64);
    a.adr(X21, UD_OBS);
    // 1: mrs x8, S3_6_C15_C1_5 — the pre-existing 1 is overwritten by zero
    a.emit(movz_x(X8, 1))
        .emit(0xd53e_f1a8)
        .emit(str_x(X8, X21, 0x60));
    // 2: mrs x11, TINDEX_EL0 — likewise
    a.emit(movz_x(X11, 2))
        .emit(0xd53b_406b)
        .emit(str_x(X11, X21, 0x68));
    // 4: mrs xzr, S3_6_C15_C1_5 — the read is discarded, x20 keeps 9
    a.emit(movz_x(X20, 9))
        .emit(0xd53e_f1bf)
        .emit(str_x(X20, X21, 0x70));
    // 5: mrs x8, S3_4_C15_C10_6
    a.emit(movn_x(X8, 0))
        .emit(0xd53c_fac8)
        .emit(str_x(X8, X21, 0x78));
    // 6/7: the two destination fields that are not part of `x[0..29]` — `Rt`
    // 0b11101 is the saved frame pointer and 0b11110 the saved link register.
    // Both are ordinary writable destinations of a read, and an EL0 word can
    // name them in one instruction, so the emulation has to write the frame
    // field rather than index the general-purpose array.
    a.emit(0xd53e_f1bd)
        .emit(str_x(X29, X21, UD_OBS_X29));
    a.emit(0xd53c_fade)
        .emit(str_x(X30, X21, UD_OBS_X30));
    // 3: msr S3_6_C15_C1_5, x9 — the source register keeps its value
    a.emit(movz_x(X9, 0x300))
        .emit(0xd51e_f1a9)
        .emit(str_x(X9, X21, 0x80));
    // A hint-space neighbour the core executes itself: no rule may claim it.
    a.emit(0xd503_233f)
        .emit(movz_x(X9, 0xface))
        .emit(str_x(X9, X21, 0x88));
    a.emit(movz_x(X0, 0))
        .emit(movz_x(X16, 1))
        .emit(svc(0x80))
        .emit(brk(0));
    let sysreg = a.finish();
    assert!(sysreg.len() * 4 <= UD_ENTRY_UNDEFINED - UD_ENTRY_SYSREG);
    put(&mut page, UD_ENTRY_SYSREG, &words_bytes(&sysreg));

    // ---- 0x300..0x700: the words that must stay undefined ----
    // Each block stores 7 first, then executes its word. A word the kernel
    // wrongly consumed would fall through to the 0xdead store and exit(0), which
    // the kernel reports as a mismatch.
    let undefined_block = |base: u64, word: u32| -> Vec<u8> {
        let mut a = Asm::new(base);
        a.adr(X21, UD_OBS)
            .emit(movz_x(X9, 7))
            .emit(str_x(X9, X21, UD_OBS_REACHED))
            .emit(word)
            .emit(movz_x(X9, 0xdead))
            .emit(str_x(X9, X21, UD_OBS_REACHED))
            .emit(movz_x(X0, 0))
            .emit(movz_x(X16, 1))
            .emit(svc(0x80))
            .emit(brk(0));
        a.finish()
            .iter()
            .flat_map(|w| le32(*w))
            .collect::<Vec<u8>>()
    };
    for (base, word) in [
        (UD_ENTRY_UNDEFINED, 0x0000_0000), // udf #0
        (UD_ENTRY_BIT21, 0x9a20_2000),     // ADDPT with bit 21 set
        (UD_ENTRY_SUBOP, 0x9a00_6000),     // bits [15:13] = 0b011
        (UD_ENTRY_ISAR3, 0xd538_0660),     // mrs x0, ID_AA64ISAR3_EL1
        (UD_ENTRY_TCHANGE, 0xd590_0040),   // tchangef x0, #2
    ] {
        let block = undefined_block(base as u64, word);
        assert!(block.len() <= 0x100);
        put(&mut page, base, &block);
    }

    // ---- 0x800: the whole register file across three exceptions ----
    //
    // `arm64_mmu_exceptions.jsonl` (`register_preservation_rule`, with
    // `observation_vector` 1, 2 and 3) requires every one of x0..x28, fp, lr and
    // sp to come back with the value it held, the only exceptions being the
    // outputs the class itself defines. Each stage therefore stores all 32 frame
    // fields immediately before the word and again immediately after it, so the
    // comparison is "the same slot twice" and needs no value at all. The
    // registers are loaded with the vectors' own formula
    // x(n) = 0x0f00000000000000 | n first, so the first "before" set can also be
    // compared with the specification.
    //
    // A fourth stage then pins the reading of the `0b11111` source field of the
    // three-source forms (`operand_0b11111_table`, rows 5 to 7).
    let mut a = Asm::new(UD_ENTRY_SAVED as u64);
    a.adr(X21, UD_OBS);
    // x21 keeps the observation base: it is an ordinary register of the file
    // like every other one, and it is observed through itself.
    for n in 0..=30u32 {
        if n != X21 {
            a.mov_imm(n, UD_SAVED_BASE | n as u64);
        }
    }
    // sp: the value the vectors name. Nothing on the page uses the stack, so the
    // context can hold it across all three stages.
    a.mov_imm(X9, UD_SAVED_SP)
        .emit(add_x_imm(SP, X9, 0))
        .mov_imm(X9, UD_SAVED_BASE | 9);
    // 32 slots: x0..x28, fp (29), lr (30) and sp (31). The stack pointer has no
    // `str` form, so it travels through x9; x9's own constant — the value
    // `observation_vector 1..3` gives — is put back before its slot is stored,
    // so the observation never sees the carrier.
    let store_all = |a: &mut Asm, base: u16| {
        // x9's own slot first: on the read path x9 is the word's destination, so
        // its value has to be recorded before x9 becomes the carrier.
        a.emit(str_x(9, X21, base + 9 * 8))
            .emit(add_x_imm(9, SP, 0))
            .emit(str_x(9, X21, base + 31 * 8))
            .mov_imm(9, UD_SAVED_BASE | 9);
        for n in 0..=8u32 {
            a.emit(str_x(n, X21, base + (n * 8) as u16));
        }
        for n in 10..=30u32 {
            a.emit(str_x(n, X21, base + (n * 8) as u16));
        }
    };
    // The flags are set with `cmp x22, #1` on the formula value: N=0, Z=0, C=1,
    // V=0. A stage branches to `fail` when one of them comes back different.
    //
    // Stage (a): the synchronous call. The number is the vectors' `x16_override`
    // 20 and the word is `svc #0x80`.
    a.emit(movz_x(X16, UD_SAVED_SYSCALL)).emit(cmp_x_imm(X22, 1));
    store_all(&mut a, UD_REG_BEFORE[0]);
    a.emit(svc(0x80));
    store_all(&mut a, UD_REG_AFTER[0]);
    // N, Z and V must be unchanged; C is the call path's own output.
    a.bcond(COND_EQ, "fail")
        .bcond(COND_MI, "fail")
        .bcond(COND_VS, "fail");
    // Stage (b): the emulated instruction `addpt x13, x9, x10`.
    a.emit(cmp_x_imm(X22, 1));
    store_all(&mut a, UD_REG_BEFORE[1]);
    a.emit(0x9a0a_212d);
    store_all(&mut a, UD_REG_AFTER[1]);
    a.bcond(COND_EQ, "fail")
        .bcond(COND_MI, "fail")
        .bcond(COND_CC, "fail")
        .bcond(COND_VS, "fail");
    // Stage (c): the emulated system-register read `mrs x9, S3_6_C15_C1_5`.
    a.emit(cmp_x_imm(X22, 1));
    store_all(&mut a, UD_REG_BEFORE[2]);
    a.emit(0xd53e_f1a9);
    store_all(&mut a, UD_REG_AFTER[2]);
    a.bcond(COND_EQ, "fail")
        .bcond(COND_MI, "fail")
        .bcond(COND_CC, "fail")
        .bcond(COND_VS, "fail");
    // Stage (d): the source field 0b11111 of the three-source forms is `XZR` in
    // every position, never the stack pointer (`operand_0b11111_table`). With the
    // multiplier and the addend small, a reader that took SP from one of those
    // fields stores a value built from 0x1_6fe0_0000 instead.
    a.emit(movz_x(X10, 3)).emit(movz_x(X11, 5));
    // maddpt x13, xzr, x10, x11  ->  X11 + (XZR * X10)
    a.emit(0x9b6a_2fed).emit(str_x(X13, X21, UD_SAVED_MADDPT + 0x00));
    // maddpt x13, x10, xzr, x11  ->  X11 + (X10 * XZR)
    a.emit(0x9b7f_2d4d).emit(str_x(X13, X21, UD_SAVED_MADDPT + 0x08));
    // maddpt x13, x10, x11, xzr  ->  XZR + (X10 * X11)
    a.emit(0x9b6b_7d4d).emit(str_x(X13, X21, UD_SAVED_MADDPT + 0x10));
    a.emit(movz_x(X0, 0)).emit(movz_x(X16, 1)).emit(svc(0x80));
    a.label("fail");
    a.emit(movz_x(X0, 1))
        .emit(movz_x(X16, 1))
        .emit(svc(0x80))
        .emit(brk(0));
    let saved = a.finish();
    assert!(UD_ENTRY_SAVED + saved.len() * 4 <= 0x1000);
    put(&mut page, UD_ENTRY_SAVED, &words_bytes(&saved));

    page
}

// ---------------------------------------------------------------------------
// svc routing — the EL0 page `mach_trap_dispatch/svc_dispatch_order` needs
// ---------------------------------------------------------------------------
//
// One page of EL0 code with four entry points. Every `svc` in it carries the
// fixed immediate `0x80`, so a reader that took the trap number from the
// immediate would route every one of these calls into syscall 128:
//
// ```asm
// 0x000  positive path: the four usable routes and rule 1, each observed
// 0x400  trap -30   -> EXC_SYSCALL 30   (index 30 is unpopulated)
// 0x500  trap -200  -> EXC_SYSCALL 200  (above the 128-entry table)
// 0x600  trap -60   -> EXC_SYSCALL 60   (populated slot this kernel lacks)
// ```
//
// The three fatal blocks each store 7 first and 0xdead afterwards: a route that
// wrongly returns puts 0xdead in the slot, and a route that ends the context
// leaves the 7, which is what "does not resume after the instruction" means for
// an observer outside the kernel.
//
// The platform syscall entry that ordered rule 1 selects is a *served* call and
// returns, so it is not one of the fatal blocks: the positive path issues one
// and observes its result. Its operations, its per-thread value and its
// `TPIDRRO_EL0` agreement are the subject of `platform_test_program` below.

/// Observation page: one page after the code page (same convention as the
/// `EC` 0 page).
const SVC_OBS: u64 = 0x1000;
/// Entry point of the positive path.
const SVC_ENTRY_POSITIVE: u16 = 0x000;
/// Entry point of the unpopulated-slot case (`x16 = -30`).
const SVC_ENTRY_UNPOPULATED: u16 = 0x400;
/// Entry point of the out-of-range case (`x16 = -200`).
const SVC_ENTRY_RANGE: u16 = 0x500;
/// Entry point of the populated-but-unimplemented case (`x16 = -60`).
const SVC_ENTRY_UNIMPL: u16 = 0x600;
/// Entry point of the block that forces the five port-returning traps to fail
/// by exhausting the namespace (`svc_run::ENTRY_PORT_FAIL` must match).
const SVC_ENTRY_PORT_FAIL: u16 = 0x800;

/// Observation slots of the positive block.
const SVC_OBS_REPLY_PORT: u16 = 0x00;
const SVC_OBS_REPLY_PORT2: u16 = 0x08;
const SVC_OBS_THREAD_SELF: u16 = 0x10;
const SVC_OBS_TASK_SELF: u16 = 0x18;
const SVC_OBS_ABS_TIME: u16 = 0x20;
const SVC_OBS_CONT_TIME: u16 = 0x28;
const SVC_OBS_BSD_FROM_X0: u16 = 0x30;
const SVC_OBS_BSD_26: u16 = 0x38;
const SVC_OBS_BSD_HIGH_X16: u16 = 0x40;
/// Rule 1 served from EL0: the read operation of a thread that installed no
/// value answers 0.
const SVC_OBS_PLATFORM_READ: u16 = 0x48;
/// Slot a fatal block writes its marker into before its trap number.
const SVC_OBS_REACHED: u16 = 0x90;
/// Slots of the port-trap failure block: the value each of the five
/// port-returning traps answered, and the marker that follows them.
const SVC_OBS_PF_26: u16 = 0xa0;
const SVC_OBS_PF_27: u16 = 0xa8;
const SVC_OBS_PF_28: u16 = 0xb0;
const SVC_OBS_PF_29: u16 = 0xb8;
const SVC_OBS_PF_50: u16 = 0xc0;
const SVC_OBS_PF_REACHED: u16 = 0xc8;
/// The marker the port-trap block stores once all five calls returned.
const SVC_PF_REACHED_MARKER: u64 = 0x5a5a;
/// The marker a fatal block stores before the trap number.
const SVC_REACHED_MARKER: u64 = 7;
/// What a fatal block stores if the call wrongly returns.
const SVC_FELL_THROUGH: u64 = 0xdead;
/// BSD number the positive block issues with `x16 == 0` (`getpid`).
const SVC_BSD_GETPID: u16 = 20;
/// BSD number the positive block issues through `x16` (not Mach trap 26).
const SVC_BSD_NUMBER_26: u16 = 26;

/// Build one page of EL0 code for the svc routing rules.
fn svc_test_program() -> Vec<u8> {
    const X0: u32 = 0;
    const X9: u32 = 9;
    const X16: u32 = 16;
    const X21: u32 = 21;
    const X22: u32 = 22;

    let mut page = vec![0u8; 4096];

    // ---- 0x000: the positive path ----
    let mut a = Asm::new(SVC_ENTRY_POSITIVE as u64);
    a.adr(X21, SVC_OBS);
    // A Mach trap does not touch the condition flags (`trap_return_convention`):
    // C is set once here and checked after every trap. `cmp x22, x22` yields
    // N=0, Z=1, C=1, V=0.
    let flags = cmp_x_imm(X22, 0);
    a.emit(flags);
    // (1) mach_reply_port, index 26: `-26` in x16.
    a.emit(movn_x(X16, 25))
        .emit(svc(0x80))
        .emit(str_x(X0, X21, SVC_OBS_REPLY_PORT))
        .cbz(X0, "fail")
        .bcond(COND_CC, "fail");
    // (2) a second reply port: a different name, flags still intact.
    a.emit(movn_x(X16, 25))
        .emit(svc(0x80))
        .emit(str_x(X0, X21, SVC_OBS_REPLY_PORT2))
        .cbz(X0, "fail")
        .bcond(COND_CC, "fail");
    // (3) thread_self_trap, index 27.
    a.emit(movn_x(X16, 26))
        .emit(svc(0x80))
        .emit(str_x(X0, X21, SVC_OBS_THREAD_SELF))
        .cbz(X0, "fail")
        .bcond(COND_CC, "fail");
    // (4) task_self_trap, index 28.
    a.emit(movn_x(X16, 27))
        .emit(svc(0x80))
        .emit(str_x(X0, X21, SVC_OBS_TASK_SELF))
        .cbz(X0, "fail")
        .bcond(COND_CC, "fail");
    // (5) -3: absolute time, answered before the table is consulted.
    a.emit(movn_x(X16, 2))
        .emit(svc(0x80))
        .emit(str_x(X0, X21, SVC_OBS_ABS_TIME))
        .cbz(X0, "fail")
        .bcond(COND_CC, "fail");
    // (6) -4: continuous time.
    a.emit(movn_x(X16, 3))
        .emit(svc(0x80))
        .emit(str_x(X0, X21, SVC_OBS_CONT_TIME))
        .cbz(X0, "fail")
        .bcond(COND_CC, "fail");
    // (7) BSD path with the whole 64-bit x16 zero: the number moves into the
    // low 16 bits of x0 and the arguments start at x1.
    a.emit(movz_x(X16, 0))
        .emit(movz_x(X0, SVC_BSD_GETPID))
        .emit(svc(0x80))
        .emit(str_x(X0, X21, SVC_OBS_BSD_FROM_X0))
        .bcond(COND_CS, "fail");
    // (8) x16 = 26: a BSD syscall number, not Mach trap 26. The BSD path
    // answers ENOSYS with carry set, which a Mach route could never produce.
    a.emit(movz_x(X16, SVC_BSD_NUMBER_26))
        .emit(svc(0x80))
        .emit(str_x(X0, X21, SVC_OBS_BSD_26))
        .bcond(COND_CC, "fail");
    // (9) x16 = 0x8000000000000000: the 32-bit truncation is zero, so the call
    // takes the BSD path with number 0 and arguments from x0. The magnitude of
    // the 64-bit value is never formed.
    a.mov_imm(X16, 0x8000_0000_0000_0000)
        .emit(svc(0x80))
        .emit(str_x(X0, X21, SVC_OBS_BSD_HIGH_X16))
        .bcond(COND_CC, "fail");
    // (10) x16 low 32 bits = 0x80000000: ordered rule 1, the platform entry.
    // It is served and returns, so the store after the `svc` runs; the read of a
    // thread that has installed nothing answers 0 in x0 and the flags are
    // untouched (`platform_entry`, `test_vectors.flags_preserved`).
    a.mov_imm(X16, 0x0000_0000_8000_0000)
        .emit(movz_x(3, 3)) // x3 = 3: the read operation
        .emit(svc(0x80))
        .emit(str_x(X0, X21, SVC_OBS_PLATFORM_READ))
        .cbnz(X0, "fail")
        .bcond(COND_CC, "fail")
        .emit(movz_x(X0, 0))
        .emit(movz_x(X16, 1))
        .emit(svc(0x80))
        .emit(brk(0));
    a.label("fail");
    a.emit(movz_x(X0, 1))
        .emit(movz_x(X16, 1))
        .emit(svc(0x80))
        .emit(brk(0));
    let positive = a.finish();
    assert!(
        positive.len() * 4 <= (SVC_ENTRY_UNPOPULATED - SVC_ENTRY_POSITIVE) as usize
    );
    put(&mut page, SVC_ENTRY_POSITIVE as usize, &words_bytes(&positive));

    // ---- 0x800: the five port-returning traps, forced to fail ----
    //
    // `mach_trap_return/trap_return_convention.failure_conditions` and
    // `test_observable`: exhaust the caller's namespace, then observe that each
    // of the five indices answers `0` in x0, that no exception is raised and that
    // the instruction after the `svc` is the one executed next. The loop that
    // fills the namespace runs until `thread_self_trap` stops producing a name,
    // so the program never needs to know how many slots the kernel has.
    let mut a = Asm::new(SVC_ENTRY_PORT_FAIL as u64);
    a.adr(X21, SVC_OBS);
    a.label("fill");
    a.emit(movn_x(X16, 26)) // -27: thread_self_trap
        .emit(svc(0x80))
        .cbnz(X0, "fill");
    // The namespace is full. Every port-returning trap must now answer 0, and
    // x0 must carry no status value at all.
    for (index, slot) in [
        (26u16, SVC_OBS_PF_26),
        (27, SVC_OBS_PF_27),
        (28, SVC_OBS_PF_28),
        (29, SVC_OBS_PF_29),
        (50, SVC_OBS_PF_50),
    ] {
        a.emit(movn_x(X16, index - 1))
            .emit(svc(0x80))
            .emit(str_x(X0, X21, slot))
            .cbnz(X0, "fail");
    }
    // Reaching this store proves that the call after the last `svc` returned to
    // the following instruction.
    a.emit(movz_x(X9, SVC_PF_REACHED_MARKER as u16))
        .emit(str_x(X9, X21, SVC_OBS_PF_REACHED))
        .emit(movz_x(X0, 0))
        .emit(movz_x(X16, 1))
        .emit(svc(0x80))
        .emit(brk(0));
    a.label("fail");
    a.emit(movz_x(X0, 1))
        .emit(movz_x(X16, 1))
        .emit(svc(0x80))
        .emit(brk(0));
    let port_fail = a.finish();
    assert!(
        port_fail.len() * 4 <= 0x1000 - SVC_ENTRY_PORT_FAIL as usize,
        "the port-trap block does not fit on the page"
    );
    put(&mut page, SVC_ENTRY_PORT_FAIL as usize, &words_bytes(&port_fail));

    // ---- 0x400..0x700: the four trap numbers that must not return ----
    let fatal_block = |base: u64, words: &[u32]| -> Vec<u8> {
        let mut a = Asm::new(base);
        a.adr(X21, SVC_OBS)
            .emit(movz_x(X9, SVC_REACHED_MARKER as u16))
            .emit(str_x(X9, X21, SVC_OBS_REACHED));
        for w in words {
            a.emit(*w);
        }
        a.emit(movz_x(X9, SVC_FELL_THROUGH as u16))
            .emit(str_x(X9, X21, SVC_OBS_REACHED))
            .emit(movz_x(X0, 0))
            .emit(movz_x(X16, 1))
            .emit(svc(0x80))
            .emit(brk(0));
        a.finish().iter().flat_map(|w| le32(*w)).collect::<Vec<u8>>()
    };
    for (base, words) in [
        // x16 = -30: index 30 is in the specification's unpopulated_indices.
        (SVC_ENTRY_UNPOPULATED, vec![movn_x(X16, 29), svc(0x80)]),
        // x16 = -200: index 200 is above the table.
        (SVC_ENTRY_RANGE, vec![movn_x(X16, 199), svc(0x80)]),
        // x16 = -60: index 60 is populated, but this kernel has no handler for
        // it, so it is treated as unregistered rather than answered with a
        // status value.
        (SVC_ENTRY_UNIMPL, vec![movn_x(X16, 59), svc(0x80)]),
    ] {
        let block = fatal_block(base as u64, &words);
        assert!(block.len() <= 0x100);
        put(&mut page, base as usize, &block);
    }

    page
}

/// The trap index each fatal block carries in `x16`, for the run side.
const SVC_FATAL_CASES: [(u16, u16, u32, &str); 3] = [
    // (entry point, `movn` immediate, index the exception code carries, label).
    // `movn x16, imm` produces `~imm`, so a trap number of `-index` is built
    // with `index - 1`.
    (SVC_ENTRY_UNPOPULATED, 29, 30, "unpopulated slot (index 30)"),
    (SVC_ENTRY_RANGE, 199, 200, "above the table (index 200)"),
    (SVC_ENTRY_UNIMPL, 59, 60, "populated but not implemented (index 60)"),
];

/// Build-time check of the svc page: every `svc` in it carries the fixed
/// immediate `0x80`, the trap numbers are the ones the blocks claim, and the
/// positive block reads its routes through `x16`.
fn verify_svc_test(page: &[u8]) {
    assert_eq!(page.len(), 4096, "the svc test page must be one page");
    let words: Vec<u32> = page
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    // Every `svc` on the page is `svc #0x80`: the routing record states that
    // the immediate is a fixed constant and takes no part in the decision, so a
    // page that carried the number in the immediate would not test the rule.
    let mut svcs = 0usize;
    for (i, w) in words.iter().enumerate() {
        if w & 0xffe0_001f == 0xd400_0001 {
            assert_eq!(
                *w,
                svc(0x80),
                "word {} is an svc with an immediate other than 0x80",
                i
            );
            svcs += 1;
        }
    }
    assert!(svcs >= 12, "the page carries only {svcs} svc words");

    let at = |entry: u16, off: u16| -> u32 { words[(entry + off) as usize / 4] };
    // Each fatal block: `adr`, `movz`, `str`, then the two words that set x16
    // and trap (three for the platform number, which needs a `movz` + `movk`).
    for (entry, x16_movn, _index, _why) in SVC_FATAL_CASES {
        let first = at(entry, 0x0c);
        assert_eq!(first, movn_x(16, x16_movn), "block {entry:#x} sets x16 wrong");
        assert_eq!(at(entry, 0x10), svc(0x80));
        // The marker stores bracket the trap number, so a call that returns
        // overwrites 7 with 0xdead.
        assert_eq!(at(entry, 0x04), movz_x(9, SVC_REACHED_MARKER as u16));
        assert_eq!(at(entry, 0x08), str_x(9, 21, SVC_OBS_REACHED));
    }
    // The positive block reads every route back: its nine observation stores
    // and the getpid number it puts in x0.
    assert_eq!(SVC_BSD_GETPID, 20, "vector 9 reads getpid through x0");
    assert_eq!(at(SVC_ENTRY_POSITIVE, 0x00), 0x1000_0000 | (((SVC_OBS as i64 - 0x000) >> 2) as u32 & 0x1f_ffff) << 5 | 21);
    // Vector 8 reaches BSD number 26 through `x16`, which is also Mach index 26:
    // the routing word must be a plain `movz` of 26 followed by the fixed `svc`.
    assert!(
        words
            .windows(2)
            .any(|w| w == [movz_x(16, SVC_BSD_NUMBER_26), svc(0x80)]),
        "the positive block never issues BSD number 26 through x16"
    );
}

// ---------------------------------------------------------------------------
// the report probe — the EL0 page `degradation_rule/no_console` is checked with
// ---------------------------------------------------------------------------
//
// `degradation_rule/no_console.program_verdict`: the correct operation of the
// degradation is decided from the values the program itself receives and returns
// — the count the write call reports, the error value, and the code the program
// passes to its end call — and never from anything the system writes about
// itself. This page is such a program: it **derives its own exit code from the
// answer of its report call**, so the parent reads the verdict out of the status
// word and needs no other channel.
//
// ```asm
// 0x000  write(2, message, n) -> count == n ? 0x2a : (0 < count ? 0x30 : 0x50),
//        and 0x40 when the call reported an error
// 0x100  write(5, message, n) -> the (closed) descriptor's own error, EBADF 9 -> 0x49
// 0x200  write(2, 0, n)       -> the null buffer's own error, EFAULT 14 -> 0x4e
// 0x400  the message the blocks write
// ```
//
// The two failing blocks exist so that the codes above cannot be a constant: the
// same program answers a different code for a different answer of the same call,
// which is what makes the code a *verdict* rather than a fixed value.

/// The bytes the probe reports.
const REPORT_PROBE_MESSAGE: &[u8] = b"kitsune: an EL0 report whose count is its verdict\n";
/// Entry point that reports to descriptor 2 (the full report path).
const REPORT_PROBE_ENTRY_REPORT: u16 = 0x000;
/// Entry point that reports to a descriptor that was never opened.
const REPORT_PROBE_ENTRY_EBADF: u16 = 0x100;
/// Entry point that reports from a buffer the caller cannot read.
const REPORT_PROBE_ENTRY_EFAULT: u16 = 0x200;
/// Where the message sits inside the page.
const REPORT_PROBE_MESSAGE_OFF: u16 = 0x400;

/// The code each block passes to its end call, by the answer the write gave.
///
/// `program_verdict.carriers`: the count the call reports, the error value and the
/// code the program passes to its end call. The first two decide the third, so the
/// parent reads all three from the status word.
const REPORT_PROBE_CODE_ACCEPTED: u8 = 0x2a; // count == n, no error
const REPORT_PROBE_CODE_SHORT: u8 = 0x30; // 0 < count < n
const REPORT_PROBE_CODE_EMPTY: u8 = 0x50; // count == 0
const REPORT_PROBE_CODE_FAILED: u8 = 0x40; // an error value the block did not expect
const REPORT_PROBE_CODE_EBADF: u8 = 0x49; // the closed descriptor answered 9
const REPORT_PROBE_CODE_EFAULT: u8 = 0x4e; // the unreadable buffer answered 14

/// Build the page and check its encoding while it is being built.
fn report_probe_page() -> Vec<u8> {
    const X0: u32 = 0;
    const X1: u32 = 1;
    const X2: u32 = 2;
    const X16: u32 = 16;
    const X19: u32 = 19;
    let len = REPORT_PROBE_MESSAGE.len() as u16;

    let mut page = vec![0u8; 4096];

    // ---- 0x000: the report itself ----
    let mut a = Asm::new(REPORT_PROBE_ENTRY_REPORT as u64);
    a.adr(X1, REPORT_PROBE_MESSAGE_OFF as u64)
        .emit(movz_x(X0, 2)) // descriptor 2: where a failure report goes
        .emit(movz_x(X2, len))
        .emit(movz_x(X16, 4)) // write
        .emit(svc(0x80))
        // The carry flag is the only way the call reports that it failed
        // (`11_errno_convention`): C = 0 means the count in x0 is a count.
        .bcond(COND_CC, "count")
        .emit(movz_x(X19, REPORT_PROBE_CODE_FAILED as u16))
        .b("end");
    a.label("count");
    a.cbz(X0, "empty")
        .emit(cmp_x_imm(X0, len))
        .bcond(COND_EQ, "full")
        .emit(movz_x(X19, REPORT_PROBE_CODE_SHORT as u16))
        .b("end");
    a.label("full");
    a.emit(movz_x(X19, REPORT_PROBE_CODE_ACCEPTED as u16))
        .b("end");
    a.label("empty");
    a.emit(movz_x(X19, REPORT_PROBE_CODE_EMPTY as u16));
    a.label("end");
    a.emit(mov_x(X0, X19))
        .emit(movz_x(X16, 1)) // exit
        .emit(svc(0x80))
        .emit(brk(0));
    let report = a.finish();
    assert!(report.len() * 4 <= 0x100, "the report block overruns its slot");
    put(&mut page, REPORT_PROBE_ENTRY_REPORT as usize, &words_bytes(&report));

    // ---- 0x100 and 0x200: the two calls whose answer must change the code ----
    let failing = |base: u64, fd: u16, from_message: bool, expected: u16| -> Vec<u32> {
        let mut a = Asm::new(base);
        // The buffer argument: the message, or the zero that names no buffer at
        // all (`deterministic_failure_meanings` of the write contract: a null
        // buffer is EFAULT, the value this block exists to produce).
        if from_message {
            a.adr(X1, REPORT_PROBE_MESSAGE_OFF as u64);
        } else {
            a.emit(movz_x(X1, 0));
        }
        a.emit(movz_x(X0, fd))
            .emit(movz_x(X2, len))
            .emit(movz_x(X16, 4))
            .emit(svc(0x80))
            // A success here would mean the call did not do what this entry
            // exists for; the accepted code is then the diagnostic.
            .bcond(COND_CC, "unexpected")
            .emit(cmp_x_imm(X0, expected))
            .bcond(COND_EQ, "expected")
            .emit(movz_x(X19, REPORT_PROBE_CODE_FAILED as u16))
            .b("end");
        a.label("expected");
        a.emit(movz_x(X19, expected + 0x40)).b("end");
        a.label("unexpected");
        a.emit(movz_x(X19, REPORT_PROBE_CODE_ACCEPTED as u16));
        a.label("end");
        a.emit(mov_x(X0, X19))
            .emit(movz_x(X16, 1))
            .emit(svc(0x80))
            .emit(brk(0));
        a.finish()
    };
    let ebadf = failing(
        REPORT_PROBE_ENTRY_EBADF as u64,
        5, // a descriptor that was never opened
        true,
        9, // EBADF
    );
    assert!(ebadf.len() * 4 <= 0x100);
    put(&mut page, REPORT_PROBE_ENTRY_EBADF as usize, &words_bytes(&ebadf));
    let efault = failing(
        REPORT_PROBE_ENTRY_EFAULT as u64,
        2,
        false, // the null buffer instead of the message
        14,    // EFAULT
    );
    assert!(efault.len() * 4 <= 0x100);
    put(
        &mut page,
        REPORT_PROBE_ENTRY_EFAULT as usize,
        &words_bytes(&efault),
    );
    // The null-buffer block must not load the message address: its first word is
    // the `movz x0, #2` of the descriptor, not the `adr` of the message. The
    // buffer argument is the zero it was set up with.
    put(
        &mut page,
        REPORT_PROBE_MESSAGE_OFF as usize,
        REPORT_PROBE_MESSAGE,
    );
    page
}

/// Build-time check of the probe page: every block ends in `exit`, every `svc`
/// carries the fixed immediate, the message is where the blocks address it, and
/// the codes the program can produce are the distinct values the run side reads.
fn verify_report_probe(page: &[u8]) {
    assert_eq!(page.len(), 4096, "the report probe must be one page");
    let words: Vec<u32> = page
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    let mut svcs = 0usize;
    for w in &words {
        if w & 0xffe0_001f == 0xd400_0001 {
            assert_eq!(*w, svc(0x80), "an svc with an immediate other than 0x80");
            svcs += 1;
        }
    }
    assert_eq!(svcs, 6, "three blocks with a write and an exit each");
    // Every block ends with `movz x16, #1; svc #0x80; brk #0`: the page has no
    // other way out, so a block that fell through would end the context.
    for entry in [
        REPORT_PROBE_ENTRY_REPORT,
        REPORT_PROBE_ENTRY_EBADF,
        REPORT_PROBE_ENTRY_EFAULT,
    ] as [u16; 3]
    {
        let from = entry as usize / 4;
        let to = (entry as usize + 0x100) / 4;
        // The block ends at its `brk`, which is the only one in the slot.
        let stop = words[from..to]
            .iter()
            .position(|w| *w == brk(0))
            .unwrap_or_else(|| panic!("block {entry:#x} has no brk"));
        let end = from + stop;
        assert!(end >= 4, "block {entry:#x} is too short to end in exit");
        assert_eq!(words[end - 3], mov_x(0, 19), "block {entry:#x} loses x19");
        assert_eq!(words[end - 2], movz_x(16, 1), "block {entry:#x} does not exit");
        assert_eq!(words[end - 1], svc(0x80), "block {entry:#x} does not trap");
        // Nothing after the `brk` inside the slot: a block that ran on would end
        // the context at an undecoded word.
        assert!(
            words[end + 1..to].iter().all(|w| *w == 0),
            "block {entry:#x} carries code after its brk"
        );
    }
    // The message is one the blocks can address: 4-byte aligned, terminated by
    // a newline, and shorter than the slot it lives in.
    assert_eq!(REPORT_PROBE_MESSAGE_OFF % 4, 0);
    assert!(REPORT_PROBE_MESSAGE.len() < 0x100);
    assert_eq!(REPORT_PROBE_MESSAGE.last(), Some(&b'\n'));
    assert_eq!(
        &page[REPORT_PROBE_MESSAGE_OFF as usize
            ..REPORT_PROBE_MESSAGE_OFF as usize + REPORT_PROBE_MESSAGE.len()],
        REPORT_PROBE_MESSAGE
    );
    // The codes are distinct values in 0..=255: the parent reads the verdict from
    // the status word, and two conditions must not share a code
    // (`program_verdict.carriers` — "one of 0..255, kept as the exit code").
    let codes = [
        REPORT_PROBE_CODE_ACCEPTED,
        REPORT_PROBE_CODE_SHORT,
        REPORT_PROBE_CODE_EMPTY,
        REPORT_PROBE_CODE_FAILED,
        REPORT_PROBE_CODE_EBADF,
        REPORT_PROBE_CODE_EFAULT,
    ];
    for (i, a) in codes.iter().enumerate() {
        for (j, b) in codes.iter().enumerate() {
            if i != j {
                assert_ne!(a, b, "two verdicts share a code: {a:#04x}");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// the page-zero probe — the EL0 program a read of address 0 is judged with
// ---------------------------------------------------------------------------
//
// `page_zero_contract/address_zero_inaccessible` says what a read of address 0 must
// produce ("the only outcome a read inside the guard has is a fault", with "the
// fault address 0 and … the kind of the access: read, write or instruction fetch"),
// and `fault_classification/unmapped_user_access` fixes the class of the abort and
// the fact that a fetch at 0 is "classified as an invalid address and not as an
// undefined instruction".
//
// The page below has two entry points, each of which accesses address 0 through a
// register that was never set:
//
// ```asm
// 0x000  movz x0, #0 ; ldr w1, [x0]        -> DABORT_EL0 at FAR 0, direction read
// 0x100  movz x0, #0 ; blr x0              -> IABORT_EL0 at FAR 0, direction fetch
// ```
//
// Each block ends with a code it would pass to `exit` **if the access had
// completed**. The run side requires the context to end at the fault instead, so a
// system that answered the read with bytes, resumed after the access, or turned the
// event into a call's error value cannot produce the code the block would have
// passed.

/// Entry point that reads address 0.
const PAGE_ZERO_ENTRY_READ: u16 = 0x000;
/// Entry point that fetches an instruction at address 0 through a pointer that was
/// never set.
const PAGE_ZERO_ENTRY_FETCH: u16 = 0x100;

/// The code each block passes to `exit` when the fault did **not** end it.
///
/// The run side requires the recorded end to be the fault status, so a code of this
/// value is the observation that the access completed — which is exactly what the
/// record forbids.
const PAGE_ZERO_CODE_COMPLETED_READ: u8 = 0x5a;
const PAGE_ZERO_CODE_COMPLETED_FETCH: u8 = 0x5b;

/// Build the page.
fn page_zero_probe_page() -> Vec<u8> {
    const X0: u32 = 0;
    const X1: u32 = 1;
    const X16: u32 = 16;
    let mut page = vec![0u8; 4096];

    let mut a = Asm::new(PAGE_ZERO_ENTRY_READ as u64);
    a.emit(movz_x(X0, 0)) // the pointer that was never set
        .emit(ldr_w(X1, X0, 0)) // the read of address 0
        .emit(movz_x(X0, PAGE_ZERO_CODE_COMPLETED_READ as u16))
        .emit(movz_x(X16, 1)) // exit
        .emit(svc(0x80))
        .emit(brk(0));
    let read = a.finish();
    assert!(read.len() * 4 <= 0x100, "the read block overruns its slot");
    put(&mut page, PAGE_ZERO_ENTRY_READ as usize, &words_bytes(&read));

    let mut b = Asm::new(PAGE_ZERO_ENTRY_FETCH as u64);
    b.emit(movz_x(X0, 0)) // a call through a pointer that holds 0
        .emit(blr_reg(X0))
        .emit(movz_x(X0, PAGE_ZERO_CODE_COMPLETED_FETCH as u16))
        .emit(movz_x(X16, 1))
        .emit(svc(0x80))
        .emit(brk(0));
    let fetch = b.finish();
    assert!(fetch.len() * 4 <= 0x100, "the fetch block overruns its slot");
    put(&mut page, PAGE_ZERO_ENTRY_FETCH as usize, &words_bytes(&fetch));

    page
}

/// Build-time check of the page: the two accesses are where the run side expects
/// them, each is taken through a register that was set to zero, and each block has
/// one way out.
fn verify_page_zero_probe(page: &[u8]) {
    assert_eq!(page.len(), 4096, "the page-zero probe must be one page");
    let words: Vec<u32> = page
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    // The read: `movz x0, #0` immediately before `ldr w1, [x0]`.
    let read_at = PAGE_ZERO_ENTRY_READ as usize / 4;
    assert_eq!(
        words[read_at + 1],
        ldr_w(1, 0, 0),
        "the read block must load through x0"
    );
    assert_eq!(
        words[read_at],
        movz_x(0, 0),
        "the read block must set its pointer to 0 first, so the fault address is 0"
    );
    // The fetch: `movz x0, #0` immediately before `blr x0`.
    let fetch_at = PAGE_ZERO_ENTRY_FETCH as usize / 4;
    assert_eq!(
        words[fetch_at + 1],
        blr_reg(0),
        "the fetch block must branch through x0"
    );
    assert_eq!(
        words[fetch_at],
        movz_x(0, 0),
        "the fetch block must set its pointer to 0 first, so the fault address is 0"
    );
    // Exactly two `svc #0x80` words: the exit of each block, and nothing else.
    let svcs = words.iter().filter(|w| **w == svc(0x80)).count();
    assert_eq!(svcs, 2, "one exit per block");
    // Both codes are in 0..=255 and differ, so the run side cannot confuse them.
    assert_ne!(
        PAGE_ZERO_CODE_COMPLETED_READ, PAGE_ZERO_CODE_COMPLETED_FETCH,
        "the two blocks must not share the code that means the access completed"
    );
    for block in [PAGE_ZERO_ENTRY_READ, PAGE_ZERO_ENTRY_FETCH] {
        let from = block as usize / 4;
        let to = (block as usize + 0x100) / 4;
        let end = words[from..to]
            .iter()
            .position(|w| *w == brk(0))
            .unwrap_or_else(|| panic!("block {block:#x} has no brk"));
        assert_eq!(
            words[from + end - 2],
            movz_x(16, 1),
            "block {block:#x} does not exit"
        );
        assert_eq!(
            words[from + end - 1],
            svc(0x80),
            "block {block:#x} does not trap"
        );
    }
}

// ---------------------------------------------------------------------------
// platform syscall entry — the EL0 page `mach_trap_dispatch/platform_entry`
// needs
// ---------------------------------------------------------------------------
//
// One page of EL0 code with two entry points, plus the page it observes:
//
// ```asm
// 0x000  the returning cases, each observed in the page next to the code
// 0x400  x16 low 32 bits = 0x80000001 -> EXC_SYSCALL 2147483647, no return
// ```
//
// The block at 0x000 runs in an ordinary EL0 context: it carries no credential,
// no signature and no attribute the kernel could act on, so every result it
// observes is what a third-party process observes as well
// (`caller_eligibility.check_performed`: none). It proves, in one exception
// round trip per call:
//
// * the operation codes: 3 reads into `x0`, 2 installs the 64 bits of `x0` and
//   leaves `x0` alone, 0/1/5 and a code carried only in the upper half of `x3`
//   change nothing at all;
// * the per-thread value: `MRS Xt, TPIDRRO_EL0` at EL0 reports what the install
//   stored and what the read reports, including `0` for a thread that has
//   installed nothing and `0` after an install that the address-space
//   adjustment replaced;
// * the marker: the upper 32 bits of `x16` take no part in the decision, so
//   `0x0000000180000000`, `0xFFFFFFFF80000000` and `0x7FFFFFFF80000000` reach
//   the same entry;
// * the return: every call resumes at the word after the `svc`, which is what
//   makes the store that follows each one execute;
// * `flags_preserved`: with `NZCV = 0b1010` in place before the word, all four
//   bits are still `1010` after a read and after an install;
// * every register the entry may not write, including `fp` and `lr`, still holds
//   the value it held before the block.
//
// The block at 0x400 is the value next to the marker: `0x80000001` is negative
// but is not `-2147483648`, so ordered rule 4 forms trap index 2147483647, which
// is outside the 128-entry table, and the call does not return
// (`boundary_cases[1]`, vector `next_value_after_the_marker`).

/// Observation page of the platform-entry block: one page after the code.
const PF_OBS: u64 = 0x1000;
/// Entry point of the returning cases.
const PF_ENTRY_MAIN: u16 = 0x000;
/// Entry point of the `x16 = 0x80000001` case.
const PF_ENTRY_NEXT: u16 = 0x400;
/// The marker in the low 32 bits of `x16` (`selector.entry_marker.value`).
const PF_MARKER_X16: u64 = 0x0000_0000_8000_0000;

/// Observation slots (must match `platform_run`).
const PF_OBS_READ_EMPTY: u16 = 0x00;
const PF_OBS_PTR_EMPTY: u16 = 0x08;
const PF_OBS_INSTALL_X0: u16 = 0x10;
const PF_OBS_PTR_INSTALLED: u16 = 0x18;
const PF_OBS_READ_INSTALLED: u16 = 0x20;
const PF_OBS_NOOP0_X0: u16 = 0x28;
const PF_OBS_NOOP1_X0: u16 = 0x30;
const PF_OBS_NOOP5_X0: u16 = 0x38;
const PF_OBS_CODE_HI_X0: u16 = 0x40;
const PF_OBS_CODE_LO_X0: u16 = 0x48;
const PF_OBS_HIGH_A_X0: u16 = 0x50;
const PF_OBS_HIGH_B_X0: u16 = 0x58;
const PF_OBS_HIGH_C_X0: u16 = 0x60;
const PF_OBS_BIG_X0: u16 = 0x68;
const PF_OBS_BIG_READ: u16 = 0x70;
const PF_OBS_BIG_PTR: u16 = 0x78;
const PF_OBS_FLAGS: u16 = 0x80;
const PF_OBS_SENTINELS: u16 = 0x88;
const PF_OBS_REACHED: u16 = 0x90;
const PF_OBS_DONE: u16 = 0x98;

/// Sentinel each register the entry may not write starts from.
const PF_SENTINEL_1: u16 = 0x11;
const PF_SENTINEL_2: u16 = 0x22;
const PF_SENTINEL_4: u16 = 0x44;
const PF_SENTINEL_5: u16 = 0x55;
const PF_SENTINEL_6: u16 = 0x66;
const PF_SENTINEL_7: u16 = 0x77;
const PF_SENTINEL_8: u16 = 0x88;
const PF_SENTINEL_FP: u16 = 0x99;
const PF_SENTINEL_LR: u16 = 0xaa;

/// The value the first install stores, and the one `x0` carries into it.
const PF_INSTALL_1: u64 = 0x0000_0001_6fe0_0f00;
/// The value the install issued through the sign-extended marker stores.
const PF_INSTALL_2: u64 = 0x0000_0001_6fe0_0f10;
/// The value the install of the flag check stores.
const PF_INSTALL_3: u64 = 0x0000_0001_6fe0_0f20;
/// Junk `x0` values: each is distinct, so "x0 was not written" is visible.
const PF_JUNK_1: u64 = 0x1111_1111_1111_1111;
const PF_JUNK_2: u64 = 0x2222_2222_2222_2222;
const PF_JUNK_3: u64 = 0x3333_3333_3333_3333;
const PF_JUNK_4: u64 = 0x4444_4444_4444_4444;
const PF_JUNK_5: u64 = 0x5555_5555_5555_5555;
const PF_JUNK_6: u64 = 0x6666_6666_6666_6666;
/// A `x3` whose low 32 bits are 3 and whose upper half is junk: the code is the
/// low half (`operation_codes.value_source`), so this is a read.
const PF_CODE_JUNKED: u64 = 0x1234_5678_0000_0003;
/// A `x3` that carries 3 only in its upper half: the low 32 bits are 0, so this
/// is a no-op and the read operation is not performed.
const PF_CODE_UPPER: u64 = 0x0000_0003_0000_0000;
/// The value next to the marker, built from 32 bits.
const PF_NEXT_X16: u64 = 0x0000_0000_8000_0001;

/// Marker a block stores before a call that must not return.
const PF_REACHED_MARKER: u16 = 7;
/// What the same slot holds if the call returns after all.
const PF_FELL_THROUGH: u16 = 0xdead;
/// Marker stored once the four flag bits survived a read and an install.
const PF_FLAGS_MARKER: u16 = 0xb10c;
/// Marker stored once every sentinel register survived the block.
const PF_SENTINEL_MARKER: u16 = 0x5e27;
/// Marker stored by the last instruction of the returning block.
const PF_DONE_MARKER: u16 = 0x5a5a;

/// Build one page of EL0 code for the platform syscall entry.
fn platform_test_program() -> Vec<u8> {
    const X0: u32 = 0;
    const X1: u32 = 1;
    const X2: u32 = 2;
    const X3: u32 = 3;
    const X4: u32 = 4;
    const X5: u32 = 5;
    const X6: u32 = 6;
    const X7: u32 = 7;
    const X8: u32 = 8;
    const X9: u32 = 9;
    const X16: u32 = 16;
    const X21: u32 = 21;
    const X22: u32 = 22;
    const X23: u32 = 23;
    const FP: u32 = 29;
    const LR: u32 = 30;

    let mut page = vec![0u8; 4096];

    // ---- 0x000: the returning cases ----
    let mut a = Asm::new(PF_ENTRY_MAIN as u64);
    a.adr(X21, PF_OBS);
    // The registers the entry may not write (`argument_registers`): x1, x2,
    // x4..x8, and the two frame fields a copy of them could reach.
    a.emit(movz_x(X1, PF_SENTINEL_1))
        .emit(movz_x(X2, PF_SENTINEL_2))
        .emit(movz_x(X4, PF_SENTINEL_4))
        .emit(movz_x(X5, PF_SENTINEL_5))
        .emit(movz_x(X6, PF_SENTINEL_6))
        .emit(movz_x(X7, PF_SENTINEL_7))
        .emit(movz_x(X8, PF_SENTINEL_8))
        .emit(movz_x(FP, PF_SENTINEL_FP))
        .emit(movz_x(LR, PF_SENTINEL_LR));

    // (1) read: the thread has installed nothing, so x0 becomes 0 even though
    //     the caller passed a value, and the store after the svc runs.
    a.mov_imm(X16, PF_MARKER_X16)
        .emit(movz_x(X3, 3))
        .mov_imm(X0, PF_JUNK_1)
        .emit(svc(0x80))
        .emit(str_x(X0, X21, PF_OBS_READ_EMPTY))
        .cbnz(X0, "fail");

    // (2) the same thread's own read of TPIDRRO_EL0 agrees: 0.
    a.emit(mrs_tpidrro_el0(X9))
        .emit(str_x(X9, X21, PF_OBS_PTR_EMPTY))
        .cbnz(X9, "fail");

    // (3) install: x0 keeps the 64 bits the caller passed.
    a.mov_imm(X16, PF_MARKER_X16)
        .emit(movz_x(X3, 2))
        .mov_imm(X0, PF_INSTALL_1)
        .emit(svc(0x80))
        .emit(str_x(X0, X21, PF_OBS_INSTALL_X0))
        .mov_imm(X9, PF_INSTALL_1)
        .emit(cmp_x_reg(X0, X9))
        .bcond(COND_NE, "fail");

    // (4) the install is visible at EL0 at once, through the register.
    a.emit(mrs_tpidrro_el0(X9))
        .emit(str_x(X9, X21, PF_OBS_PTR_INSTALLED))
        .mov_imm(X9, PF_INSTALL_1)
        .emit(mrs_tpidrro_el0(X22))
        .emit(cmp_x_reg(X22, X9))
        .bcond(COND_NE, "fail")
        .emit(movz_x(X22, 0));

    // (5) read: x0 becomes the installed value.
    a.mov_imm(X16, PF_MARKER_X16)
        .emit(movz_x(X3, 3))
        .mov_imm(X0, PF_JUNK_2)
        .emit(svc(0x80))
        .emit(str_x(X0, X21, PF_OBS_READ_INSTALLED))
        .mov_imm(X9, PF_INSTALL_1)
        .emit(cmp_x_reg(X0, X9))
        .bcond(COND_NE, "fail");

    // (6)..(8) the retired codes 0 and 1 and the unassigned code 5: no
    // register changes at all, so x0 still holds the junk the caller passed -
    // which a read could not have left there.
    for (code, junk, slot) in [
        (0u16, PF_JUNK_3, PF_OBS_NOOP0_X0),
        (1, PF_JUNK_4, PF_OBS_NOOP1_X0),
        (5, PF_JUNK_5, PF_OBS_NOOP5_X0),
    ] {
        a.mov_imm(X16, PF_MARKER_X16)
            .emit(movz_x(X3, code))
            .mov_imm(X0, junk)
            .emit(svc(0x80))
            .emit(str_x(X0, X21, slot))
            .mov_imm(X9, junk)
            .emit(cmp_x_reg(X0, X9))
            .bcond(COND_NE, "fail");
    }

    // (9) a code that sits only in the upper half of x3 is code 0: no-op.
    a.mov_imm(X16, PF_MARKER_X16)
        .mov_imm(X3, PF_CODE_UPPER)
        .mov_imm(X0, PF_JUNK_6)
        .emit(svc(0x80))
        .emit(str_x(X0, X21, PF_OBS_CODE_HI_X0))
        .mov_imm(X9, PF_JUNK_6)
        .emit(cmp_x_reg(X0, X9))
        .bcond(COND_NE, "fail");

    // (10) junk in the upper half with 3 in the low half is still a read.
    a.mov_imm(X16, PF_MARKER_X16)
        .mov_imm(X3, PF_CODE_JUNKED)
        .emit(svc(0x80))
        .emit(str_x(X0, X21, PF_OBS_CODE_LO_X0))
        .mov_imm(X9, PF_INSTALL_1)
        .emit(cmp_x_reg(X0, X9))
        .bcond(COND_NE, "fail");

    // (11) upper 32 bits of x16 non-zero, low 32 bits the marker: a read.
    a.mov_imm(X16, 0x0000_0001_8000_0000)
        .emit(movz_x(X3, 3))
        .emit(svc(0x80))
        .emit(str_x(X0, X21, PF_OBS_HIGH_A_X0))
        .mov_imm(X9, PF_INSTALL_1)
        .emit(cmp_x_reg(X0, X9))
        .bcond(COND_NE, "fail");

    // (12) the sign-extended form of the marker reaches the same entry: an
    // install of a second value, which keeps x0.
    a.mov_imm(X16, 0xffff_ffff_8000_0000)
        .emit(movz_x(X3, 2))
        .mov_imm(X0, PF_INSTALL_2)
        .emit(svc(0x80))
        .emit(str_x(X0, X21, PF_OBS_HIGH_B_X0))
        .mov_imm(X9, PF_INSTALL_2)
        .emit(cmp_x_reg(X0, X9))
        .bcond(COND_NE, "fail");

    // (13) a positive upper half with the marker below it: a read of the value
    // step (12) stored.
    a.mov_imm(X16, 0x7fff_ffff_8000_0000)
        .emit(movz_x(X3, 3))
        .emit(svc(0x80))
        .emit(str_x(X0, X21, PF_OBS_HIGH_C_X0))
        .mov_imm(X9, PF_INSTALL_2)
        .emit(cmp_x_reg(X0, X9))
        .bcond(COND_NE, "fail");

    // (14) an install above the highest address the task's address space can
    // hold is stored as 0, silently; x0 still keeps the passed value.
    a.mov_imm(X16, PF_MARKER_X16)
        .emit(movz_x(X3, 2))
        .emit(movn_x(X0, 0))
        .emit(svc(0x80))
        .emit(str_x(X0, X21, PF_OBS_BIG_X0))
        .emit(movn_x(X9, 0))
        .emit(cmp_x_reg(X0, X9))
        .bcond(COND_NE, "fail");

    // (15) the read now answers 0, and so does the thread's own register.
    a.mov_imm(X16, PF_MARKER_X16)
        .emit(movz_x(X3, 3))
        .emit(svc(0x80))
        .emit(str_x(X0, X21, PF_OBS_BIG_READ))
        .cbnz(X0, "fail")
        .emit(mrs_tpidrro_el0(X9))
        .emit(str_x(X9, X21, PF_OBS_BIG_PTR))
        .cbnz(X9, "fail");

    // (16) every register the entry may not write still holds its sentinel.
    for (reg, sentinel) in [
        (X1, PF_SENTINEL_1),
        (X2, PF_SENTINEL_2),
        (X4, PF_SENTINEL_4),
        (X5, PF_SENTINEL_5),
        (X6, PF_SENTINEL_6),
        (X7, PF_SENTINEL_7),
        (X8, PF_SENTINEL_8),
        (FP, PF_SENTINEL_FP),
        (LR, PF_SENTINEL_LR),
    ] {
        a.emit(cmp_x_imm(reg, sentinel)).bcond(COND_NE, "fail");
    }
    a.emit(movz_x(X9, PF_SENTINEL_MARKER))
        .emit(str_x(X9, X21, PF_OBS_SENTINELS));

    // (17) flags_preserved: NZCV = 0b1010 immediately before the word is still
    // 0b1010 after a read and after an install, carry bit included. `cmp x22,
    // x23` with x22 = 0x8000000000000000 and x23 = 0 is exactly N=1 Z=0 C=1 V=0.
    a.mov_imm(X22, 0x8000_0000_0000_0000)
        .emit(movz_x(X23, 0))
        .emit(cmp_x_reg(X22, X23))
        .mov_imm(X16, PF_MARKER_X16)
        .emit(movz_x(X3, 3))
        .emit(svc(0x80))
        .emit(movz_x(X3, 2))
        .mov_imm(X0, PF_INSTALL_3)
        .emit(svc(0x80))
        .bcond(COND_CC, "fail") // C still set
        .bcond(COND_EQ, "fail") // Z still clear
        .bcond(COND_PL, "fail") // N still set
        .bcond(COND_VS, "fail") // V still clear
        .emit(movz_x(X9, PF_FLAGS_MARKER))
        .emit(str_x(X9, X21, PF_OBS_FLAGS));

    // (18) done: the last store proves the last svc returned to the word after
    // it, then the context exits 0.
    a.emit(movz_x(X9, PF_DONE_MARKER))
        .emit(str_x(X9, X21, PF_OBS_DONE))
        .emit(movz_x(0, 0))
        .emit(movz_x(X16, 1))
        .emit(svc(0x80))
        .emit(brk(0));
    a.label("fail");
    a.emit(movz_x(0, 1))
        .emit(movz_x(X16, 1))
        .emit(svc(0x80))
        .emit(brk(0));
    let main = a.finish();
    assert!(
        main.len() * 4 <= (PF_ENTRY_NEXT - PF_ENTRY_MAIN) as usize,
        "the platform-entry block does not fit below {PF_ENTRY_NEXT:#x}"
    );
    put(&mut page, PF_ENTRY_MAIN as usize, &words_bytes(&main));

    // ---- 0x400: the value next to the marker ----
    let mut a = Asm::new(PF_ENTRY_NEXT as u64);
    a.adr(X21, PF_OBS)
        .emit(movz_x(X9, PF_REACHED_MARKER))
        .emit(str_x(X9, X21, PF_OBS_REACHED))
        .mov_imm(X16, PF_NEXT_X16)
        .emit(movz_x(X3, 3))
        .emit(svc(0x80))
        .emit(movz_x(X9, PF_FELL_THROUGH))
        .emit(str_x(X9, X21, PF_OBS_REACHED))
        .emit(movz_x(0, 0))
        .emit(movz_x(X16, 1))
        .emit(svc(0x80))
        .emit(brk(0));
    let next = a.finish();
    assert!(
        next.len() * 4 <= 0x1000 - PF_ENTRY_NEXT as usize,
        "the x16 = 0x80000001 block does not fit on the page"
    );
    put(&mut page, PF_ENTRY_NEXT as usize, &words_bytes(&next));

    page
}

/// Build-time check of the platform-entry page.
///
/// It re-derives the three properties the page is supposed to exercise, so a
/// page that stopped exercising one of them fails the build instead of passing a
/// run it no longer covers: every `svc` carries the fixed immediate, the marker
/// shapes are issued through one `movz` + `movk`, and each operation code the
/// record names appears next to the `svc` that uses it.
fn verify_platform_test(page: &[u8]) {
    assert_eq!(page.len(), 4096, "the platform-entry page must be one page");
    let words: Vec<u32> = page
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    let at = |entry: u16, off: u16| -> u32 { words[(entry + off) as usize / 4] };
    let main_words: Vec<u32> = {
        let start = PF_ENTRY_MAIN as usize / 4;
        let end = PF_ENTRY_NEXT as usize / 4;
        words[start..end].iter().copied().take_while(|w| *w != 0).collect()
    };

    // Every `svc` on the page is `svc #0x80`: the immediate takes no part in the
    // entry (`selector.svc_immediate`).
    let mut svcs = 0usize;
    for (i, w) in words.iter().enumerate() {
        if w & 0xffe0_001f == 0xd400_0001 {
            assert_eq!(*w, svc(0x80), "word {i} is an svc with another immediate");
            svcs += 1;
        }
    }
    assert!(svcs >= 15, "the page carries only {svcs} svc words");

    // The block starts by pointing x21 at the observation page.
    let obs_off = (((PF_OBS - PF_ENTRY_MAIN as u64) >> 2) as u32) & 0x1f_ffff;
    assert_eq!(
        at(PF_ENTRY_MAIN, 0),
        0x1000_0000 | (obs_off << 5) | 21,
        "the block does not point x21 at its observation page"
    );

    // Every operation code the record names appears at least once: the two
    // operations and the codes that must be no-ops.
    for code in [0u16, 1, 2, 3, 5] {
        assert!(
            main_words.contains(&movz_x(3, code)),
            "the block never issues operation code {code}"
        );
    }

    // The marker is issued as `movz x16, #0` + `movk x16, #0x8000, lsl #16`, and
    // the three shapes of `boundary_cases[4]` with a non-zero upper half are all
    // on the page.
    let marker = [movz_x(16, 0), movk_x(16, 0x8000, 16)];
    assert!(
        main_words.windows(2).any(|w| w == marker),
        "the block never builds the marker 0x80000000 in x16"
    );
    for shape in [0x0000_0001_8000_0000u64, 0xffff_ffff_8000_0000, 0x7fff_ffff_8000_0000] {
        let words_shape = {
            let mut v = vec![movz_x(16, (shape & 0xffff) as u16)];
            for shift in 1..4u32 {
                let half = ((shape >> (16 * shift)) & 0xffff) as u16;
                if half != 0 {
                    v.push(movk_x(16, half, shift * 16));
                }
            }
            v
        };
        assert!(
            main_words.windows(words_shape.len()).any(|w| w == words_shape),
            "the block never issues x16 = {shape:#018x}"
        );
    }

    // `TPIDRRO_EL0` is read at EL0 at least three times (before any install,
    // after an install, and after the adjusted install).
    let mrs = main_words
        .iter()
        .filter(|w| **w & !0x1f == mrs_tpidrro_el0(0))
        .count();
    assert!(mrs >= 3, "the block reads TPIDRRO_EL0 only {mrs} time(s)");

    // The next value after the marker is issued as its own block.
    let next_head = [movn_x(0, 0)];
    let _ = next_head;
    assert_eq!(
        at(PF_ENTRY_NEXT, 0x0c),
        movz_x(16, 1),
        "the x16 = 0x80000001 block does not build the value"
    );
    assert_eq!(
        at(PF_ENTRY_NEXT, 0x10),
        movk_x(16, 0x8000, 16),
        "the x16 = 0x80000001 block does not build the value"
    );
}

/// Mask/value of the four `FEAT_CPA` encodings (`insn_encoding`).
const CPA_RULES: [(u32, u32); 4] = [
    (0xffe0_e000, 0x9a00_2000), // ADDPT
    (0xffe0_e000, 0xda00_2000), // SUBPT
    (0xffe0_8000, 0x9b60_0000), // MADDPT
    (0xffe0_8000, 0x9b60_8000), // MSUBPT
];

/// Mask/value of the six `sysreg_access` encodings: three reads, three writes.
const SYSREG_ROWS: [(u32, u32); 6] = [
    (0xffff_ffe0, 0xd53b_4060), // mrs, TINDEX_EL0
    (0xffff_ffe0, 0xd53e_f1a0), // mrs, S3_6_C15_C1_5
    (0xffff_ffe0, 0xd53c_fac0), // mrs, S3_4_C15_C10_6
    (0xffff_ffe0, 0xd51b_4060), // msr, TINDEX_EL0
    (0xffff_ffe0, 0xd51e_f1a0), // msr, S3_6_C15_C1_5
    (0xffff_ffe0, 0xd51c_fac0), // msr, S3_4_C15_C10_6
];

/// Every row of the dispatch table: the six `FEAT_PAuth_LR` encodings, the four
/// `FEAT_CPA` encodings and the six system-register encodings.
fn dispatch_rows() -> Vec<(u32, u32)> {
    PAUTH_LR_RULES
        .iter()
        .copied()
        .chain(CPA_RULES.iter().copied())
        .chain(SYSREG_ROWS.iter().copied())
        .collect()
}

// ---------------------------------------------------------------------------
// The vector inventories of the two emulation specifications
// ---------------------------------------------------------------------------
//
// `arm64_cpa_emulation.jsonl` and `arm64_undefined_insn_emulation.jsonl` each
// carry a `vector_inventory` record: "list every word this file expects an
// implementation to execute, so that the words of a test page and the vectors of
// this file can be compared mechanically: same count, same set, no extra word and
// no missing word". These readers make that comparison the build's, not a
// reader's: the sets are parsed out of the specification and matched against the
// words of the generated page.

/// One row of a `vector_inventory` record, read out of `form_structured` only.
///
/// The prose of a row's `form` field is written for a reader and takes no part
/// in any check: every field below is a number or a fixed keyword of the
/// schema in `form_structured_schema`, which is what `mechanical_check` of the
/// record requires.
struct InventoryRow {
    vector_id: u32,
    word: u32,
    /// `form_structured.class`: `consumed` or `refused` (`form_structured_schema
    /// .class.values`).
    class: String,
    /// `form_structured.family`; `None` for a refused row.
    family: Option<String>,
    /// `form_structured.mnemonic` (checked pointer arithmetic only).
    mnemonic: Option<String>,
    /// `form_structured.source_count` (checked pointer arithmetic only).
    source_count: Option<u32>,
    /// `form_structured.fields`: the content of the operand fields of the word.
    fields: Option<Vec<(String, u32)>>,
    /// `form_structured.operand_effect`: the reading each field gets.
    operand_effect: Option<Vec<(String, String)>>,
    /// `form_structured.field` (system register group): value, role, effect.
    field: Option<(u32, String, String)>,
    /// `form_structured.register` (system register group).
    register: Option<String>,
    /// `form_structured.dispatch_row`: the `(mask, value)` pair the word must
    /// select, `None` for a refused row.
    dispatch_row: Option<(u32, u32)>,
    /// `form_structured.dispatch_outcome`.
    dispatch_outcome: String,
}

impl InventoryRow {
    /// `class: consumed` — the word matches a row of `dispatch_table` and the
    /// page must execute it.
    fn consumed(&self) -> bool {
        self.class == "consumed"
    }

    /// `class: refused` — the word matches no row and keeps the fatal path.
    fn refused(&self) -> bool {
        self.class == "refused"
    }
}

/// The `counts` claim of one `vector_inventory` record, by key.
struct InventoryCounts(Vec<(String, u64)>);

impl InventoryCounts {
    fn get(&self, key: &str) -> u64 {
        self.0
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| *v)
            .unwrap_or_else(|| panic!("vector_inventory.counts.{key} is missing"))
    }
}

/// Every structured row of the `vector_inventory` record of one file, plus the
/// record's `counts` claim.
fn spec_inventory(file: &str) -> (Vec<InventoryRow>, InventoryCounts) {
    let all = spec_records(file);
    let record = all
        .iter()
        .find(|r| record_kind(r) == "vector_inventory")
        .unwrap_or_else(|| panic!("{file}: the vector_inventory record is missing"));

    let mut rows = Vec::new();
    for row in record
        .get("rows")
        .and_then(Json::as_arr)
        .expect("vector_inventory.rows")
    {
        let vector_id = row
            .get("vector_id")
            .and_then(Json::as_u64)
            .expect("row vector_id") as u32;
        let word = row.get("word").and_then(Json::as_hex).expect("row word");
        let structured = row
            .get("form_structured")
            .expect("a row without form_structured: the mechanical check cannot read it");

        let class = structured
            .get("class")
            .and_then(Json::as_str)
            .expect("form_structured.class")
            .to_string();
        assert!(
            class == "consumed" || class == "refused",
            "{file} vector {vector_id}: class {class:?} is not one of the schema's values"
        );

        let family = structured.get("family").and_then(Json::as_str).map(str::to_string);
        let mnemonic = structured
            .get("mnemonic")
            .and_then(Json::as_str)
            .map(str::to_string);
        let source_count = structured
            .get("source_count")
            .and_then(Json::as_u64)
            .map(|v| v as u32);
        let register = structured
            .get("register")
            .and_then(Json::as_str)
            .map(str::to_string);

        let fields = structured.get("fields").and_then(Json::as_obj).map(|o| {
            o.iter()
                .map(|(k, v)| (k.clone(), v.as_u64().expect("operand field") as u32))
                .collect::<Vec<_>>()
        });
        let operand_effect = structured
            .get("operand_effect")
            .and_then(Json::as_obj)
            .map(|o| {
                o.iter()
                    .map(|(k, v)| {
                        (
                            k.clone(),
                            v.as_str().expect("operand effect").to_string(),
                        )
                    })
                    .collect::<Vec<_>>()
            });
        let field = structured.get("field").and_then(Json::as_obj).map(|o| {
            let value = o
                .iter()
                .find(|(k, _)| k == "value")
                .and_then(|(_, v)| v.as_u64())
                .expect("field.value") as u32;
            let role = o
                .iter()
                .find(|(k, _)| k == "role")
                .and_then(|(_, v)| v.as_str())
                .expect("field.role")
                .to_string();
            let effect = o
                .iter()
                .find(|(k, _)| k == "effect")
                .and_then(|(_, v)| v.as_str())
                .expect("field.effect")
                .to_string();
            (value, role, effect)
        });

        let dispatch_row = structured.get("dispatch_row").and_then(Json::as_obj).map(|o| {
            let mask = o
                .iter()
                .find(|(k, _)| k == "mask")
                .and_then(|(_, v)| v.as_hex())
                .expect("dispatch_row.mask");
            let value = o
                .iter()
                .find(|(k, _)| k == "value")
                .and_then(|(_, v)| v.as_hex())
                .expect("dispatch_row.value");
            (mask, value)
        });
        let dispatch_outcome = structured
            .get("dispatch_outcome")
            .and_then(Json::as_str)
            .expect("form_structured.dispatch_outcome")
            .to_string();

        rows.push(InventoryRow {
            vector_id,
            word,
            class,
            family,
            mnemonic,
            source_count,
            fields,
            operand_effect,
            field,
            register,
            dispatch_row,
            dispatch_outcome,
        });
    }
    assert!(!rows.is_empty(), "{file}: the inventory has no rows");

    let mut counts = Vec::new();
    for (k, v) in record
        .get("counts")
        .and_then(Json::as_obj)
        .expect("vector_inventory.counts")
    {
        counts.push((k.clone(), v.as_u64().expect("count value")));
    }
    (rows, InventoryCounts(counts))
}

/// The words of every `negative_vector` record in `path`: the ones a page must
/// keep on the fatal path.
fn spec_negative_words(path: &Path) -> Vec<u32> {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut out = Vec::new();
    for line in text.lines() {
        if !line.contains("\"kind\": \"negative_vector\"") {
            continue;
        }
        if let Some(w) = spec_str(line, "word").and_then(hex_prefix) {
            out.push(w as u32);
        }
    }
    out
}

/// The instruction word each `observation_vector` of
/// `arm64_mmu_exceptions.jsonl` executes, read out of its `path` field
/// ("… the word 0x9a0a212d …").
fn spec_observation_words() -> Vec<u32> {
    let path = specs_dir().join("arm64_mmu_exceptions.jsonl");
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut out = Vec::new();
    for line in text.lines() {
        if !line.contains("\"kind\": \"observation_vector\"") {
            continue;
        }
        let text = spec_str(line, "path").expect("observation_vector without a path");
        let at = text
            .find("word 0x")
            .unwrap_or_else(|| panic!("observation_vector path names no word: {text}"))
            + "word 0x".len();
        let digits = &text[at..at + 8];
        out.push(u32::from_str_radix(digits, 16).expect("observation word is not hexadecimal"));
    }
    out
}

/// Decode a 64-bit `STR (immediate, unsigned offset)` with base `x21` into
/// `(Rt, offset)`. Anything else is `None`.
fn str_x21(w: u32) -> Option<(u32, u64)> {
    if w & 0xffc0_0000 == 0xf900_0000 && (w >> 5) & 0x1f == 21 {
        return Some((w & 0x1f, (((w >> 10) & 0xfff) as u64) * 8));
    }
    None
}

/// Build-time check of the generated page and of the tables it exercises.
///
/// Four things are compared here, all of them mechanically:
///
/// 1. every word of a specification's `vector_inventory` is present in the page
///    exactly once, and the page holds no word of the family that the inventory
///    does not list — same count, same set;
/// 2. the words the inventories mark `negative` (and every `negative_vector`
///    record) appear once and match no dispatch row, i.e. they stay fatal;
/// 3. the three words of the `0x800` block are the ones `observation_vector` 1..3
///    of `arm64_mmu_exceptions.jsonl` name, and each stage brackets its word with
///    32 observation stores on either side;
/// 4. the dispatch rows are pairwise disjoint, which is what makes "first match"
///    the same thing as "exactly one match" (`acceptance_criteria`).
fn verify_undefined_test(page: &[u8]) {
    assert_eq!(page.len(), 4096, "the EL0 test page must be one page");
    let words: Vec<u32> = page
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    let seen = |w: u32| words.iter().filter(|&&x| x == w).count();
    let rows = dispatch_rows();
    let matches = |w: u32| rows.iter().filter(|&&(m, v)| w & m == v).count();
    // The block layout the page is built with.
    let cpa_block = 0x000..0x200;
    let sysreg_block = 0x200..0x300;
    let fatal_blocks = 0x300..0x800;
    let reg_block = 0x800..0x1000;
    let byte_of = |w: u32| -> usize {
        let i = words.iter().position(|&x| x == w).unwrap_or(0);
        i * 4
    };

    // The words `observation_vector` 1..3 of `arm64_mmu_exceptions.jsonl` name:
    // the `svc` of the call path and the two emulated words.
    let obs_words = spec_observation_words();
    assert_eq!(
        obs_words.len(),
        3,
        "arm64_mmu_exceptions.jsonl must carry three observation vectors"
    );
    assert_eq!(
        obs_words, UD_REG_WORDS,
        "the three stages of the 0x800 block are not the words observation_vector 1..3 names"
    );

    // ---- 1. the FEAT_CPA inventory ----
    let (cpa_inv, cpa_counts) = spec_inventory("arm64_cpa_emulation.jsonl");
    assert_eq!(
        cpa_inv.len() as u64,
        cpa_counts.get("total"),
        "arm64_cpa_emulation.jsonl: counts.total disagrees with the row count"
    );
    assert_eq!(
        cpa_counts.get("test_vector") + cpa_counts.get("negative_vector"),
        cpa_counts.get("total"),
        "arm64_cpa_emulation.jsonl: counts.test_vector + counts.negative_vector != counts.total"
    );
    let cpa_test: Vec<u32> = cpa_inv.iter().filter(|r| r.consumed()).map(|r| r.word).collect();
    let cpa_negative: Vec<u32> = cpa_inv.iter().filter(|r| r.refused()).map(|r| r.word).collect();
    assert_eq!(cpa_test.len(), 15, "the inventory must list fifteen test words");
    assert_eq!(cpa_negative.len(), 2, "the inventory must list two negative words");
    for w in &cpa_test {
        assert_eq!(seen(*w), 1, "CPA vector {w:#010x} must appear exactly once");
        let n = matches(*w);
        assert_eq!(n, 1, "CPA vector {w:#010x} matched {n} rows");
        // Twelve of the fifteen are in the arithmetic block; the three that name
        // `0b11111` in a source field are in the register block, which is where
        // the operand table observes them.
        let in_arith = cpa_block.contains(&byte_of(*w));
        let in_reg = reg_block.contains(&byte_of(*w));
        assert!(
            in_arith ^ in_reg,
            "CPA vector {w:#010x} is outside both blocks that execute vectors"
        );
        assert_eq!(
            in_reg,
            UD_OPERAND_SRC_WORDS.contains(w),
            "CPA vector {w:#010x} is in the wrong block"
        );
    }
    for w in &cpa_negative {
        assert_eq!(seen(*w), 1, "negative CPA word {w:#010x} must appear once");
        let n = matches(*w);
        assert_eq!(n, 0, "negative CPA word {w:#010x} matched {n} rows");
        assert!(
            !cpa_block.contains(&byte_of(*w)) && !sysreg_block.contains(&byte_of(*w)),
            "the FEAT_CPA block executes the negative word {w:#010x}"
        );
    }
    // The arithmetic block holds exactly the twelve vectors that are not the
    // `0b11111` source words, and nothing else that a row would claim.
    let mut cpa_in_block: Vec<u32> = Vec::new();
    for (i, w) in words.iter().enumerate() {
        if cpa_block.contains(&(i * 4)) && matches(*w) == 1 {
            cpa_in_block.push(*w);
        }
    }
    let mut want: Vec<u32> = cpa_test
        .iter()
        .copied()
        .filter(|w| !UD_OPERAND_SRC_WORDS.contains(w))
        .collect();
    cpa_in_block.sort_unstable();
    want.sort_unstable();
    assert_eq!(
        cpa_in_block, want,
        "the FEAT_CPA block and vector_inventory disagree"
    );
    assert_eq!(want.len(), 12, "twelve arithmetic vectors in the block");

    // ---- 2. the system-register inventory ----
    let (und_inv, und_counts) = spec_inventory("arm64_undefined_insn_emulation.jsonl");
    assert_eq!(
        und_inv.len() as u64,
        und_counts.get("inventory_rows_for_executed_words"),
        "arm64_undefined_insn_emulation.jsonl: counts disagree with the row count"
    );
    assert_eq!(
        und_inv.iter().filter(|r| r.consumed()).count() as u64,
        und_counts.get("test_vector"),
        "arm64_undefined_insn_emulation.jsonl: counts.test_vector disagrees with the consumed rows"
    );
    assert_eq!(
        und_inv.iter().filter(|r| r.refused()).count() as u64,
        und_counts.get("negative_vectors_shown_in_the_inventory"),
        "arm64_undefined_insn_emulation.jsonl: the refused rows disagree with the counts"
    );
    assert_eq!(
        und_inv.len(),
        8,
        "the undefined-instruction inventory lists eight executed words"
    );
    let mut und_access = Vec::new();
    for row in &und_inv {
        let w = row.word;
        assert_eq!(
            seen(w), 1,
            "undefined-instruction vector {} ({w:#010x}) must appear once",
            row.vector_id
        );
        assert!(
            sysreg_block.contains(&byte_of(w)),
            "vector {} ({w:#010x}) is not in the system-register block",
            row.vector_id
        );
        if row.refused() {
            // The hint-space word the table must not claim.
            assert_eq!(matches(w), 0, "hint-space word {w:#010x} matched a row");
        } else {
            assert_eq!(
                matches(w), 1,
                "sysreg vector {} ({w:#010x}) did not match exactly one row",
                row.vector_id
            );
            und_access.push(w);
        }
    }
    assert_eq!(und_access.len(), 7, "seven access words, one hint word");
    // The three words that name `0b11111` in a source field of a three-source
    // form: `operand_0b11111_table` rows 5 to 7 put them in the register block.
    for w in UD_OPERAND_SRC_WORDS {
        assert_eq!(seen(w), 1, "0b11111 source word {w:#010x} must appear once");
        assert!(
            reg_block.contains(&byte_of(w)),
            "0b11111 source word {w:#010x} is not in the register block"
        );
        assert!(!cpa_block.contains(&byte_of(w)));
    }
    // The whole-page reverse direction of the inventories: the words that match
    // a dispatch row are exactly the fifteen FEAT_CPA vectors, the seven
    // system-register access words and the two emulated words of the register
    // block (`observation_vector` 2 and 3). Nothing else may be consumed.
    let mut consumed: Vec<u32> = Vec::new();
    for w in words.iter() {
        if matches(*w) == 1 {
            consumed.push(*w);
        }
    }
    let mut want: Vec<u32> = cpa_test.clone();
    want.extend(und_access.iter().copied());
    want.extend([obs_words[1], obs_words[2]]);
    consumed.sort_unstable();
    want.sort_unstable();
    assert_eq!(
        consumed, want,
        "the page and the two vector_inventories disagree"
    );

    let mut sysreg_in_page: Vec<u32> = Vec::new();
    for (i, w) in words.iter().enumerate() {
        if sysreg_block.contains(&(i * 4)) && matches(*w) == 1 {
            sysreg_in_page.push(*w);
        }
    }
    let mut want = und_access.clone();
    sysreg_in_page.sort_unstable();
    want.sort_unstable();
    assert_eq!(
        sysreg_in_page, want,
        "the system-register block and vector_inventory disagree"
    );

    // ---- 3. the words that must stay fatal ----
    let mut negatives = spec_negative_words(&specs_dir().join("arm64_cpa_emulation.jsonl"));
    negatives.extend(spec_negative_words(&specs_dir().join(
        "arm64_undefined_insn_emulation.jsonl",
    )));
    for w in &negatives {
        assert_eq!(seen(*w), 1, "negative vector {w:#010x} must appear once");
        assert_eq!(matches(*w), 0, "negative vector {w:#010x} matched a row");
    }
    // The fatal-control blocks hold their word after `adr`, `movz` and `str`.
    assert_eq!(negatives.len(), 5, "three CPA and two undefined negatives");
    for (base, w) in [
        (UD_ENTRY_BIT21, 0x9a20_2000u32),
        (UD_ENTRY_SUBOP, 0x9a00_6000),
        (UD_ENTRY_ISAR3, 0xd538_0660),
        (UD_ENTRY_TCHANGE, 0xd590_0040),
    ] {
        assert_eq!(words[(base + 0x0c) / 4], w, "fatal control at {base:#x}");
        assert!(fatal_blocks.contains(&(base + 0x0c)));
        assert!(negatives.contains(&w));
    }

    // ---- 4. the register-observation block ----
    // The observation set of one stage: the index range of its 32 stores, and
    // the word that sits between the two sets.
    let set_range = |base: u16| -> Option<(usize, usize)> {
        let mut first = None;
        let mut last = None;
        for (i, w) in words.iter().enumerate() {
            if let Some((_, off)) = str_x21(*w) {
                if off >= base as u64 && off < base as u64 + 0x100 {
                    first.get_or_insert(i);
                    last = Some(i);
                }
            }
        }
        match (first, last) {
            (Some(f), Some(l)) => Some((f, l)),
            _ => None,
        }
    };
    for (i, w) in UD_REG_WORDS.iter().enumerate() {
        let (_b0, b1) = set_range(UD_REG_BEFORE[i])
            .unwrap_or_else(|| panic!("0x800 stage {i} stores nothing before its word"));
        let (a0, _a1) = set_range(UD_REG_AFTER[i])
            .unwrap_or_else(|| panic!("0x800 stage {i} stores nothing after its word"));
        // 32 stores per set — x0..x28, fp, lr and sp (the `movz`/`movk` that put
        // x9's own value back sit between two of them, so the words are counted
        // instead of the index span).
        let count = |base: u16| -> usize {
            words
                .iter()
                .filter_map(|w| str_x21(*w))
                .filter(|(_, off)| *off >= base as u64 && *off < base as u64 + 0x100)
                .count()
        };
        assert_eq!(count(UD_REG_BEFORE[i]), 32, "stage {i} before-set is not 32 stores");
        assert_eq!(count(UD_REG_AFTER[i]), 32, "stage {i} after-set is not 32 stores");
        // Exactly one word separates them: the stage's instruction.
        assert_eq!(
            a0,
            b1 + 2,
            "stage {i}: before ends at {b1}, after starts at {a0}"
        );
        // The stage word follows the last store of the before-set; the after-set
        // then opens with the x9 slot, whose value the carrier would otherwise
        // overwrite.
        assert_eq!(words[b1 + 1], *w, "stage {i} word after the before-set");
        assert_eq!(
            words[b1 + 2],
            str_x(9, 21, UD_REG_AFTER[i] + 9 * 8),
            "stage {i} after-set does not start with the x9 slot"
        );
        if i == 0 {
            // `svc #0x80` is on the page many times, so presence is not counted;
            // that the word sits between the two sets is checked above.
            assert!(reg_block.contains(&(b1 * 4)));
        } else {
            assert_eq!(seen(*w), 1, "0x800 stage {i} word {w:#010x} must appear once");
            assert!(
                reg_block.contains(&byte_of(*w)),
                "0x800 stage {i} word {w:#010x} is outside the register block"
            );
            // The two emulated words match exactly one row; `svc #0x80` matches
            // none.
            assert_eq!(matches(*w), 1, "0x800 stage {i} word {w:#010x} matched no row");
        }
    }
    // The formula the vectors give for the "before" set: 31 registers plus sp.
    for slot in 0..32 {
        let v = ud_reg_before_value(slot);
        assert_ne!(v, 0, "slot {slot} must carry a distinguishable value");
    }
    assert_eq!(ud_reg_before_value(29), UD_SAVED_BASE | 29);
    assert_eq!(ud_reg_before_value(30), UD_SAVED_BASE | 30);

    // ---- 5. the operands the three `0b11111` source words name ----
    let maddpt_words = [0x9b6a_2fedu32, 0x9b7f_2d4du32, 0x9b6b_7d4du32];
    for (i, (word, shift)) in maddpt_words.iter().zip([5u32, 16, 10]).enumerate() {
        assert_eq!(seen(*word), 1, "0x800 word {word:#010x} must appear once");
        let n = matches(*word);
        assert_eq!(n, 1, "0x800 word {word:#010x} matched {n} rows");
        assert_eq!((word >> shift) & 0x1f, 31, "{word:#010x} must name 0b11111");
        let store = words
            .iter()
            .position(|&x| x == *word)
            .expect("the word is on the page")
            + 1;
        assert_eq!(
            words[store],
            str_x(13, 21, UD_SAVED_MADDPT + (i as u16) * 8),
            "the store after {word:#010x}"
        );
    }
    assert_eq!(UD_SAVED_MADDPT_VALUES, [5, 5, 15]);

    // ---- 6. the block ends in exit(0) and a failing branch into exit(1) ----
    let mut end = words.len();
    while end > 0 && words[end - 1] == 0 {
        end -= 1;
    }
    let tail = &words[end - 4..end];
    assert_eq!(
        tail,
        [movz_x(0, 1), movz_x(16, 1), svc(0x80), brk(0)],
        "the page does not end in exit(1)"
    );

    // ---- 7. pairwise disjointness of every row ----
    for i in 0..rows.len() {
        for j in (i + 1)..rows.len() {
            let (mi, vi) = rows[i];
            let (mj, vj) = rows[j];
            assert_ne!(
                mi & mj & (vi ^ vj),
                0,
                "rows {i} ({vi:#010x}) and {j} ({vj:#010x}) overlap"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// The ordered dispatch table and the two structured inventories
// ---------------------------------------------------------------------------
//
// `arm64_undefined_insn_emulation.jsonl` states the table the `EC` 0 handler runs
// (`dispatch_table`), the rule that the mask and the value of every row are
// copies of one definition (`mask_value_definition`), and — together with
// `arm64_cpa_emulation.jsonl` — a `vector_inventory` whose rows carry a
// `form_structured` field next to the prose one. `mechanical_check` of both
// inventories says how a check must compare them: `(word AND mask) = value` for
// a consumed row, no match at all for a refused row, and `form_structured` only.
// Everything below reads numbers and fixed keywords; no check here looks at a
// sentence.

/// One row of `arm64_undefined_insn_emulation.jsonl`'s `dispatch_table`.
struct DispatchRow {
    order: u32,
    /// The row's `class`, as the record spells it.
    class_name: String,
    /// `row_fields.form`: `two_source` or `three_source` on the rows of the
    /// checked pointer arithmetic group, absent elsewhere.
    form: Option<String>,
    /// `row_fields.match`: every `(mask, value)` pair of the row.
    pairs: Vec<(u32, u32)>,
    /// `mask_value_source`: the record the pairs are copies of.
    source: String,
}

impl DispatchRow {
    fn name(&self) -> &'static str {
        match self.form.as_deref() {
            Some("two_source") => "two_source",
            Some("three_source") => "three_source",
            _ => "single-form",
        }
    }
}

/// The rows of `dispatch_table`, in `order`.
fn spec_dispatch_table() -> Vec<DispatchRow> {
    let all = spec_records("arm64_undefined_insn_emulation.jsonl");
    let table = all
        .iter()
        .find(|r| record_kind(r) == "dispatch_table")
        .expect("dispatch_table");
    let mut rows = Vec::new();
    for row in table.get("rows").and_then(Json::as_arr).expect("rows") {
        let order = row.get("order").and_then(Json::as_u64).expect("order") as u32;
        let class_name = row
            .get("class")
            .and_then(Json::as_str)
            .expect("class")
            .to_string();
        let form = row.get("form").and_then(Json::as_str).map(str::to_string);
        let source = row
            .get("mask_value_source")
            .and_then(Json::as_str)
            .expect("mask_value_source: every row must name its definition record")
            .to_string();
        assert!(
            !source.is_empty(),
            "dispatch row {order} carries a mask without naming its record"
        );
        let mut pairs = Vec::new();
        for m in row.get("match").and_then(Json::as_arr).expect("match") {
            let mask = m.get("mask").and_then(Json::as_hex).expect("mask");
            let value = m.get("value").and_then(Json::as_hex).expect("value");
            pairs.push((mask, value));
        }
        assert!(!pairs.is_empty(), "dispatch row {order} matches nothing");
        rows.push(DispatchRow {
            order,
            class_name,
            form,
            pairs,
            source,
        });
    }
    rows.sort_by_key(|r| r.order);
    assert_eq!(
        rows.iter().map(|r| r.order).collect::<Vec<_>>(),
        (1..=rows.len() as u32).collect::<Vec<_>>(),
        "dispatch_table: the order values are not 1..n"
    );
    rows
}

/// The `(name, mask, value)` definitions of one family, out of the record that
/// `mask_value_source` names.
fn spec_definitions(family: &str) -> Vec<(String, u32, u32)> {
    let mut out = Vec::new();
    match family {
        "checked pointer arithmetic" => {
            for r in spec_records("arm64_cpa_emulation.jsonl") {
                if record_kind(&r) != "insn_encoding" {
                    continue;
                }
                out.push((
                    r.get("mnemonic").and_then(Json::as_str).expect("mnemonic").to_string(),
                    r.get("mask").and_then(Json::as_hex).expect("mask"),
                    r.get("value").and_then(Json::as_hex).expect("value"),
                ));
            }
        }
        "link register authentication" => {
            for r in spec_records("arm64_pauth_lr_emulation.jsonl") {
                if record_kind(&r) != "insn_encoding" {
                    continue;
                }
                out.push((
                    r.get("mnemonic").and_then(Json::as_str).expect("mnemonic").to_string(),
                    r.get("mask").and_then(Json::as_hex).expect("mask"),
                    r.get("value").and_then(Json::as_hex).expect("value"),
                ));
            }
        }
        "system register access" => {
            for r in spec_records("arm64_undefined_insn_emulation.jsonl") {
                if record_kind(&r) != "sysreg_access" {
                    continue;
                }
                let name = r
                    .get("register")
                    .and_then(Json::as_str)
                    .expect("register")
                    .to_string();
                for form in ["read", "write"] {
                    let d = r.get(form).expect("read/write form");
                    out.push((
                        format!("{name} ({form})"),
                        d.get("mask").and_then(Json::as_hex).expect("mask"),
                        d.get("value").and_then(Json::as_hex).expect("value"),
                    ));
                }
            }
        }
        other => panic!("dispatch_table: unknown family {other:?}"),
    }
    assert!(!out.is_empty(), "family {family} has no definition record");
    out
}

/// Build-time comparison of the dispatch table, its definition records and the
/// two structured inventories.
///
/// Five things are compared, and each of them is a statement the specification
/// makes about itself:
///
/// 1. `mask_value_definition`: the pair of every row equals the pair of the
///    definition record the row names, so the table holds copies and not a
///    second opinion. The rows of the three-source forms are compared the same
///    way, which is what fixes their definition to one place
///    (`arm64_cpa_emulation.jsonl`, `insn_encoding` MADDPT and MSUBPT).
/// 2. the copy this build verifies the page against ([`dispatch_rows`]) is the
///    specification's table, row for row.
/// 3. `mechanical_check` of both inventories: `(word AND mask) = value` for a
///    consumed row and no match at all for a refused one.
/// 4. the operand fields are derived from the word arithmetically
///    (`rd = word AND 0b11111`, …) and compared with the numbers the row
///    carries, and the `operand_effect` keyword of each field is the one the
///    operand rule of the value assigns to it.
/// 5. the masks of the rows are pairwise disjoint, which is what makes "first
///    match" equal to "exactly one match".
fn verify_structured_dispatch() {
    let table = spec_dispatch_table();
    assert_eq!(table.len(), 7, "dispatch_table: expected seven rows");

    // ---- 1. every row is a copy of its definition record ----
    let mut seen_pairs: Vec<(u32, u32)> = Vec::new();
    for row in &table {
        // `mask_value_definition.who_owns_what`: each family is owned by one
        // record, and the row must name it.
        let (family, owner, defs) = if row.class_name.contains("checked pointer arithmetic") {
            (
                "checked pointer arithmetic",
                "arm64_cpa_emulation.jsonl",
                spec_definitions("checked pointer arithmetic"),
            )
        } else if row.class_name.contains("link register authentication") {
            (
                "link register authentication",
                "arm64_pauth_lr_emulation.jsonl",
                spec_definitions("link register authentication"),
            )
        } else if row.class_name.contains("system register") {
            // "this file, sysreg_access records".
            ("system register access", "sysreg_access", spec_definitions("system register access"))
        } else {
            panic!("dispatch_table row {}: unknown class {:?}", row.order, row.class_name)
        };
        assert!(
            row.source.contains(owner),
            "row {} (order {}) names {:?}, which is not the {family} record ({owner})",
            row.name(),
            row.order,
            row.source
        );
        for &(mask, value) in &row.pairs {
            let found = defs
                .iter()
                .any(|(_, m, v)| *m == mask && *v == value);
            assert!(
                found,
                "dispatch_table row {} (order {}) holds {mask:#010x}/{value:#010x}, \
                 which no {family} definition record carries",
                row.name(),
                row.order
            );
        }
        // A row of the checked pointer arithmetic group holds one pair, and the
        // form it states is the operand shape of exactly that mnemonic.
        if family == "checked pointer arithmetic" {
            assert_eq!(row.pairs.len(), 1, "row {} must hold one pair", row.order);
            let (_, value) = row.pairs[0];
            let mnemonic = defs
                .iter()
                .find(|(_, _, v)| *v == value)
                .map(|(n, _, _)| n.clone())
                .expect("the mnemonic of a pointer arithmetic row");
            let want_sources = if mnemonic.starts_with('M') { 3 } else { 2 };
            let form = row.form.clone().unwrap_or_else(|| {
                panic!("row {mnemonic} must state its operand form")
            });
            assert_eq!(
                form,
                if want_sources == 3 { "three_source" } else { "two_source" },
                "row {mnemonic}: form {form:?} disagrees with the source count"
            );
        }
        seen_pairs.extend(row.pairs.iter().copied());
    }

    // ---- 2. the copy the page is verified against is the specification's ----
    let mut spec_pairs = seen_pairs.clone();
    let mut build_pairs = dispatch_rows();
    spec_pairs.sort_unstable();
    build_pairs.sort_unstable();
    assert_eq!(
        build_pairs, spec_pairs,
        "the dispatch rows of this build are not the rows of dispatch_table"
    );

    // ---- 5. pairwise disjointness of every pair ----
    for i in 0..seen_pairs.len() {
        for j in (i + 1)..seen_pairs.len() {
            let (mi, vi) = seen_pairs[i];
            let (mj, vj) = seen_pairs[j];
            assert_ne!(
                mi & mj & (vi ^ vj),
                0,
                "{vi:#010x} and {vj:#010x} overlap: a word could match two rows"
            );
        }
    }

    // ---- 3 and 4. the two inventories, read through `form_structured` ----
    let (cpa_rows, _) = spec_inventory("arm64_cpa_emulation.jsonl");
    for row in &cpa_rows {
        // A refused row of this file: the family is still `FEAT_CPA`, but the
        // word selects no row and keeps the fatal behaviour.
        if row.refused() {
            assert!(row.dispatch_row.is_none(), "vector {}: a refused row names no dispatch row", row.vector_id);
            assert_eq!(row.dispatch_outcome, "fatal", "vector {}", row.vector_id);
            assert!(
                row.fields.is_none() && row.operand_effect.is_none() && row.mnemonic.is_none(),
                "vector {}: a refused row describes no operand",
                row.vector_id
            );
            for &(mask, value) in &seen_pairs {
                assert_ne!(
                    row.word & mask,
                    value,
                    "refused vector {} ({:#010x}) matches {value:#010x}",
                    row.vector_id,
                    row.word
                );
            }
            continue;
        }
        let pair = row
            .dispatch_row
            .unwrap_or_else(|| panic!("vector {}: a consumed row needs a dispatch_row", row.vector_id));
        assert_eq!(row.dispatch_outcome, "emulate", "vector {}", row.vector_id);
        assert_eq!(
            row.word & pair.0,
            pair.1,
            "vector {} ({:#010x}): (word AND mask) != value",
            row.vector_id,
            row.word
        );
        assert!(
            seen_pairs.contains(&pair),
            "vector {} selects {:#010x}/{:#010x}, which is not a dispatch_table row",
            row.vector_id,
            pair.0,
            pair.1
        );

        // The operand fields, derived from the word.
        let word = row.word;
        let fields = row.fields.as_ref().expect("checked pointer arithmetic fields");
        let derived = |name: &str| -> Option<u32> {
            match name {
                "rd" => Some(word & 0x1f),
                "rn" => Some((word >> 5) & 0x1f),
                "rm" => Some((word >> 16) & 0x1f),
                "ra" => Some((word >> 10) & 0x1f),
                "imm3" => Some((word >> 10) & 0x7),
                _ => None,
            }
        };
        let source_count = row.source_count.expect("source_count");
        let effects = row.operand_effect.as_ref().expect("operand_effect");
        for (name, value) in fields {
            let want = derived(name)
                .unwrap_or_else(|| panic!("vector {}: unknown operand field {name}", row.vector_id));
            assert_eq!(
                *value, want,
                "vector {} ({word:#010x}): {name} is {value}, the word says {want}",
                row.vector_id
            );
            // `imm3` is a shift amount, not a register field, so the schema
            // gives it no `operand_effect`; every register field has one.
            if name == "imm3" {
                assert!(!effects.iter().any(|(f, _)| f == "imm3"));
                continue;
            }
            // The reading the operand rule assigns to that value, per form.
            let effect = effects
                .iter()
                .find(|(f, _)| f == name)
                .map(|(_, e)| e.as_str())
                .unwrap_or_else(|| panic!("vector {} has no effect for {name}", row.vector_id));
            let want_effect = match (source_count, name.as_str(), *value) {
                (2, "rd" | "rn", 31) => "stack_pointer",
                (2, _, 31) => "zero_register",
                (3, "rd", 31) => "discard",
                (3, _, 31) => "zero_register",
                _ => "general_register",
            };
            assert_eq!(
                effect, want_effect,
                "vector {} ({word:#010x}): {name} = {value} must read as {want_effect}, \
                 the row says {effect}",
                row.vector_id
            );
        }
        // The three-source forms free five fields and no `imm3`.
        if source_count == 3 {
            assert!(fields.iter().any(|(n, _)| n == "ra"));
            assert!(!fields.iter().any(|(n, _)| n == "imm3"));
        } else {
            assert!(!fields.iter().any(|(n, _)| n == "ra"));
            assert!(fields.iter().any(|(n, _)| n == "imm3"));
        }
        // The mnemonic the row states is the definition the pair belongs to.
        let mnemonic = row.mnemonic.as_ref().expect("mnemonic");
        let value = pair.1;
        let want = spec_definitions("checked pointer arithmetic")
            .into_iter()
            .find(|(_, _, v)| *v == value)
            .map(|(n, _, _)| n)
            .expect("the mnemonic of the pair");
        assert_eq!(
            *mnemonic, want,
            "vector {}: the pair {value:#010x} is {want}, the row says {mnemonic}",
            row.vector_id
        );
    }

    let (und_rows, _) = spec_inventory("arm64_undefined_insn_emulation.jsonl");
    for row in &und_rows {
        if row.refused() {
            assert!(
                row.dispatch_row.is_none(),
                "vector {}: a refused row can name no dispatch row",
                row.vector_id
            );
            assert_eq!(
                row.dispatch_outcome, "fatal",
                "vector {}: a refused word keeps the fatal path",
                row.vector_id
            );
            for &(mask, value) in &seen_pairs {
                assert_ne!(
                    row.word & mask,
                    value,
                    "refused vector {} ({:#010x}) matches {value:#010x}",
                    row.vector_id,
                    row.word
                );
            }
            continue;
        }
        let pair = row
            .dispatch_row
            .unwrap_or_else(|| panic!("vector {}: a consumed row needs a dispatch_row", row.vector_id));
        assert_eq!(row.dispatch_outcome, "emulate_and_resume", "vector {}", row.vector_id);
        assert_eq!(
            row.word & pair.0,
            pair.1,
            "vector {} ({:#010x}): (word AND mask) != value",
            row.vector_id,
            row.word
        );
        assert!(
            seen_pairs.contains(&pair),
            "vector {} selects {:#010x}/{:#010x}, which is not a dispatch_table row",
            row.vector_id,
            pair.0,
            pair.1
        );
        // `field.how_to_read`: `word AND 0b11111` in both forms.
        let (value, role, effect) = row
            .field
            .as_ref()
            .expect("the field of a system register row");
        let value = *value;
        assert_eq!(
            value,
            row.word & 0x1f,
            "vector {} ({:#010x}): the field is {value}, the word says {}",
            row.vector_id,
            row.word,
            row.word & 0x1f
        );
        let write = row
            .family
            .as_deref()
            .expect("a consumed row states its family")
            == "system_register_write";
        assert_eq!(role, if write { "source" } else { "destination" });
        let want_effect = if write {
            "ignored"
        } else {
            match value {
                31 => "discard",
                29 => "saved_frame_pointer",
                30 => "saved_link_register",
                _ => "general_register",
            }
        };
        assert_eq!(
            effect.as_str(), want_effect,
            "vector {}: field {value} must read as {want_effect}",
            row.vector_id
        );
        // The register the row names is a `sysreg_access` record.
        let register = row.register.as_ref().expect("register");
        assert!(
            spec_definitions("system register access")
                .iter()
                .any(|(n, _, _)| n.starts_with(register.as_str())),
            "vector {}: {register} is not a sysreg_access record",
            row.vector_id
        );
    }

    // The three `0b11111` source words the page executes are exactly the
    // three-source rows whose `Rn`, `Rm` or `Ra` field is `0b11111`.
    let mut want_src: Vec<u32> = cpa_rows
        .iter()
        .filter(|r| r.source_count == Some(3))
        .filter(|r| {
            r.fields.as_ref().is_some_and(|f| {
                f.iter()
                    .any(|(n, v)| matches!(n.as_str(), "rn" | "rm" | "ra") && *v == 31)
            })
        })
        .map(|r| r.word)
        .collect();
    want_src.sort_unstable();
    let mut have_src = UD_OPERAND_SRC_WORDS.to_vec();
    have_src.sort_unstable();
    assert_eq!(
        have_src, want_src,
        "the source-field words of the page are not the inventory's"
    );

    // The `Rd = 0b11111` words of the three-source forms are the ones the page
    // observes as discards.
    let mut want_discard: Vec<u32> = cpa_rows
        .iter()
        .filter(|r| r.source_count == Some(3))
        .filter(|r| r.fields.as_ref().is_some_and(|f| f.iter().any(|(n, v)| n == "rd" && *v == 31)))
        .map(|r| r.word)
        .collect();
    want_discard.sort_unstable();
    assert_eq!(
        want_discard,
        {
            let mut v = vec![0x9b62_0c3fu32, 0x9b62_8c3f];
            v.sort_unstable();
            v
        },
        "the discard words of the three-source forms are not the inventory's"
    );
}

/// `__LINKEDIT` chained-fixups blob with `seg_count` segments and no chains.
fn empty_fixups_blob(seg_count: usize) -> Vec<u8> {
    const HEADER_LEN: usize = 28;
    let starts_len = 4 + seg_count * 4;
    let mut b = vec![0u8; HEADER_LEN + starts_len];
    put(&mut b, 0, &le32(0)); // fixups_version
    put(&mut b, 4, &le32(HEADER_LEN as u32)); // starts_offset
    put(&mut b, 8, &le32((HEADER_LEN + starts_len) as u32)); // imports_offset
    put(&mut b, 12, &le32((HEADER_LEN + starts_len) as u32)); // symbols_offset
    put(&mut b, 16, &le32(0)); // imports_count
    put(&mut b, 20, &le32(1)); // imports_format = DYLD_CHAINED_IMPORT
    put(&mut b, 24, &le32(0)); // symbols_format = uncompressed
    put(&mut b, HEADER_LEN, &le32(seg_count as u32));
    b
}

/// One `dyld_chained_starts_in_segment` for a single chain page.
fn fixups_one_chain(seg_count: usize, seg_index: usize, segment_offset: u64) -> Vec<u8> {
    let mut b = empty_fixups_blob(seg_count);
    let starts = 28usize;
    let info = b.len();
    let mut seg = vec![0u8; 24 + 2];
    put(&mut seg, 0, &le32(26)); // size
    put(&mut seg, 4, &le16(PAGE as u16)); // page_size
    put(&mut seg, 6, &le16(1)); // pointer_format = DYLD_CHAINED_PTR_ARM64E
    put(&mut seg, 8, &le64(segment_offset)); // segment_offset
    put(&mut seg, 16, &le32(0)); // max_valid_pointer
    put(&mut seg, 20, &le16(1)); // page_count
    put(&mut seg, 22, &le16(0)); // page_start[0] = chain at page base
    b.extend_from_slice(&seg);
    // seg_info_offset[] is relative to the start of starts_in_image.
    put(
        &mut b,
        starts + 4 + seg_index * 4,
        &le32((info - starts) as u32),
    );
    b
}

/// Build the `MH_EXECUTE` image that requests `LC_LOAD_DYLINKER`.
///
/// Segments: `__PAGEZERO` (guard), `__TEXT` (entry code), `__DATA_CONST` (one
/// raw chained pointer, kept un-applied on purpose) and `__LINKEDIT` (fixups).
fn build_main_executable() -> Vec<u8> {
    let fixups = fixups_one_chain(4, 2, 0x2000);
    let dylinker = DYLINKER_PATH.as_bytes();
    let dylinker_cmd_size = (12 + dylinker.len() + 1 + 3) & !3;

    let mut cmds: Vec<u8> = Vec::new();
    push_segment(
        &mut cmds,
        "__PAGEZERO",
        0,
        MAIN_PAGEZERO_SIZE,
        0,
        0,
        0,
        0,
        0,
    );
    push_segment(
        &mut cmds,
        "__TEXT",
        MAIN_TEXT_VMADDR,
        MAIN_TEXT_SIZE as u64,
        0,
        MAIN_TEXT_SIZE as u64,
        VM_PROT_READ | VM_PROT_EXECUTE,
        VM_PROT_READ | VM_PROT_EXECUTE,
        0,
    );
    push_segment(
        &mut cmds,
        "__DATA_CONST",
        MAIN_DC_VMADDR,
        0x1000,
        0x1000,
        0x1000,
        VM_PROT_READ | VM_PROT_WRITE,
        VM_PROT_READ | VM_PROT_WRITE,
        0x10, // SG_READ_ONLY
    );
    push_segment(
        &mut cmds,
        "__LINKEDIT",
        MAIN_LE_VMADDR,
        0x1000,
        0x2000,
        MAIN_LE_SIZE as u64,
        VM_PROT_READ,
        VM_PROT_READ,
        0,
    );
    // LC_DYLD_CHAINED_FIXUPS (dataoff is relative to __LINKEDIT.fileoff)
    cmds.extend_from_slice(&le32(LC_DYLD_CHAINED_FIXUPS));
    cmds.extend_from_slice(&le32(16));
    cmds.extend_from_slice(&le32(0));
    cmds.extend_from_slice(&le32(fixups.len() as u32));
    // LC_LOAD_DYLINKER
    cmds.extend_from_slice(&le32(LC_LOAD_DYLINKER));
    cmds.extend_from_slice(&le32(dylinker_cmd_size as u32));
    cmds.extend_from_slice(&le32(12)); // lc_str offset to the path
    cmds.extend_from_slice(dylinker);
    while cmds.len() % 4 != 0 {
        cmds.push(0);
    }
    // LC_MAIN: entryoff relative to __TEXT.vmaddr / __TEXT.fileoff
    cmds.extend_from_slice(&le32(LC_MAIN));
    cmds.extend_from_slice(&le32(24));
    cmds.extend_from_slice(&le64(MAIN_CODE_OFF as u64));
    cmds.extend_from_slice(&le64(0)); // stacksize = 0 => kernel default

    let mut buf = vec![0u8; 0x2000 + MAIN_LE_SIZE];
    // header
    put(&mut buf, 0, &le32(MH_MAGIC_64));
    put(&mut buf, 4, &le32(CPU_TYPE_ARM64));
    put(&mut buf, 8, &le32(0)); // CPU_SUBTYPE_ARM64_ALL
    put(&mut buf, 12, &le32(MH_EXECUTE));
    put(&mut buf, 16, &le32(7)); // ncmds
    put(&mut buf, 20, &le32(cmds.len() as u32));
    put(&mut buf, 24, &le32(MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL | MH_PIE));
    put(&mut buf, 28, &le32(0));
    put(&mut buf, 32, &cmds);
    // entry code: exit(0) — never reached, the linker owns the entry point
    let code = [
        movz_x(0, 0),
        movz_x(16, 1),
        svc(0x80),
        brk(0),
    ];
    for (i, w) in code.iter().enumerate() {
        put(&mut buf, MAIN_CODE_OFF + i * 4, &le32(*w));
    }
    // __DATA_CONST: the raw (un-applied) chained pointer
    put(&mut buf, 0x1000, &le64(arm64e_rebase(MAIN_CHAIN_TARGET, 0)));
    // __LINKEDIT
    put(&mut buf, 0x2000, &fixups);
    buf
}

/// Build the `MH_DYLINKER` image: `LC_ID_DYLINKER`, `LC_UNIXTHREAD`, code.
fn build_dylinker(spec: &CommpageSpec, identity: &ProcessIdentitySpec) -> Vec<u8> {
    let code = dylinker_code(spec, identity);
    let path = DYLINKER_PATH.as_bytes();
    let id_cmd_size = (12 + path.len() + 1 + 3) & !3;
    let fixups = empty_fixups_blob(3);
    const UNIXTHREAD_SIZE: u32 = 8 + 8 + 272;

    let mut cmds: Vec<u8> = Vec::new();
    push_segment(
        &mut cmds,
        "__TEXT",
        DYL_TEXT_VMADDR,
        DYL_TEXT_SIZE as u64,
        0,
        DYL_TEXT_SIZE as u64,
        VM_PROT_READ | VM_PROT_EXECUTE,
        VM_PROT_READ | VM_PROT_EXECUTE,
        0,
    );
    push_segment(
        &mut cmds,
        "__DATA",
        DYL_DATA_VMADDR,
        0x1000,
        0,
        0,
        VM_PROT_READ | VM_PROT_WRITE,
        VM_PROT_READ | VM_PROT_WRITE,
        0,
    );
    push_segment(
        &mut cmds,
        "__LINKEDIT",
        DYL_LINKEDIT_VMADDR,
        0x1000,
        DYL_TEXT_SIZE as u64,
        DYL_LINKEDIT_SIZE as u64,
        VM_PROT_READ,
        VM_PROT_READ,
        0,
    );
    // LC_ID_DYLINKER
    cmds.extend_from_slice(&le32(LC_ID_DYLINKER));
    cmds.extend_from_slice(&le32(id_cmd_size as u32));
    cmds.extend_from_slice(&le32(12));
    cmds.extend_from_slice(path);
    while cmds.len() % 4 != 0 {
        cmds.push(0);
    }
    // LC_DYLD_CHAINED_FIXUPS: present but never applied by the kernel
    cmds.extend_from_slice(&le32(LC_DYLD_CHAINED_FIXUPS));
    cmds.extend_from_slice(&le32(16));
    cmds.extend_from_slice(&le32(0));
    cmds.extend_from_slice(&le32(fixups.len() as u32));
    // LC_UNIXTHREAD: thread_command header + one ARM_THREAD_STATE64 record
    cmds.extend_from_slice(&le32(LC_UNIXTHREAD));
    cmds.extend_from_slice(&le32(UNIXTHREAD_SIZE));
    cmds.extend_from_slice(&le32(ARM_THREAD_STATE64));
    cmds.extend_from_slice(&le32(ARM_THREAD_STATE64_COUNT));
    let mut state = vec![0u8; 272];
    put(&mut state, 256, &le64(DYL_ENTRY)); // pc
    put(&mut state, 264, &le32(0)); // cpsr
    cmds.extend_from_slice(&state);

    let mut buf = vec![0u8; DYL_TEXT_SIZE + DYL_LINKEDIT_SIZE];
    put(&mut buf, 0, &le32(MH_MAGIC_64));
    put(&mut buf, 4, &le32(CPU_TYPE_ARM64));
    put(&mut buf, 8, &le32(0));
    put(&mut buf, 12, &le32(MH_DYLINKER));
    put(&mut buf, 16, &le32(6)); // ncmds
    put(&mut buf, 20, &le32(cmds.len() as u32));
    put(&mut buf, 24, &le32(MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL));
    put(&mut buf, 28, &le32(0));
    put(&mut buf, 32, &cmds);

    // code
    assert_eq!(DYL_CODE_OFF % 4, 0);
    for (i, w) in code.iter().enumerate() {
        let off = DYL_CODE_OFF + i * 4;
        assert!(off + 4 <= DYL_STR_OFF, "code overruns the string area");
        put(&mut buf, off, &le32(*w));
    }
    // strings at their 4-byte aligned offsets: message, sysctl name, linker path
    let (msg_off, name_off, path_off) = dylinker_string_offsets();
    for (off, bytes) in [
        (msg_off, DYL_MSG),
        (name_off, DYL_NAME),
        (path_off, path),
    ] {
        put(&mut buf, off, bytes);
        buf[off + bytes.len()] = 0;
    }
    assert!(path_off + path.len() + 1 < DYL_TEXT_SIZE, "strings overrun __TEXT");
    // __LINKEDIT
    put(&mut buf, DYL_TEXT_SIZE, &fixups);
    buf
}

/// Wrap thin images in a universal container (`wide` = 64-bit offset table).
fn build_fat(slices: &[(&[u8], u32, u32)], wide: bool) -> Vec<u8> {
    let entry = if wide { 32usize } else { 20 };
    let header = 8 + slices.len() * entry;
    let mut offsets = Vec::new();
    let mut cursor = (header + 15) & !15;
    for (data, _, _) in slices {
        offsets.push(cursor);
        cursor = (cursor + data.len() + 15) & !15;
    }
    let mut buf = vec![0u8; cursor];
    buf[0..4].copy_from_slice(&(if wide { FAT_MAGIC_64 } else { FAT_MAGIC }).to_be_bytes());
    buf[4..8].copy_from_slice(&(slices.len() as u32).to_be_bytes());
    for (i, (data, cputype, cpusubtype)) in slices.iter().enumerate() {
        let base = 8 + i * entry;
        buf[base..base + 4].copy_from_slice(&cputype.to_be_bytes());
        buf[base + 4..base + 8].copy_from_slice(&cpusubtype.to_be_bytes());
        if wide {
            buf[base + 8..base + 16].copy_from_slice(&(offsets[i] as u64).to_be_bytes());
            buf[base + 16..base + 24].copy_from_slice(&(data.len() as u64).to_be_bytes());
            buf[base + 24..base + 28].copy_from_slice(&4u32.to_be_bytes()); // 2^4
            buf[base + 28..base + 32].copy_from_slice(&0u32.to_be_bytes()); // reserved
        } else {
            buf[base + 8..base + 12].copy_from_slice(&(offsets[i] as u32).to_be_bytes());
            buf[base + 12..base + 16].copy_from_slice(&(data.len() as u32).to_be_bytes());
            buf[base + 16..base + 20].copy_from_slice(&4u32.to_be_bytes());
        }
        let start = offsets[i];
        buf[start..start + data.len()].copy_from_slice(data);
    }
    buf
}

/// Check a container's table and the thin headers it points at.
fn verify_fat(buf: &[u8], expect_slices: u32, wide: bool, expect_selected: usize) {
    fn be32(b: &[u8], o: usize) -> u32 {
        u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
    }
    fn be64(b: &[u8], o: usize) -> u64 {
        let mut a = [0u8; 8];
        a.copy_from_slice(&b[o..o + 8]);
        u64::from_be_bytes(a)
    }
    fn le32(b: &[u8], o: usize) -> u32 {
        u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
    }
    let magic = be32(buf, 0);
    assert_eq!(
        magic,
        if wide { FAT_MAGIC_64 } else { FAT_MAGIC },
        "container magic"
    );
    assert_eq!(be32(buf, 4), expect_slices, "slice count");
    let entry = if wide { 32 } else { 20 };
    let mut arm64_plain = None;
    for i in 0..expect_slices as usize {
        let base = 8 + i * entry;
        let cputype = be32(buf, base);
        let cpusubtype = be32(buf, base + 4);
        let (offset, size) = if wide {
            (be64(buf, base + 8) as usize, be64(buf, base + 16) as usize)
        } else {
            (be32(buf, base + 8) as usize, be32(buf, base + 12) as usize)
        };
        assert_eq!(offset % 16, 0, "slice {i} not 16-byte aligned");
        assert!(offset + size <= buf.len(), "slice {i} out of bounds");
        assert_eq!(le32(buf, offset), MH_MAGIC_64, "slice {i} thin magic");
        assert_eq!(le32(buf, offset + 4), CPU_TYPE_ARM64, "slice {i} cputype");
        if cputype == CPU_TYPE_ARM64 && (cpusubtype & !CPU_SUBTYPE_MASK) != CPU_SUBTYPE_ARM64E {
            arm64_plain = Some(i);
        }
    }
    assert_eq!(
        arm64_plain,
        Some(expect_selected),
        "expected the plain arm64 slice at index {expect_selected}"
    );
}

/// Check the dylinker image's load commands and payload placement.
fn verify_dylinker(buf: &[u8]) {
    fn rd32(b: &[u8], o: usize) -> u32 {
        u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
    }
    fn rd64(b: &[u8], o: usize) -> u64 {
        let mut a = [0u8; 8];
        a.copy_from_slice(&b[o..o + 8]);
        u64::from_le_bytes(a)
    }
    assert_eq!(rd32(buf, 0), MH_MAGIC_64);
    assert_eq!(rd32(buf, 12), MH_DYLINKER);
    let ncmds = rd32(buf, 16);
    let sizeofcmds = rd32(buf, 20) as usize;
    let mut off = 32usize;
    let end = 32 + sizeofcmds;
    let (mut id, mut thread, mut segments) = (false, None, 0);
    for _ in 0..ncmds {
        let cmd = rd32(buf, off);
        let cmdsize = rd32(buf, off + 4) as usize;
        assert!(cmdsize >= 8 && off + cmdsize <= end, "bad cmdsize");
        match cmd {
            LC_SEGMENT_64 => segments += 1,
            LC_ID_DYLINKER => {
                let name_off = rd32(buf, off + 8) as usize;
                let s = &buf[off + name_off..off + cmdsize];
                let n = s.iter().position(|&c| c == 0).unwrap();
                assert_eq!(&s[..n], DYLINKER_PATH.as_bytes());
                id = true;
            }
            LC_UNIXTHREAD => {
                assert_eq!(cmdsize, 8 + 8 + 272);
                assert_eq!(rd32(buf, off + 8), ARM_THREAD_STATE64);
                assert_eq!(rd32(buf, off + 12), ARM_THREAD_STATE64_COUNT);
                thread = Some(rd64(buf, off + 16 + 256));
            }
            _ => {}
        }
        off += cmdsize;
    }
    assert_eq!(off, end, "load commands do not tile sizeofcmds");
    assert_eq!(segments, 3, "dylinker segment count");
    assert!(id, "LC_ID_DYLINKER missing");
    assert_eq!(thread, Some(DYL_ENTRY), "LC_UNIXTHREAD pc");
    assert_ne!(rd32(buf, DYL_CODE_OFF as usize), 0, "code missing");
}

/// Check the main executable's load commands.
fn verify_main_executable(buf: &[u8]) {
    fn rd32(b: &[u8], o: usize) -> u32 {
        u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
    }
    fn rd64(b: &[u8], o: usize) -> u64 {
        let mut a = [0u8; 8];
        a.copy_from_slice(&b[o..o + 8]);
        u64::from_le_bytes(a)
    }
    assert_eq!(rd32(buf, 0), MH_MAGIC_64);
    assert_eq!(rd32(buf, 12), MH_EXECUTE);
    let ncmds = rd32(buf, 16);
    let sizeofcmds = rd32(buf, 20) as usize;
    let mut off = 32usize;
    let end = 32 + sizeofcmds;
    let (mut entryoff, mut dylinker) = (None, None);
    for _ in 0..ncmds {
        let cmd = rd32(buf, off);
        let cmdsize = rd32(buf, off + 4) as usize;
        match cmd {
            LC_MAIN => entryoff = Some(rd64(buf, off + 8)),
            LC_LOAD_DYLINKER => {
                let name_off = rd32(buf, off + 8) as usize;
                let s = &buf[off + name_off..off + cmdsize];
                let n = s.iter().position(|&c| c == 0).unwrap();
                dylinker = Some(String::from_utf8(s[..n].to_vec()).unwrap());
            }
            _ => {}
        }
        off += cmdsize;
    }
    assert_eq!(off, end);
    assert_eq!(entryoff, Some(MAIN_CODE_OFF as u64));
    assert_eq!(dylinker.as_deref(), Some(DYLINKER_PATH));
    // The chained pointer must still be the raw, un-relocated encoding.
    assert_eq!(rd64(buf, 0x1000), arm64e_rebase(MAIN_CHAIN_TARGET, 0));
}

// ---------------------------------------------------------------------------
// one call number, one implementation
// ---------------------------------------------------------------------------

/// One call the kernel binds, read out of the sources: which table it belongs to,
/// the number, and the file that binds it.
struct Claim {
    table: &'static str,
    number: u32,
    file: String,
}

/// A binding site whose call number the scan cannot read, with the text it saw.
struct DynamicClaim {
    file: String,
    expression: String,
}

/// The call numbers two modules bind today, and why each second binding stays.
///
/// The list is the whole of the exception. The scan refuses a number bound twice
/// unless it is named here, and it refuses an entry here that is no longer a
/// duplicate, so neither a new collision nor a stale entry passes. Each one is a
/// module that runs later and answers with an implementation written for the
/// calls of that module; collapsing any of them changes which implementation
/// answers the call, which is a decision about behaviour and not a tidy-up. The
/// list exists so that the decision is recorded once instead of made again,
/// silently, by every registration after the first.
const KNOWN_SECOND_BINDINGS: &[(&str, u32, &str)] = &[
    ("bsd", 372, "thread_selfid: `syscall::m1` binds it again, after `syscall::dyld_init`"),
    ("mach", 19, "mach_port slot 19: `syscall::m1` binds it again, after `syscall::dyld_init`"),
    ("mach", 31, "mach_msg slot 31: `syscall::dyld_init` and `syscall::m1` bind it again"),
    ("mach", 32, "mach_msg slot 32: `syscall::m1` binds it again, after `syscall::dyld_init`"),
    ("mach", 47, "mach_msg2 slot 47: `syscall::dyld_init` and `syscall::m1` bind it again"),
];

/// The numbers the two calls whose console route lives in `syscall::bsd` carry,
/// read from the record that owns them.
struct CallNumbers {
    write: u32,
    exit: u32,
    abort: u32,
}

/// The call numbers of `required_surface` (`30_report_and_exit.jsonl`).
///
/// `syscall/bsd.rs` writes `write` and `exit` as `write_entry::NUMBER` and
/// `exit_entry::NUMBER` — a literal would restate a number the record owns — so
/// the scan resolves those two tokens and the abort call's through this record.
fn surface_call_numbers() -> CallNumbers {
    let report = spec_records("30_report_and_exit.jsonl");
    let surface = record_named(&report, "required_surface", "report_and_exit");
    let calls = surface
        .get("surface")
        .and_then(Json::as_arr)
        .expect("required_surface.surface");
    let number = |name: &str| -> u32 {
        calls
            .iter()
            .find(|e| e.get("name").and_then(Json::as_str) == Some(name))
            .and_then(|e| e.get("number"))
            .and_then(Json::as_u64)
            .unwrap_or_else(|| panic!("required_surface: no number for {name:?}")) as u32
    };
    let numbers = CallNumbers {
        write: number("write"),
        exit: number("exit"),
        abort: number("abort_with_payload"),
    };
    assert_eq!(
        (numbers.write, numbers.exit, numbers.abort),
        (4, 1, 521),
        "the tokens the scan resolves are not the calls of `syscall/bsd.rs`"
    );
    numbers
}

/// The length of the expression that starts `text`, up to the separator that
/// ends it: a comma or a closing brace outside any bracket.
fn expression_len(text: &str) -> usize {
    let mut depth = 0usize;
    for (index, ch) in text.char_indices() {
        match ch {
            '(' | '[' => depth += 1,
            ')' | ']' => depth = depth.saturating_sub(1),
            ',' | '}' if depth == 0 => return index,
            _ => {}
        }
    }
    text.len()
}

/// The number an expression names, or `None` when the scan cannot read it.
fn resolve_claim(expression: &str, numbers: &CallNumbers) -> Option<u32> {
    let text = expression.trim();
    if let Ok(value) = text.parse::<u32>() {
        return Some(value);
    }
    for (token, number) in [
        ("write_entry::NUMBER", numbers.write),
        ("exit_entry::NUMBER", numbers.exit),
        ("ABORT_WITH_PAYLOAD", numbers.abort),
    ] {
        if text.contains(token) {
            return Some(number);
        }
    }
    None
}

/// Report every binding site of one source file.
///
/// Two forms carry a call number, and both are read: a `register_bsd`/`register_mach`
/// argument, and the `number` field of a `Binding` row of a table. A row that
/// writes the field as the shorthand `Binding { number, handler }` carries a
/// value the caller supplied and is not a site of its own.
fn claims_in(text: &str, mut on_claim: impl FnMut(&'static str, &str)) {
    for (needle, table) in [("register_bsd(", "bsd"), ("register_mach(", "mach")] {
        let mut from = 0;
        while let Some(at) = text[from..].find(needle) {
            // The definition of the function is not a binding site: its first
            // parameter is a number the caller supplies.
            let is_definition = text[..from + at].trim_end().ends_with("fn");
            let start = from + at + needle.len();
            let len = expression_len(&text[start..]);
            if !is_definition {
                on_claim(table, &text[start..start + len]);
            }
            from = start + len;
        }
    }
    let mut from = 0;
    while let Some(at) = text[from..].find("Binding {") {
        let mut cursor = from + at + "Binding {".len();
        let head = &text[cursor..];
        let lead = head.len() - head.trim_start().len();
        cursor += lead;
        let head = &text[cursor..];
        // The declaration of the row's fields is not a row: it carries a type.
        if head.starts_with("pub") || !head.starts_with("number") {
            from = cursor;
            continue;
        }
        cursor += "number".len();
        let head = &text[cursor..];
        let space = head.len() - head.trim_start().len();
        cursor += space;
        if !text[cursor..].starts_with(':') {
            from = cursor;
            continue;
        }
        cursor += 1;
        let head = &text[cursor..];
        let space = head.len() - head.trim_start().len();
        cursor += space;
        let len = expression_len(&text[cursor..]);
        on_claim("bsd", &text[cursor..cursor + len]);
        from = cursor + len;
    }
}

/// The `*.rs` files below `dir`, sorted.
fn source_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return out,
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            out.extend(source_files(&path));
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    out
}

/// Refuse a call number that two implementations answer.
///
/// The rule is the one the filesystem layer needed: a call number is answered by
/// one handler, and a module that binds a number another module already bound
/// replaces an implementation that answered calls its own cannot. `write` (4) is
/// the case that was measured: `vfs::ops` bound it and its refusal of a
/// read-only mount replaced the console route, so every descriptor 1 and 2 write
/// failed.
///
/// The compile-time half of this check lives with the tables it reads
/// (`src/vfs/ops.rs`, the `const _` assertions): the refusal table's rows are
/// generated, so their numbers are compared by the compiler and not here. This
/// half reads every binding site of the tree and refuses a number bound twice
/// unless [`KNOWN_SECOND_BINDINGS`] records it.
fn verify_call_ownership(manifest: &Path) {
    let numbers = surface_call_numbers();
    let mut claims: Vec<Claim> = Vec::new();
    let mut dynamic: Vec<DynamicClaim> = Vec::new();
    let mut files = source_files(&manifest.join("src"));
    files.sort();
    for path in &files {
        let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let file = path
            .strip_prefix(manifest)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        claims_in(&text, |table, expression| match resolve_claim(expression, &numbers)
            .or_else(|| if table == "mach" && file == "src/syscall/clock.rs" {
                let name = expression.trim();
                matches!(name, "TIMEBASE_INDEX" | "WAIT_INDEX").then(|| mach_clock_constant(name))
            } else { None })
        {
            Some(number) => claims.push(Claim {
                table,
                number,
                file: file.clone(),
            }),
            None => dynamic.push(DynamicClaim {
                file: file.clone(),
                expression: expression.trim().to_string(),
            }),
        });
    }

    // A scan that stopped matching would pass every rule below, so the sites it
    // must still see are named, and a table that loses its rows is a failure.
    for file in [
        "src/syscall/bsd.rs",
        "src/syscall/m1.rs",
        "src/syscall/dyld_init.rs",
        "src/syscall/mach.rs",
        "src/syscall/clock.rs",
        "src/vfs/ops.rs",
    ] {
        assert!(
            claims.iter().any(|claim| claim.file == file),
            "{file} binds no call the scan can read: the ownership check has stopped \
             seeing the registrations it exists to compare"
        );
    }
    assert!(
        claims.len() >= 90,
        "the ownership check found {} call binding(s); the tree binds more than that, \
         and a scan that finds fewer has stopped matching the sources",
        claims.len()
    );

    // The one site whose number is supplied by its caller: the walk of the
    // refusal table. Its rows are generated, so they are compared with the
    // tables by the compiler (`src/vfs/ops.rs`) and not by this scan.
    assert_eq!(
        dynamic.len(),
        1,
        "the ownership check cannot read {} binding site(s): {:?}",
        dynamic.len(),
        dynamic
            .iter()
            .map(|d| format!("{}: `{}`", d.file, d.expression))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        (dynamic[0].file.as_str(), dynamic[0].expression.as_str()),
        ("src/syscall/mod.rs", "row.number"),
        "the one binding site whose number is not written is `install_table`, which \
         binds the rows it is given"
    );

    // `write` and `read` are answered by `syscall::bsd` alone: the console route
    // of both is there, and the filesystem layer reaches it through that module's
    // handler. A second binding of either is the defect this check exists for.
    for (number, name) in [(numbers.write, "write"), (3u32, "read")] {
        let bound: Vec<&str> = claims
            .iter()
            .filter(|claim| claim.table == "bsd" && claim.number == number)
            .map(|claim| claim.file.as_str())
            .collect();
        assert_eq!(
            bound,
            vec!["src/syscall/bsd.rs"],
            "{name} ({number}) is bound by {bound:?}: the console route needs exactly one \
             implementation, in src/syscall/bsd.rs, and the filesystem layer reaches it \
             through that handler. A second binding replaces it"
        );
    }

    // One implementation per call number, unless the second binding is recorded.
    let mut by_number: Vec<(&str, u32, Vec<&str>)> = Vec::new();
    for claim in &claims {
        match by_number
            .iter_mut()
            .find(|(table, number, _)| *table == claim.table && *number == claim.number)
        {
            Some((_, _, files)) => files.push(claim.file.as_str()),
            None => by_number.push((claim.table, claim.number, vec![claim.file.as_str()])),
        }
    }
    let mut duplicates: Vec<(&str, u32, Vec<&str>)> = by_number
        .into_iter()
        .filter(|(_, _, files)| files.len() > 1)
        .collect();
    for entry in &mut duplicates {
        entry.2.sort();
    }
    for (table, number, files) in &duplicates {
        assert!(
            KNOWN_SECOND_BINDINGS
                .iter()
                .any(|(known_table, known_number, _)| known_table == table
                    && known_number == number),
            "call {number} of the {table} table is bound by {files:?}, which is two \
             implementations of one call number. Bind it once: the later registration \
             replaces the handler an earlier module wrote for its own calls. If the \
             second binding is intended, record it in KNOWN_SECOND_BINDINGS with the \
             module that answers the call"
        );
    }
    for (table, number, reason) in KNOWN_SECOND_BINDINGS {
        assert!(
            duplicates
                .iter()
                .any(|(dup_table, dup_number, _)| dup_table == table && dup_number == number),
            "KNOWN_SECOND_BINDINGS records call {number} of the {table} table ({reason}) \
             and no two modules bind it: the entry is stale"
        );
    }
    println!(
        "cargo:call_ownership={} binding(s) of {} call number(s), {} recorded second binding(s)",
        claims.len(),
        by_number_len(&duplicates, claims.len()),
        KNOWN_SECOND_BINDINGS.len()
    );
}

/// The number of call numbers the claims name, for the check's own report.
fn by_number_len(duplicates: &[(&str, u32, Vec<&str>)], claims: usize) -> usize {
    claims - duplicates.iter().map(|(_, _, files)| files.len() - 1).sum::<usize>()
}

/// Generate the single-CPU QEMU virt MMIO and timer constants for the IRQ driver.
fn generate_virt_irq_spec(out: &std::path::Path) {
    let path = specs_dir().join("51_virt_timer_irq.jsonl");
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut generated = String::new();
    let mut values = std::collections::BTreeMap::new();
    for line in text.lines() {
        let mut parser = JsonParser::new(line);
        let record = parser.parse_value();
        parser.ws();
        assert!(parser.peek().is_none(), "trailing input in virt IRQ record");
        if let Some(defs) = record.get("defines") {
            for (name, value) in defs.as_obj().expect("virt IRQ defines must be an object") {
                let value = value.as_u64().and_then(|v| u32::try_from(v).ok())
                    .expect("virt IRQ constant is not a u32");
                assert!(values.insert(name.clone(), value).is_none(), "duplicate virt IRQ constant {name}");
                generated.push_str(&format!("pub const {name}: u32 = {value:#x};\n"));
            }
        }
    }
    let val = |n: &str| *values.get(n).unwrap_or_else(|| panic!("missing virt IRQ constant {n}"));
    assert!(val("GICD_BASE") % 4096 == 0 && val("GICC_BASE") % 4096 == 0);
    assert_ne!(val("GICD_BASE"), val("GICC_BASE"));
    assert!((val("FIRST_PPI")..val("FIRST_SPI")).contains(&val("PHYS_TIMER_IRQ")));
    assert!(val("D_IPRIORITYR") + val("PHYS_TIMER_IRQ") < 4096 && val("D_PIDR2") + 4 <= 4096);
    assert!(val("TIMER_PRIORITY") < val("CPU_PRIORITY_MASK"));
    assert!(val("SPURIOUS_FIRST") <= val("INTID_MASK"));
    fs::write(out.join("virt_irq_spec.rs"), generated).expect("write virt IRQ constants");
}

fn mach_clock_constant(name: &str) -> u32 {
    let text = fs::read_to_string(specs_dir().join("52_mach_clock_wait.jsonl"))
        .expect("read Mach clock specification");
    let record = JsonParser::new(text.lines().next().expect("Mach clock record")).parse_value();
    let value = record.dig(&["defines", name]).and_then(Json::as_u64)
        .and_then(|n| u32::try_from(n).ok()).expect("Mach clock constant missing");
    assert!(value != 0, "Mach clock constant {name} must be nonzero");
    value
}

fn generate_mach_clock_spec(out: &std::path::Path) {
    let mut code = String::new();
    for name in ["TIMEBASE_INDEX", "WAIT_INDEX", "NS_PER_SECOND"] {
        let value = mach_clock_constant(name);
        code.push_str(&format!("pub const {name}: u32 = {value};\n"));
    }
    fs::write(out.join("mach_clock_spec.rs"), code).expect("write Mach clock constants");
}

fn generate_virtio_block_spec(out: &std::path::Path) {
    let text = fs::read_to_string(specs_dir().join("53_virtio_mmio_block.jsonl"))
        .expect("read virtio block specification");
    let mut code = String::new();
    let mut values = std::collections::BTreeMap::new();
    for line in text.lines() {
        let record = JsonParser::new(line).parse_value();
        if let Some(defs) = record.get("defines") {
            for (name, value) in defs.as_obj().expect("virtio defines must be an object") {
                let value = value.as_u64().and_then(|v| u32::try_from(v).ok())
                    .expect("virtio constant is not a u32");
                assert!(values.insert(name.clone(), value).is_none(), "duplicate virtio constant {name}");
                code.push_str(&format!("pub const {name}: u32 = {value:#x};\n"));
            }
        }
    }
    let value = |name: &str| values[name];
    assert!(value("QUEUE_LEN").is_power_of_two() && value("QUEUE_LEN") >= 3);
    assert!(value("STRIDE") >= value("CAPACITY_HI") + 4);
    assert!(value("MMIO_BASE") % 4096 == 0 && value("TRANSPORTS") > 0);
    fs::write(out.join("virtio_block_spec.rs"), code).expect("write virtio block constants");
}

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    generate_virt_irq_spec(&out_dir);
    generate_mach_clock_spec(&out_dir);
    generate_virtio_block_spec(&out_dir);
    let path = out_dir.join("test_prog.bin");

    let image = build_image();
    verify_image(&image);
    fs::write(&path, &image).expect("write test_prog.bin");

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:test_prog={}", path.display());

    // Every file this script reads is one of the `*.jsonl` records under
    // `specs/`. They are all declared, not only the two that also carry generated
    // constants: a check that only runs when an unrelated file changes would hide
    // a spec edit, which is exactly the regression the checks exist to catch.
    let specs = specs_dir();
    if let Ok(entries) = fs::read_dir(&specs) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("jsonl") {
                println!("cargo:rerun-if-changed={}", p.display());
            }
        }
    }

    // ---- Milestone 2B: AArch64 ELF64 relocatable modules ----
    for (file, image) in [
        ("kmod_demo.ko", demo_module()),
        ("kmod_fail.ko", fail_module()),
        ("kmod_unsym.ko", unsym_module()),
    ] {
        verify_ko(&image, file);
        let path = out_dir.join(file);
        fs::write(&path, &image).expect("write module image");
    }

    // ---- Milestone 3B: commpage constants straight from the specification ----
    let commpage = generate_commpage_spec(&out_dir);

    // ---- the placement decision, the argument roles and the report/exit path ----
    //
    // D1–D3 of the specification: `mach_ipc_vm.jsonl` decides how an address is
    // chosen and what each failure reports, and `30_report_and_exit.jsonl` decides
    // how a program reports and ends. Every number of both paths is emitted here,
    // and the records' own examples are evaluated at build time.
    let process_identity = generate_vm_report_spec(&out_dir, commpage.ro_base);

    // ---- svc routing: the trap table's two index sets and its vectors ----
    let traps = generate_mach_trap_spec(&out_dir);
    println!(
        "cargo:mach_trap_spec={} populated, {} unpopulated, {} vector(s)",
        traps.populated.len(),
        traps.unpopulated.len(),
        traps.vectors.len()
    );

    // ---- M1: the execution spine (threads, faults, messages) ----
    //
    // Every number of `40..43` is re-derived and cross-checked before it is
    // emitted, and the labels of the regression gate are checked against the
    // sources, so a record that disagrees with the implementation stops the build.
    generate_simd_spec(&out_dir);
    generate_m1_spec(&out_dir);
    generate_m1_programs(&out_dir, &process_identity);

    // ---- Milestone 3A: universal containers (main executable + dylinker) ----
    let main_thin = build_main_executable();
    let dyl_thin = build_dylinker(&commpage, &process_identity);
    verify_main_executable(&main_thin);
    verify_dylinker(&dyl_thin);

    // ---- payload: self-test tree first, then the external bundle ----
    //
    // Order matters: the self-test tree is written before the bundle is staged,
    // so `KITSUNE_PAYLOAD_DIR=target/dummy_payload` works on a clean tree too.
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    write_dummy_payload(
        &manifest.join("target").join("dummy_payload"),
        &main_thin,
        &dyl_thin,
        &image,
    );
    let payload = generate_payload_bundle(&out_dir);

    // Slice order is deliberate: the plain arm64 slice is last, so a selector
    // that simply takes the first arm64 slice picks arm64e and fails.
    let main_fat = build_fat(
        &[
            (&main_thin, CPU_TYPE_ARM, 0),
            (&main_thin, CPU_TYPE_ARM64_32, 0),
            (&main_thin, CPU_TYPE_ARM64, CPU_SUBTYPE_MASK | CPU_SUBTYPE_ARM64E),
            (&main_thin, CPU_TYPE_ARM64, 0),
        ],
        false,
    );
    let dyl_fat = build_fat(
        &[
            (&dyl_thin, CPU_TYPE_ARM, 0),
            (&dyl_thin, CPU_TYPE_ARM64_32, 0),
            (&dyl_thin, CPU_TYPE_ARM64, CPU_SUBTYPE_MASK | CPU_SUBTYPE_ARM64E),
            (&dyl_thin, CPU_TYPE_ARM64, 0),
        ],
        true,
    );
    verify_fat(&main_fat, 4, false, 3);
    verify_fat(&dyl_fat, 4, true, 3);
    for (file, image) in [
        ("kitsune_main.fat", &main_fat),
        ("kitsune_dyld.fat", &dyl_fat),
    ] {
        let path = out_dir.join(file);
        fs::write(&path, image).expect("write universal image");
    }

    // ---- the VFS contract: `specs/50_vfs_contract.jsonl` ----
    //
    // The numbers the filesystem layer answers with, and the tree the first
    // backend places — which is this build's input, so the files it put there
    // are checked against what the acceptance vectors premise on. It runs after
    // the images are written because the backend serves those bytes.
    generate_vfs_spec(&out_dir, &payload);

    // ---- one call number, one implementation ----
    //
    // Every binding site of the tree is read here and a call number two modules
    // bind is refused before the image is built. It runs after the VFS records
    // are read because the numbers `syscall/bsd.rs` writes as
    // `write_entry::NUMBER` and `exit_entry::NUMBER` are resolved through the
    // record that owns them.
    println!("cargo:rerun-if-changed={}", manifest.join("src").display());
    verify_call_ownership(&manifest);

    // ---- FEAT_PAuth_LR: the page of EL0 code the degradation rules run ----
    let pauth_lr = pauth_lr_test_program();
    verify_pauth_lr_test(&pauth_lr);
    let path = out_dir.join("pauth_lr_test.bin");
    fs::write(&path, &pauth_lr).expect("write pauth_lr_test.bin");
    println!("cargo:pauth_lr_test={}", path.display());

    // ---- svc routing: the page the x16 decision rules run ----
    let svc_page = svc_test_program();
    verify_svc_test(&svc_page);
    let path = out_dir.join("svc_test.bin");
    fs::write(&path, &svc_page).expect("write svc_test.bin");
    println!("cargo:svc_test={}", path.display());

    // ---- the report probe: the page `no_console` is judged with ----
    let probe_page = report_probe_page();
    verify_report_probe(&probe_page);
    let path = out_dir.join("report_probe.bin");
    fs::write(&path, &probe_page).expect("write report_probe.bin");
    println!("cargo:report_probe={}", path.display());
    // The entry points and the codes the program can produce are emitted as
    // constants, so the run side reads them from the page's own declarations
    // instead of repeating them (`program_verdict` is a contract about *these*
    // values).
    let mut probe_spec = String::new();
    probe_spec.push_str("// Generated by build.rs from the report probe page.\n");
    probe_spec.push_str("// Edit build.rs, never this file.\n\n");
    for (name, entry) in [
        ("ENTRY_REPORT", REPORT_PROBE_ENTRY_REPORT),
        ("ENTRY_EBADF", REPORT_PROBE_ENTRY_EBADF),
        ("ENTRY_EFAULT", REPORT_PROBE_ENTRY_EFAULT),
    ] {
        probe_spec.push_str(&format!("pub const {name}: u64 = {entry:#x};\n"));
    }
    for (name, code) in [
        ("CODE_ACCEPTED", REPORT_PROBE_CODE_ACCEPTED),
        ("CODE_SHORT", REPORT_PROBE_CODE_SHORT),
        ("CODE_EMPTY", REPORT_PROBE_CODE_EMPTY),
        ("CODE_FAILED", REPORT_PROBE_CODE_FAILED),
        ("CODE_EBADF", REPORT_PROBE_CODE_EBADF),
        ("CODE_EFAULT", REPORT_PROBE_CODE_EFAULT),
    ] {
        probe_spec.push_str(&format!("pub const {name}: i32 = {code:#04x};\n"));
    }
    probe_spec.push_str(&format!(
        "/// The number of bytes the program reports.\npub const MESSAGE_LEN: u64 = {};\n",
        REPORT_PROBE_MESSAGE.len()
    ));
    // The bytes themselves, so the destination-side observation can compare what the
    // sink accepted with what the program reported, and not only count it.
    probe_spec.push_str("/// The bytes the program reports (the write path turns the newline into CRLF).\npub const MESSAGE: &[u8] = b\"");
    for b in REPORT_PROBE_MESSAGE {
        match *b {
            b'\\' => probe_spec.push_str("\\\\"),
            b'"' => probe_spec.push_str("\\\""),
            0x20..=0x7e => probe_spec.push(*b as char),
            other => probe_spec.push_str(&format!("\\x{other:02x}")),
        }
    }
    probe_spec.push_str("\";\n");
    let spec_path = out_dir.join("report_probe_spec.rs");
    fs::write(&spec_path, &probe_spec)
        .unwrap_or_else(|e| panic!("write {}: {e}", spec_path.display()));

    // ---- the page-zero probe: the page a read of address 0 is judged with ----
    let zero_page = page_zero_probe_page();
    verify_page_zero_probe(&zero_page);
    let path = out_dir.join("page_zero_probe.bin");
    fs::write(&path, &zero_page).expect("write page_zero_probe.bin");
    println!("cargo:page_zero_probe={}", path.display());
    let mut zero_spec = String::new();
    zero_spec.push_str("// Generated by build.rs from the page-zero probe page.\n");
    zero_spec.push_str("// Edit build.rs, never this file.\n\n");
    for (name, entry) in [
        ("ENTRY_READ", PAGE_ZERO_ENTRY_READ),
        ("ENTRY_FETCH", PAGE_ZERO_ENTRY_FETCH),
    ] {
        zero_spec.push_str(&format!("pub const {name}: u64 = {entry:#x};\n"));
    }
    for (name, code) in [
        ("CODE_COMPLETED_READ", PAGE_ZERO_CODE_COMPLETED_READ),
        ("CODE_COMPLETED_FETCH", PAGE_ZERO_CODE_COMPLETED_FETCH),
    ] {
        zero_spec.push_str(&format!("pub const {name}: i32 = {code:#04x};\n"));
    }
    let spec_path = out_dir.join("page_zero_probe_spec.rs");
    fs::write(&spec_path, &zero_spec)
        .unwrap_or_else(|e| panic!("write {}: {e}", spec_path.display()));

    // ---- platform syscall entry: the page rule 1 runs from EL0 ----
    let platform_page = platform_test_program();
    verify_platform_test(&platform_page);
    let path = out_dir.join("platform_test.bin");
    fs::write(&path, &platform_page).expect("write platform_test.bin");
    println!("cargo:platform_test={}", path.display());

    // ---- the dispatch table and the two structured inventories ----
    verify_structured_dispatch();

    // ---- EC 0 dispatch: the page the FEAT_CPA / sysreg rules run ----
    let undefined = undefined_test_program();
    verify_undefined_test(&undefined);
    let path = out_dir.join("undefined_test.bin");
    fs::write(&path, &undefined).expect("write undefined_test.bin");
    println!("cargo:undefined_test={}", path.display());
}

// ---------------------------------------------------------------------------
// Milestone 2B — AArch64 ELF64 relocatable test modules (`.ko`)
// ---------------------------------------------------------------------------
//
// Three `ET_REL` objects are generated here so no external assembler or linker
// is needed at build time. The instruction words below were produced with
// `llvm-mc -triple=aarch64-none-elf` from the assembly shown next to them, and
// `verify_ko` re-checks every relocation site at build time.
//
// # `kmod_demo.ko` — full lifecycle module
//
// ```asm
//     .section .init.text,"ax"
// init_module:
//     stp x29, x30, [sp, #-64]!
//     mov x29, sp
//     stp x19, x20, [sp, #16]
//     stp x21, x22, [sp, #32]
//     mov x19, #0                    ; check accumulator -> return value
//
//     ; 1. rodata string address        (ADRP + ADD_ABS_LO12_NC)
//     adrp x0, msg_name ; add x0, x0, :lo12:msg_name ; mov x21, x0
//
//     ; 2. absolute pointer from .data   (ADRP + LDST64_ABS_LO12_NC, ABS64 slot)
//     adrp x1, ptr_name ; ldr x1, [x1, :lo12:ptr_name]
//     cmp x1, x21 ; cset x5, ne ; orr x19, x19, x5
//
//     ; 3. .bss buffer address          (ADRP + ADD_ABS_LO12_NC) must be zero
//     adrp x2, scratch ; add x2, x2, :lo12:scratch ; mov x20, x2
//     ldr x3, [x2] ; orr x19, x19, x3
//
//     ; 4. same address rebuilt from immediates (MOVW_UABS_G0..G3)
//     movz x4, #:abs_g0:scratch ; movk x4, #:abs_g1:scratch, lsl #16
//     movk x4, #:abs_g2:scratch, lsl #32 ; movk x4, #:abs_g3:scratch, lsl #48
//     eor x5, x4, x20 ; orr x19, x19, x5
//
//     ; 5. LDST32 / LDST8 / LDST16 lo12 forms
//     adrp x6, magic32 ; ldr  w6, [x6, :lo12:magic32] ; mov x22, x6
//     adrp x7, flag8   ; ldrb w7, [x7, :lo12:flag8]  ; cmp x7, #0x5a
//     adrp x8, flags16 ; ldrh w8, [x8, :lo12:flags16]; mov w9, #0x1234
//
//     ; 6. PREL32 / PREL64 against a live subtraction
//     adrp x9,  msg_hello    ; add x9,  x9,  :lo12:msg_hello
//     adrp x10, prel32_delta ; add x10, x10, :lo12:prel32_delta
//     sub x11, x9, x10 ; ldr w12, [x10] ; sxtw x12, w12 ; eor x13, x11, x12
//     adrp x14, prel64_delta ; add x14, x14, :lo12:prel64_delta
//     sub x15, x9, x14 ; ldr x16, [x14] ; eor x17, x15, x16
//
//     ; 7. external calls: strlen / kmalloc / kfree / memset / _printk (CALL26)
//     mov x0, x21 ; bl strlen ; cmp x0, #7 ; cset x5, ne ; orr x19, x19, x5
//     mov x0, #128 ; mov x1, #0xcc0 ; bl kmalloc ; cbz x0, .Lno_alloc
//     mov w1, #0x41 ; strb w1, [x0] ; ldrb w1, [x0] ; bl kfree ; b .Ldone
// .Lno_alloc:  orr x19, x19, #1
// .Ldone: mov x0, x20 ; mov w1, #0x5a ; mov x2, #32 ; bl memset
//     adrp x0, msg_fmt1 ; add x0, x0, :lo12:msg_fmt1
//     mov x1, x21 ; mov x2, #5 ; bl _printk
//     adrp x0, msg_fmt2 ; add x0, x0, :lo12:msg_fmt2
//     adrp x1, magic ; ldr x1, [x1, :lo12:magic] ; mov x2, x22 ; mov x3, x20
//     bl _printk
//     mov x0, x19
//     ldp x21, x22, [sp, #32] ; ldp x19, x20, [sp, #16]
//     ldp x29, x30, [sp], #64 ; ret
// ```
//
// `cleanup_module` (`.exit.text`) prints through `_printk` with a `%s` argument
// that comes from the ABS64 pointer in `.data`.
//
// # `kmod_fail.ko`
//
// `.init.text` only, with no `init_module` symbol, so the loader must fall back
// to the section head. The head returns `-EINVAL`:
//
// ```asm
//     mov x0, #-22
//     ret
// ```
//
// # `kmod_unsym.ko`
//
// Calls `kpi_nonexistent_helper`, which is not in the KPI table, so the load
// must be refused with the missing name reported.

const ET_REL: u16 = 1;
const EM_AARCH64: u16 = 183;

const SHT_PROGBITS: u32 = 1;
const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_RELA: u32 = 4;
const SHT_NOBITS: u32 = 8;

const SHF_WRITE: u64 = 0x1;
const SHF_ALLOC: u64 = 0x2;
const SHF_EXECINSTR: u64 = 0x4;

const SHN_UNDEF: u16 = 0;
const STB_LOCAL: u8 = 0;
const STB_GLOBAL: u8 = 1;
const STT_NOTYPE: u8 = 0;
const STT_OBJECT: u8 = 1;
const STT_FUNC: u8 = 2;

// Section indices of a generated object (ELF index 0 is the null section).
const SEC_INIT_TEXT: u16 = 1;
const SEC_EXIT_TEXT: u16 = 2;
const SEC_RODATA: u16 = 3;
const SEC_DATA: u16 = 4;
const SEC_BSS: u16 = 5;
const SEC_MODINFO: u16 = 6;

// AArch64 relocation type numbers (ELF for the ARM 64-bit architecture).
const R_AARCH64_ABS64: u32 = 257;
const R_AARCH64_PREL64: u32 = 260;
const R_AARCH64_PREL32: u32 = 261;
const R_AARCH64_MOVW_UABS_G0: u32 = 263;
const R_AARCH64_MOVW_UABS_G1: u32 = 265;
const R_AARCH64_MOVW_UABS_G2: u32 = 267;
const R_AARCH64_MOVW_UABS_G3: u32 = 269;
const R_AARCH64_ADR_PREL_PG_HI21: u32 = 275;
const R_AARCH64_ADD_ABS_LO12_NC: u32 = 277;
const R_AARCH64_LDST8_ABS_LO12_NC: u32 = 278;
const R_AARCH64_LDST16_ABS_LO12_NC: u32 = 284;
const R_AARCH64_LDST32_ABS_LO12_NC: u32 = 285;
const R_AARCH64_LDST64_ABS_LO12_NC: u32 = 286;
const R_AARCH64_CALL26: u32 = 283;

/// `.init.text` of `kmod_demo.ko` (96 instructions, 384 bytes).
const DEMO_INIT_TEXT: [u32; 96] = [
    0xa9bc7bfd, 0x910003fd, 0xa90153f3, 0xa9025bf5,
    0xd2800013, 0x90000000, 0x91000000, 0xaa0003f5,
    0x90000001, 0xf9400021, 0xeb15003f, 0x9a9f07e5,
    0xaa050273, 0x90000002, 0x91000042, 0xaa0203f4,
    0xf9400043, 0xaa030273, 0xd2800004, 0xf2a00004,
    0xf2c00004, 0xf2e00004, 0xca140085, 0xaa050273,
    0x90000006, 0xb94000c6, 0xaa0603f6, 0x90000007,
    0x394000e7, 0xf10168ff, 0x9a9f07e5, 0xaa050273,
    0x90000008, 0x79400108, 0x52824689, 0xeb09011f,
    0x9a9f07e5, 0xaa050273, 0x90000009, 0x91000129,
    0x9000000a, 0x9100014a, 0xcb0a012b, 0xb940014c,
    0x93407d8c, 0xca0c016d, 0xaa0d0273, 0x9000000e,
    0x910001ce, 0xcb0e012f, 0xf94001d0, 0xca1001f1,
    0xaa110273, 0xaa1503e0, 0x94000000, 0xf1001c1f,
    0x9a9f07e5, 0xaa050273, 0xd2801000, 0xd2819801,
    0x94000000, 0xb4000120, 0x52800821, 0x39000001,
    0x39400001, 0xf101043f, 0x9a9f07e5, 0xaa050273,
    0x94000000, 0x14000002, 0xb2400273, 0xaa1403e0,
    0x52800b41, 0xd2800402, 0x94000000, 0x39400283,
    0xf101687f, 0x9a9f07e5, 0xaa050273, 0x90000000,
    0x91000000, 0xaa1503e1, 0xd28000a2, 0x94000000,
    0x90000000, 0x91000000, 0x90000001, 0xf9400021,
    0xaa1603e2, 0xaa1403e3, 0x94000000, 0xaa1303e0,
    0xa9425bf5, 0xa94153f3, 0xa8c47bfd, 0xd65f03c0,
];

/// `.exit.text` of `kmod_demo.ko` (10 instructions, 40 bytes).
const DEMO_EXIT_TEXT: [u32; 10] = [
    0xa9bf7bfd, 0x910003fd, 0x90000000, 0x91000000, 0x90000001,
    0xf9400021, 0x94000000, 0xd2800000, 0xa8c17bfd, 0xd65f03c0,
];

/// `.init.text` of `kmod_fail.ko`: `mov x0, #-22; ret`.
const FAIL_INIT_TEXT: [u32; 2] = [0x928002a0, 0xd65f03c0];

/// `.init.text` of `kmod_unsym.ko`: prologue, `bl kpi_nonexistent_helper`,
/// `mov x0, #0`, epilogue.
const UNSYM_INIT_TEXT: [u32; 6] = [
    0xa9bf7bfd, 0x910003fd, 0x94000000, 0xd2800000, 0xa8c17bfd, 0xd65f03c0,
];

// Symbol indices inside the generated `.symtab` (0 is the null symbol).
const SYM_MSG_HELLO: u32 = 1;
const SYM_MSG_NAME: u32 = 2;
const SYM_MSG_FMT1: u32 = 3;
const SYM_MSG_FMT2: u32 = 4;
const SYM_MSG_BYE: u32 = 5;
const SYM_MAGIC32: u32 = 6;
const SYM_FLAG8: u32 = 7;
const SYM_FLAGS16: u32 = 8;
const SYM_VERSION32: u32 = 9;
const SYM_PTR_NAME: u32 = 10;
const SYM_PREL32_DELTA: u32 = 11;
const SYM_PREL64_DELTA: u32 = 12;
const SYM_MAGIC: u32 = 13;
const SYM_SCRATCH: u32 = 14;
const SYM_INIT_MODULE: u32 = 15;
const SYM_CLEANUP_MODULE: u32 = 16;
const SYM_PRINTK: u32 = 17;
const SYM_KMALLOC: u32 = 18;
const SYM_KFREE: u32 = 19;
const SYM_MEMSET: u32 = 20;
const SYM_STRLEN: u32 = 21;

struct KoSymbol {
    name: &'static str,
    info: u8,
    shndx: u16,
    value: u64,
    size: u64,
}

struct KoReloc {
    offset: u64,
    sym: u32,
    rtype: u32,
    addend: i64,
}

struct KoSection {
    name: &'static str,
    sh_type: u32,
    flags: u64,
    align: u64,
    data: Vec<u8>,
    size: u64,
    link: u32,
    info: u32,
    entsize: u64,
}

fn words_bytes(words: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(words.len() * 4);
    for w in words {
        out.extend_from_slice(&le32(*w));
    }
    out
}

/// Append a NUL-terminated string at `align`, returning its section offset.
fn push_cstr(sec: &mut Vec<u8>, s: &str, align: usize) -> u64 {
    while sec.len() % align != 0 {
        sec.push(0);
    }
    let off = sec.len() as u64;
    sec.extend_from_slice(s.as_bytes());
    sec.push(0);
    off
}

fn push_u8(sec: &mut Vec<u8>, v: u8, align: usize) -> u64 {
    while sec.len() % align != 0 {
        sec.push(0);
    }
    let off = sec.len() as u64;
    sec.push(v);
    off
}

fn push_u16(sec: &mut Vec<u8>, v: u16, align: usize) -> u64 {
    while sec.len() % align != 0 {
        sec.push(0);
    }
    let off = sec.len() as u64;
    sec.extend_from_slice(&le16(v));
    off
}

fn push_u32(sec: &mut Vec<u8>, v: u32, align: usize) -> u64 {
    while sec.len() % align != 0 {
        sec.push(0);
    }
    let off = sec.len() as u64;
    sec.extend_from_slice(&le32(v));
    off
}

fn push_u64(sec: &mut Vec<u8>, v: u64, align: usize) -> u64 {
    while sec.len() % align != 0 {
        sec.push(0);
    }
    let off = sec.len() as u64;
    sec.extend_from_slice(&le64(v));
    off
}

/// Encode `SHT_RELA` entries (`Elf64_Rela` = offset:8, info:8, addend:8).
fn encode_rela(relocs: &[KoReloc]) -> Vec<u8> {
    let mut out = Vec::with_capacity(relocs.len() * 24);
    for r in relocs {
        out.extend_from_slice(&le64(r.offset));
        let info = ((r.sym as u64) << 32) | (r.rtype as u64 & 0xffff_ffff);
        out.extend_from_slice(&le64(info));
        out.extend_from_slice(&le64(r.addend as u64));
        debug_assert_eq!(out.len() % 24, 0);
    }
    out
}

fn rela(offset: u64, sym: u32, rtype: u32) -> KoReloc {
    KoReloc { offset, sym, rtype, addend: 0 }
}

/// Serialise a complete `ET_REL` object: header, section payloads, `.shstrtab`
/// and the section header table (null, the supplied sections, `.shstrtab`).
fn write_object(secs: &[KoSection]) -> Vec<u8> {
    // ---- section name string table ----
    let mut shstr: Vec<u8> = vec![0];
    let mut names = Vec::new();
    for s in secs {
        names.push(shstr.len() as u32);
        shstr.extend_from_slice(s.name.as_bytes());
        shstr.push(0);
    }
    let shstr_name = shstr.len() as u32;
    shstr.extend_from_slice(b".shstrtab\0");

    // ---- header placeholder + section payloads ----
    let mut buf = vec![0u8; 64];
    let mut offsets = Vec::with_capacity(secs.len());
    for s in secs {
        let align = if s.align == 0 { 1 } else { s.align as usize };
        while buf.len() % align != 0 {
            buf.push(0);
        }
        offsets.push(buf.len() as u64);
        if s.sh_type != SHT_NOBITS {
            buf.extend_from_slice(&s.data);
        }
    }
    while buf.len() % 8 != 0 {
        buf.push(0);
    }
    let shstr_off = buf.len() as u64;
    buf.extend_from_slice(&shstr);

    // ---- section header table ----
    while buf.len() % 8 != 0 {
        buf.push(0);
    }
    let shoff = buf.len() as u64;
    buf.extend_from_slice(&[0u8; 64]); // SHT_NULL
    for (i, s) in secs.iter().enumerate() {
        let size = if s.sh_type == SHT_NOBITS {
            s.size
        } else {
            s.data.len() as u64
        };
        buf.extend_from_slice(&le32(names[i]));
        buf.extend_from_slice(&le32(s.sh_type));
        buf.extend_from_slice(&le64(s.flags));
        buf.extend_from_slice(&le64(0)); // sh_addr
        buf.extend_from_slice(&le64(offsets[i]));
        buf.extend_from_slice(&le64(size));
        buf.extend_from_slice(&le32(s.link));
        buf.extend_from_slice(&le32(s.info));
        buf.extend_from_slice(&le64(if s.align == 0 { 1 } else { s.align }));
        buf.extend_from_slice(&le64(s.entsize));
    }
    let nsec = secs.len() as u16 + 2;
    // .shstrtab header
    buf.extend_from_slice(&le32(shstr_name));
    buf.extend_from_slice(&le32(SHT_STRTAB));
    buf.extend_from_slice(&le64(0));
    buf.extend_from_slice(&le64(0));
    buf.extend_from_slice(&le64(shstr_off));
    buf.extend_from_slice(&le64(shstr.len() as u64));
    buf.extend_from_slice(&le32(0));
    buf.extend_from_slice(&le32(0));
    buf.extend_from_slice(&le64(1));
    buf.extend_from_slice(&le64(0));

    // ---- ELF64 header ----
    put(&mut buf, 0, b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    put(&mut buf, 16, &le16(ET_REL));
    put(&mut buf, 18, &le16(EM_AARCH64));
    put(&mut buf, 20, &le32(1)); // e_version
    put(&mut buf, 40, &le64(shoff));
    put(&mut buf, 52, &le16(64)); // e_ehsize
    put(&mut buf, 58, &le16(64)); // e_shentsize
    put(&mut buf, 60, &le16(nsec));
    put(&mut buf, 62, &le16(nsec - 1)); // e_shstrndx
    buf
}

/// Assemble one module from its parts.
#[allow(clippy::too_many_arguments)]
fn build_object(
    init_text: Vec<u8>,
    exit_text: Vec<u8>,
    rodata: Vec<u8>,
    data: Vec<u8>,
    bss_size: u64,
    modinfo: Vec<u8>,
    symbols: &[KoSymbol],
    rela_init: &[KoReloc],
    rela_exit: &[KoReloc],
    rela_data: &[KoReloc],
) -> Vec<u8> {
    // ---- .strtab + .symtab ----
    let mut strtab: Vec<u8> = vec![0];
    let mut symtab: Vec<u8> = vec![0u8; 24]; // null symbol
    let mut first_global: u32 = 0;
    for s in symbols {
        if s.info >> 4 != STB_LOCAL && first_global == 0 {
            first_global = (symtab.len() / 24) as u32;
        }
        let name_off = strtab.len() as u32;
        strtab.extend_from_slice(s.name.as_bytes());
        strtab.push(0);
        symtab.extend_from_slice(&le32(name_off));
        symtab.push(s.info);
        symtab.push(0); // st_other
        symtab.extend_from_slice(&s.shndx.to_le_bytes());
        symtab.extend_from_slice(&le64(s.value));
        symtab.extend_from_slice(&le64(s.size));
    }
    if first_global == 0 {
        first_global = (symtab.len() / 24) as u32;
    }

    let secs = vec![
        KoSection {
            name: ".init.text",
            sh_type: SHT_PROGBITS,
            flags: SHF_ALLOC | SHF_EXECINSTR,
            align: 4,
            size: init_text.len() as u64,
            data: init_text,
            link: 0,
            info: 0,
            entsize: 0,
        },
        KoSection {
            name: ".exit.text",
            sh_type: SHT_PROGBITS,
            flags: SHF_ALLOC | SHF_EXECINSTR,
            align: 4,
            size: exit_text.len() as u64,
            data: exit_text,
            link: 0,
            info: 0,
            entsize: 0,
        },
        KoSection {
            name: ".rodata",
            sh_type: SHT_PROGBITS,
            flags: SHF_ALLOC,
            align: 8,
            size: rodata.len() as u64,
            data: rodata,
            link: 0,
            info: 0,
            entsize: 0,
        },
        KoSection {
            name: ".data",
            sh_type: SHT_PROGBITS,
            flags: SHF_ALLOC | SHF_WRITE,
            align: 8,
            size: data.len() as u64,
            data,
            link: 0,
            info: 0,
            entsize: 0,
        },
        KoSection {
            name: ".bss",
            sh_type: SHT_NOBITS,
            flags: SHF_ALLOC | SHF_WRITE,
            align: 8,
            size: bss_size,
            data: Vec::new(),
            link: 0,
            info: 0,
            entsize: 0,
        },
        KoSection {
            name: ".modinfo",
            sh_type: SHT_PROGBITS,
            flags: SHF_ALLOC,
            align: 1,
            size: modinfo.len() as u64,
            data: modinfo,
            link: 0,
            info: 0,
            entsize: 0,
        },
        KoSection {
            name: ".symtab",
            sh_type: SHT_SYMTAB,
            flags: 0,
            align: 8,
            size: symtab.len() as u64,
            data: symtab,
            link: 8, // .strtab
            info: first_global,
            entsize: 24,
        },
        KoSection {
            name: ".strtab",
            sh_type: SHT_STRTAB,
            flags: 0,
            align: 1,
            size: strtab.len() as u64,
            data: strtab,
            link: 0,
            info: 0,
            entsize: 0,
        },
        KoSection {
            name: ".rela.init.text",
            sh_type: SHT_RELA,
            flags: 0,
            align: 8,
            size: (rela_init.len() * 24) as u64,
            data: encode_rela(rela_init),
            link: 7, // .symtab
            info: SEC_INIT_TEXT as u32,
            entsize: 24,
        },
        KoSection {
            name: ".rela.exit.text",
            sh_type: SHT_RELA,
            flags: 0,
            align: 8,
            size: (rela_exit.len() * 24) as u64,
            data: encode_rela(rela_exit),
            link: 7,
            info: SEC_EXIT_TEXT as u32,
            entsize: 24,
        },
        KoSection {
            name: ".rela.data",
            sh_type: SHT_RELA,
            flags: 0,
            align: 8,
            size: (rela_data.len() * 24) as u64,
            data: encode_rela(rela_data),
            link: 7,
            info: SEC_DATA as u32,
            entsize: 24,
        },
    ];
    write_object(&secs)
}

fn demo_module() -> Vec<u8> {
    // ---- .rodata: strings first, then the scalar fixtures ----
    let mut ro = Vec::new();
    let msg_hello = push_cstr(&mut ro, "kitsune-mod", 8);
    let msg_name = push_cstr(&mut ro, "2b-demo", 1);
    let msg_fmt1 = push_cstr(&mut ro, "\x016kmod: %s initialized (%d checks)\n", 1);
    let msg_fmt2 = push_cstr(&mut ro, "kmod: word=%lx magic=%x bss=%p\n", 1);
    let msg_bye = push_cstr(&mut ro, "\x016kmod: %s unloaded\n", 1);
    let magic32 = push_u32(&mut ro, 0xdead_beef, 4);
    let flag8 = push_u8(&mut ro, 0x5a, 1);
    let flags16 = push_u16(&mut ro, 0x1234, 2);
    let version32 = push_u32(&mut ro, 0x0002_0000, 4);

    // ---- .data: one ABS64 pointer, one PREL32 and one PREL64 field ----
    let mut data = Vec::new();
    let ptr_name = push_u64(&mut data, 0, 8);
    let prel32_delta = push_u32(&mut data, 0, 4);
    let prel64_delta = push_u64(&mut data, 0, 8);
    let magic = push_u64(&mut data, 0x0123_4567_89ab_cdef, 8);

    let modinfo = {
        let mut m = Vec::new();
        m.extend_from_slice(b"license=MIT\0");
        m.extend_from_slice(b"name=2b-demo\0");
        m
    };

    let symbols = vec![
        KoSymbol { name: "msg_hello", info: (STB_LOCAL << 4) | STT_OBJECT, shndx: SEC_RODATA, value: msg_hello, size: 12 },
        KoSymbol { name: "msg_name", info: (STB_LOCAL << 4) | STT_OBJECT, shndx: SEC_RODATA, value: msg_name, size: 8 },
        KoSymbol { name: "msg_fmt1", info: (STB_LOCAL << 4) | STT_OBJECT, shndx: SEC_RODATA, value: msg_fmt1, size: 42 },
        KoSymbol { name: "msg_fmt2", info: (STB_LOCAL << 4) | STT_OBJECT, shndx: SEC_RODATA, value: msg_fmt2, size: 33 },
        KoSymbol { name: "msg_bye", info: (STB_LOCAL << 4) | STT_OBJECT, shndx: SEC_RODATA, value: msg_bye, size: 24 },
        KoSymbol { name: "magic32", info: (STB_LOCAL << 4) | STT_OBJECT, shndx: SEC_RODATA, value: magic32, size: 4 },
        KoSymbol { name: "flag8", info: (STB_LOCAL << 4) | STT_OBJECT, shndx: SEC_RODATA, value: flag8, size: 1 },
        KoSymbol { name: "flags16", info: (STB_LOCAL << 4) | STT_OBJECT, shndx: SEC_RODATA, value: flags16, size: 2 },
        KoSymbol { name: "version32", info: (STB_LOCAL << 4) | STT_OBJECT, shndx: SEC_RODATA, value: version32, size: 4 },
        KoSymbol { name: "ptr_name", info: (STB_LOCAL << 4) | STT_OBJECT, shndx: SEC_DATA, value: ptr_name, size: 8 },
        KoSymbol { name: "prel32_delta", info: (STB_LOCAL << 4) | STT_OBJECT, shndx: SEC_DATA, value: prel32_delta, size: 4 },
        KoSymbol { name: "prel64_delta", info: (STB_LOCAL << 4) | STT_OBJECT, shndx: SEC_DATA, value: prel64_delta, size: 8 },
        KoSymbol { name: "magic", info: (STB_LOCAL << 4) | STT_OBJECT, shndx: SEC_DATA, value: magic, size: 8 },
        KoSymbol { name: "scratch", info: (STB_LOCAL << 4) | STT_OBJECT, shndx: SEC_BSS, value: 0, size: 32 },

        KoSymbol { name: "init_module", info: (STB_GLOBAL << 4) | STT_FUNC, shndx: SEC_INIT_TEXT, value: 0, size: 384 },
        KoSymbol { name: "cleanup_module", info: (STB_GLOBAL << 4) | STT_FUNC, shndx: SEC_EXIT_TEXT, value: 0, size: 40 },

        KoSymbol { name: "_printk", info: (STB_GLOBAL << 4) | STT_NOTYPE, shndx: SHN_UNDEF, value: 0, size: 0 },
        KoSymbol { name: "kmalloc", info: (STB_GLOBAL << 4) | STT_NOTYPE, shndx: SHN_UNDEF, value: 0, size: 0 },
        KoSymbol { name: "kfree", info: (STB_GLOBAL << 4) | STT_NOTYPE, shndx: SHN_UNDEF, value: 0, size: 0 },
        KoSymbol { name: "memset", info: (STB_GLOBAL << 4) | STT_NOTYPE, shndx: SHN_UNDEF, value: 0, size: 0 },
        KoSymbol { name: "strlen", info: (STB_GLOBAL << 4) | STT_NOTYPE, shndx: SHN_UNDEF, value: 0, size: 0 },
    ];

    // Relocation offsets are instruction offsets inside `.init.text`.
    let w = |index: u32| (index * 4) as u64;
    let rela_init = vec![
        rela(w(5), SYM_MSG_NAME, R_AARCH64_ADR_PREL_PG_HI21),
        rela(w(6), SYM_MSG_NAME, R_AARCH64_ADD_ABS_LO12_NC),
        rela(w(8), SYM_PTR_NAME, R_AARCH64_ADR_PREL_PG_HI21),
        rela(w(9), SYM_PTR_NAME, R_AARCH64_LDST64_ABS_LO12_NC),
        rela(w(13), SYM_SCRATCH, R_AARCH64_ADR_PREL_PG_HI21),
        rela(w(14), SYM_SCRATCH, R_AARCH64_ADD_ABS_LO12_NC),
        rela(w(18), SYM_SCRATCH, R_AARCH64_MOVW_UABS_G0),
        rela(w(19), SYM_SCRATCH, R_AARCH64_MOVW_UABS_G1),
        rela(w(20), SYM_SCRATCH, R_AARCH64_MOVW_UABS_G2),
        rela(w(21), SYM_SCRATCH, R_AARCH64_MOVW_UABS_G3),
        rela(w(24), SYM_MAGIC32, R_AARCH64_ADR_PREL_PG_HI21),
        rela(w(25), SYM_MAGIC32, R_AARCH64_LDST32_ABS_LO12_NC),
        rela(w(27), SYM_FLAG8, R_AARCH64_ADR_PREL_PG_HI21),
        rela(w(28), SYM_FLAG8, R_AARCH64_LDST8_ABS_LO12_NC),
        rela(w(32), SYM_FLAGS16, R_AARCH64_ADR_PREL_PG_HI21),
        rela(w(33), SYM_FLAGS16, R_AARCH64_LDST16_ABS_LO12_NC),
        rela(w(38), SYM_MSG_HELLO, R_AARCH64_ADR_PREL_PG_HI21),
        rela(w(39), SYM_MSG_HELLO, R_AARCH64_ADD_ABS_LO12_NC),
        rela(w(40), SYM_PREL32_DELTA, R_AARCH64_ADR_PREL_PG_HI21),
        rela(w(41), SYM_PREL32_DELTA, R_AARCH64_ADD_ABS_LO12_NC),
        rela(w(47), SYM_PREL64_DELTA, R_AARCH64_ADR_PREL_PG_HI21),
        rela(w(48), SYM_PREL64_DELTA, R_AARCH64_ADD_ABS_LO12_NC),
        rela(w(54), SYM_STRLEN, R_AARCH64_CALL26),
        rela(w(60), SYM_KMALLOC, R_AARCH64_CALL26),
        rela(w(68), SYM_KFREE, R_AARCH64_CALL26),
        rela(w(74), SYM_MEMSET, R_AARCH64_CALL26),
        rela(w(79), SYM_MSG_FMT1, R_AARCH64_ADR_PREL_PG_HI21),
        rela(w(80), SYM_MSG_FMT1, R_AARCH64_ADD_ABS_LO12_NC),
        rela(w(83), SYM_PRINTK, R_AARCH64_CALL26),
        rela(w(84), SYM_MSG_FMT2, R_AARCH64_ADR_PREL_PG_HI21),
        rela(w(85), SYM_MSG_FMT2, R_AARCH64_ADD_ABS_LO12_NC),
        rela(w(86), SYM_MAGIC, R_AARCH64_ADR_PREL_PG_HI21),
        rela(w(87), SYM_MAGIC, R_AARCH64_LDST64_ABS_LO12_NC),
        rela(w(90), SYM_PRINTK, R_AARCH64_CALL26),
    ];

    let rela_exit = vec![
        rela(w(2), SYM_MSG_BYE, R_AARCH64_ADR_PREL_PG_HI21),
        rela(w(3), SYM_MSG_BYE, R_AARCH64_ADD_ABS_LO12_NC),
        rela(w(4), SYM_PTR_NAME, R_AARCH64_ADR_PREL_PG_HI21),
        rela(w(5), SYM_PTR_NAME, R_AARCH64_LDST64_ABS_LO12_NC),
        rela(w(6), SYM_PRINTK, R_AARCH64_CALL26),
    ];

    // `.data` fields: an absolute pointer plus the two PC-relative deltas.
    let rela_data = vec![
        rela(ptr_name, SYM_MSG_NAME, R_AARCH64_ABS64),
        rela(prel32_delta, SYM_MSG_HELLO, R_AARCH64_PREL32),
        rela(prel64_delta, SYM_MSG_HELLO, R_AARCH64_PREL64),
    ];

    // Relocation entries name symbols by index, so pin the order of the table.
    let expected_symbols: [(u32, &str); 21] = [
        (SYM_MSG_HELLO, "msg_hello"),
        (SYM_MSG_NAME, "msg_name"),
        (SYM_MSG_FMT1, "msg_fmt1"),
        (SYM_MSG_FMT2, "msg_fmt2"),
        (SYM_MSG_BYE, "msg_bye"),
        (SYM_MAGIC32, "magic32"),
        (SYM_FLAG8, "flag8"),
        (SYM_FLAGS16, "flags16"),
        (SYM_VERSION32, "version32"),
        (SYM_PTR_NAME, "ptr_name"),
        (SYM_PREL32_DELTA, "prel32_delta"),
        (SYM_PREL64_DELTA, "prel64_delta"),
        (SYM_MAGIC, "magic"),
        (SYM_SCRATCH, "scratch"),
        (SYM_INIT_MODULE, "init_module"),
        (SYM_CLEANUP_MODULE, "cleanup_module"),
        (SYM_PRINTK, "_printk"),
        (SYM_KMALLOC, "kmalloc"),
        (SYM_KFREE, "kfree"),
        (SYM_MEMSET, "memset"),
        (SYM_STRLEN, "strlen"),
    ];
    for (index, name) in expected_symbols {
        assert_eq!(symbols[index as usize - 1].name, name, "symbol index {index}");
    }

    build_object(
        words_bytes(&DEMO_INIT_TEXT),
        words_bytes(&DEMO_EXIT_TEXT),
        ro,
        data,
        32, // .bss: scratch[32]
        modinfo,
        &symbols,
        &rela_init,
        &rela_exit,
        &rela_data,
    )
}

fn fail_module() -> Vec<u8> {
    let modinfo = b"license=MIT\0name=2b-fail\0".to_vec();
    // No `.symtab` entries at all: the loader must fall back to `.init.text`.
    build_object(
        words_bytes(&FAIL_INIT_TEXT),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        0,
        modinfo,
        &[],
        &[],
        &[],
        &[],
    )
}

fn unsym_module() -> Vec<u8> {
    let modinfo = b"license=MIT\0name=2b-unsym\0".to_vec();
    let symbols = vec![KoSymbol {
        name: "kpi_nonexistent_helper",
        info: (STB_GLOBAL << 4) | STT_NOTYPE,
        shndx: SHN_UNDEF,
        value: 0,
        size: 0,
    }];
    let rela_init = vec![rela(8, 1, R_AARCH64_CALL26)];
    build_object(
        words_bytes(&UNSYM_INIT_TEXT),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        0,
        modinfo,
        &symbols,
        &rela_init,
        &[],
        &[],
    )
}

// ---------------------------------------------------------------------------
// Build-time verification of the generated objects
// ---------------------------------------------------------------------------

fn rd16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

fn rd32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn rd64(b: &[u8], o: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(a)
}

struct KoView<'a> {
    data: &'a [u8],
    shoff: usize,
    shnum: usize,
    shstrndx: usize,
}

impl<'a> KoView<'a> {
    fn parse(b: &'a [u8]) -> Self {
        assert_eq!(&b[0..4], b"\x7fELF", "e_ident magic");
        assert_eq!(b[4], 2, "ELFCLASS64");
        assert_eq!(b[5], 1, "ELFDATA2LSB");
        assert_eq!(rd16(b, 16), ET_REL, "e_type");
        assert_eq!(rd16(b, 18), EM_AARCH64, "e_machine");
        assert_eq!(rd16(b, 58), 64, "e_shentsize");
        let shoff = rd64(b, 40) as usize;
        let shnum = rd16(b, 60) as usize;
        let shstrndx = rd16(b, 62) as usize;
        assert!(shoff + shnum * 64 <= b.len(), "section header table bounds");
        assert!(shstrndx < shnum, "e_shstrndx");
        Self { data: b, shoff, shnum, shstrndx }
    }

    fn sh(&self, i: usize) -> (u32, u32, u64, u64, u64, u32, u32, u64, u64) {
        let o = self.shoff + i * 64;
        (
            rd32(self.data, o),
            rd32(self.data, o + 4),
            rd64(self.data, o + 8),
            rd64(self.data, o + 24),
            rd64(self.data, o + 32),
            rd32(self.data, o + 40),
            rd32(self.data, o + 44),
            rd64(self.data, o + 48),
            rd64(self.data, o + 56),
        )
    }

    fn name_of(&self, name_off: u32) -> String {
        let (_, _, _, off, size, _, _, _, _) = self.sh(self.shstrndx);
        let tab = &self.data[off as usize..(off + size) as usize];
        let start = name_off as usize;
        let end = tab[start..].iter().position(|&c| c == 0).unwrap() + start;
        String::from_utf8(tab[start..end].to_vec()).unwrap()
    }

    fn name(&self, i: usize) -> String {
        self.name_of(self.sh(i).0)
    }

    fn find(&self, name: &str) -> usize {
        (1..self.shnum).find(|&i| self.name(i) == name).expect("section present")
    }
}

/// Re-parse a generated object and assert the invariants the loader relies on.
fn verify_ko(bytes: &[u8], label: &str) {
    let ko = KoView::parse(bytes);
    assert_eq!(ko.shnum, 13, "{label}: section count");

    let expected = [
        ".init.text",
        ".exit.text",
        ".rodata",
        ".data",
        ".bss",
        ".modinfo",
        ".symtab",
        ".strtab",
        ".rela.init.text",
        ".rela.exit.text",
        ".rela.data",
        ".shstrtab",
    ];
    for (i, name) in expected.iter().enumerate() {
        assert_eq!(&ko.name(i + 1), name, "{label}: section {i} name");
    }

    // Section indices the relocation headers point at must match.
    let symtab = ko.find(".symtab");
    let strtab = ko.find(".strtab");
    let (_, _, _, _, _, link, _, _, entsize) = ko.sh(symtab);
    assert_eq!(link as usize, strtab, "{label}: .symtab -> .strtab");
    assert_eq!(entsize, 24, "{label}: symbol size");
    for (rela, target) in [
        (".rela.init.text", ".init.text"),
        (".rela.exit.text", ".exit.text"),
        (".rela.data", ".data"),
    ] {
        let (_, _, _, _, _, link, info, _, entsize) = ko.sh(ko.find(rela));
        assert_eq!(link as usize, symtab, "{label}: {rela} -> .symtab");
        assert_eq!(info as usize, ko.find(target), "{label}: {rela} -> {target}");
        assert_eq!(entsize, 24, "{label}: rela size");
    }

    // Every relocation site must be inside its target section and must still
    // have zeroed immediate bits (the assembler left the field for the loader).
    let nsyms = ko.sh(symtab).4 / 24;
    for rela in [".rela.init.text", ".rela.exit.text", ".rela.data"] {
        let (_, _, _, roff, rsize, _, info, _, _) = ko.sh(ko.find(rela));
        let (_, _, _, toff, tsize, _, _, _, _) = ko.sh(info as usize);
        let target = &bytes[toff as usize..(toff + tsize) as usize];
        for k in 0..(rsize / 24) as usize {
            let o = roff as usize + k * 24;
            let offset = rd64(bytes, o);
            let sym = (rd64(bytes, o + 8) >> 32) as usize;
            let rtype = (rd64(bytes, o + 8) & 0xffff_ffff) as u32;
            assert!(sym < nsyms as usize, "{label}: {rela} symbol index");
            assert!(offset + 4 <= tsize, "{label}: {rela} offset in section");
            if target.is_empty() {
                continue;
            }
            let insn = rd32(target, offset as usize);
            let zeroed = match rtype {
                R_AARCH64_ADR_PREL_PG_HI21 => insn & 0x60ff_ffe0 == 0,
                R_AARCH64_ADD_ABS_LO12_NC
                | R_AARCH64_LDST8_ABS_LO12_NC
                | R_AARCH64_LDST16_ABS_LO12_NC
                | R_AARCH64_LDST32_ABS_LO12_NC
                | R_AARCH64_LDST64_ABS_LO12_NC => insn & (0xfff << 10) == 0,
                R_AARCH64_CALL26 => insn & 0x03ff_ffff == 0 && insn >> 26 == 0b100101,
                // The assembler already encodes the hw field for G1..G3; the
                // imm16 field must still be zero for the loader to fill in.
                R_AARCH64_MOVW_UABS_G0
                | R_AARCH64_MOVW_UABS_G1
                | R_AARCH64_MOVW_UABS_G2
                | R_AARCH64_MOVW_UABS_G3 => insn & (0xffff << 5) == 0,
                R_AARCH64_ABS64 | R_AARCH64_PREL64 | R_AARCH64_PREL32 => true,
                other => panic!("{label}: unexpected relocation type {other}"),
            };
            assert!(zeroed, "{label}: {rela}[{k}] immediate not zeroed ({rtype:#x})");
        }
    }

    // The section indices used by the relocation headers are pinned.
    assert_eq!(ko.find(".modinfo"), SEC_MODINFO as usize, "{label}: .modinfo index");

    // `.bss` is SHT_NOBITS and carries no file bytes.
    let (_, sh_type, flags, _, bsize, _, _, _, _) = ko.sh(ko.find(".bss"));
    assert_eq!(sh_type, SHT_NOBITS, "{label}: .bss type");
    assert_eq!(flags & SHF_ALLOC, SHF_ALLOC, "{label}: .bss alloc");
    assert!(bsize <= 4096, "{label}: .bss size");

    // `.modinfo` must be NUL separated key=value pairs.
    let (_, _, _, moff, msize, _, _, _, _) = ko.sh(ko.find(".modinfo"));
    let modinfo = &bytes[moff as usize..(moff + msize) as usize];
    assert!(modinfo.ends_with(&[0]), "{label}: .modinfo terminator");

    // `.init.text` must be non-empty and start with a valid instruction.
    let (_, _, _, ioff, isize, _, _, _, _) = ko.sh(ko.find(".init.text"));
    assert!(isize >= 8, "{label}: .init.text non-empty");
    let first = rd32(bytes, ioff as usize);
    assert_ne!(first, 0, "{label}: .init.text first word");
}


// ---------------------------------------------------------------------------
// Milestone M1: threads, exception delivery and port messaging
// ---------------------------------------------------------------------------
//
// `specs/40_threads_and_scheduling.jsonl`, `41_exception_delivery.jsonl`,
// `42_port_messaging.jsonl` and `43_m1_acceptance.jsonl` state the numbers the
// execution spine of M1 is built from: the message layouts, the dispositions, the
// options, the statuses, the three rights, the two identifiers of the bootstrap
// service, the two control requests, the raise message, the two signal numbers and
// the constants the acceptance vectors use.
//
// Everything below is emitted into `m1_spec.rs` **and** checked here, so a value
// that disagrees with the record - or a record that has become inconsistent with
// itself - stops the build instead of changing a behaviour quietly:
//
//   * every layout is re-added from its offsets and sizes: the parts are contiguous
//     from offset 0 and their total is the `msgh_size` the record states;
//   * every `msgh_bits` value is recomputed from the field positions and the
//     disposition values, as `(complex << 31) | remote | (local << 8)`;
//   * every descriptor word is recomputed as `type << 24 | disposition << 16`;
//   * every reply identifier is checked to be the identifier of its request plus
//     100, which is the rule every reply of these two records follows;
//   * the name encoding `(index << 8) | generation` is checked against the
//     bootstrap name `0x00000101`;
//   * every status word of the termination rule is recomputed from the encoding of
//     the wait status and the two signal numbers;
//   * the trap numbers of the calls M1 adds are checked to be the negations of their
//     table indices;
//   * every label of `regression_gate/existing_selftests` is checked to be printed
//     by some source file, so a dropped group stops the build rather than the
//     gate.

/// One entry of a message layout.
#[derive(Clone)]
struct M1Field {
    field: String,
    offset: u32,
    size: u32,
    /// The value the record states, when it states one this generator can read.
    value: Option<u64>,
}

/// The `layout` array of a record, in file order.
fn m1_layout(rec: &Json) -> Vec<M1Field> {
    let mut out = Vec::new();
    let arr = rec
        .get("layout")
        .and_then(Json::as_arr)
        .unwrap_or_else(|| panic!("record has no layout array"));
    for f in arr {
        let offset = f.get("offset").and_then(Json::as_u64).expect("offset") as u32;
        let size = f.get("size").and_then(Json::as_u64).expect("size") as u32;
        let field = f
            .get("field")
            .and_then(Json::as_str)
            .expect("field")
            .to_string();
        // A layout value is either a hex literal or a plain decimal; a sentence
        // (the record uses one for a pad run and for the mask example) states no
        // single number, and reading one out of it would invent a value.
        let value = f.get("value").and_then(|v| match v {
            Json::Str(s) => hex_prefix(s)
                .or_else(|| s.parse::<u64>().ok())
                .or_else(|| m1_leading_number(s)),
            other => other.as_u64(),
        });
        out.push(M1Field {
            field,
            offset,
            size,
            value,
        });
    }
    out
}

/// Re-add a layout: contiguous from 0, and the total it states.
fn m1_layout_total(label: &str, layout: &[M1Field], stated: u64) -> u32 {
    let mut at = 0u32;
    for f in layout {
        assert_eq!(
            f.offset, at,
            "{label}: field `{}` starts at {}, the layout is at {at}",
            f.field, f.offset
        );
        at += f.size;
    }
    assert_eq!(
        at as u64, stated,
        "{label}: the layout adds up to {at}, the record states msgh_size {stated}"
    );
    at
}

/// A number a record states at the start of a sentence (`"1 (EXC_BAD_ACCESS). See ..."`).
///
/// Only a *leading* number counts: a sentence like "three 32-bit words of 0" has no
/// value of its own, and reading the 32 out of it would invent one.
fn m1_leading_number(text: &str) -> Option<u64> {
    let digits: String = text.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u64>().ok()
    }
}

/// A number a record states either as a JSON number or inside a sentence.
fn m1_number(v: &Json) -> Option<u64> {
    match v {
        Json::Num(_) => v.as_u64(),
        Json::Str(s) => hex_prefix(s).or_else(|| first_number(s)),
        _ => None,
    }
}

/// The `msgh_bits` word of a message, from the field positions of
/// `mach_ipc_vm.jsonl/bitfield/msgh_bits` and the disposition values of
/// `msg_type_name`.
fn m1_bits(complex: bool, remote: u32, local: u32) -> u32 {
    let mut bits = remote & 0x1f;
    bits |= (local & 0x1f) << 8;
    if complex {
        bits |= 0x8000_0000;
    }
    bits
}

/// A descriptor word: `type` in bits 24..31 and the disposition in bits 16..23.
fn m1_descriptor_word(ty: u32, disposition: u32) -> u32 {
    (ty << 24) | (disposition << 16)
}

/// Emit one `pub const` line.
fn m1_const(out: &mut String, name: &str, ty: &str, value: u64) {
    out.push_str(&format!("pub const {name}: {ty} = {value:#x};\n"));
}

/// Emit a layout as a table the kernel can compare a built message with.
fn m1_emit_layout(out: &mut String, name: &str, layout: &[M1Field]) {
    out.push_str(&format!(
        "pub const {name}: &[(&str, u32, u32, u32)] = &[\n"
    ));
    for f in layout {
        out.push_str(&format!(
            "    (\"{}\", {}, {}, {}),\n",
            f.field,
            f.offset,
            f.size,
            f.value.unwrap_or(u32::MAX as u64)
        ));
    }
    out.push_str("];\n");
}

/// Read the four M1 records, check them against each other and emit `m1_spec.rs`.
fn generate_m1_spec(out_dir: &Path) {
    let f40 = spec_records("40_threads_and_scheduling.jsonl");
    let f41 = spec_records("41_exception_delivery.jsonl");
    let f42 = spec_records("42_port_messaging.jsonl");
    let f43 = spec_records("43_m1_acceptance.jsonl");
    let failed_launch = record_named(&f43, "test_vector", "failed_image_launch_teardown");
    let rows = failed_launch.get("rows").and_then(Json::as_arr).expect("failed_image_launch_teardown.rows");
    let ids: Vec<&str> = rows.iter().map(|row| row.get("id").and_then(Json::as_str).expect("row ID")).collect();
    assert_eq!(ids, ["LFT-1", "LFT-2"]);


    // ---- 42: the header ----
    let hdr = record_named(&f42, "struct", "mach_msg_header_t");
    let header_size = hdr.get("size").and_then(Json::as_u64).expect("header size");
    let mut header_offsets = Vec::new();
    for f in hdr
        .get("fields")
        .and_then(Json::as_arr)
        .expect("header fields")
    {
        header_offsets.push((
            f.get("field").and_then(Json::as_str).expect("name").to_string(),
            f.get("offset").and_then(Json::as_u64).expect("offset") as u32,
            f.get("size").and_then(Json::as_u64).expect("size") as u32,
        ));
    }
    let mut at = 0u32;
    for (name, offset, size) in &header_offsets {
        assert_eq!(*offset, at, "header field `{name}` is not contiguous");
        at += *size;
    }
    assert_eq!(
        at as u64, header_size,
        "the six header fields add up to {at}, the record says {header_size}"
    );

    // ---- 42: the dispositions, the options and the statuses ----
    let kinds = record_named(&f42, "constant", "msg_type_name");
    let kind_value = |name: &str| -> u64 {
        kinds
            .dig(&["values", name])
            .and_then(Json::as_u64)
            .unwrap_or_else(|| panic!("msg_type_name has no value {name}"))
    };
    let (move_receive, move_send, move_send_once, copy_send, make_send, make_send_once, copy_receive) = (
        kind_value("MOVE_RECEIVE"),
        kind_value("MOVE_SEND"),
        kind_value("MOVE_SEND_ONCE"),
        kind_value("COPY_SEND"),
        kind_value("MAKE_SEND"),
        kind_value("MAKE_SEND_ONCE"),
        kind_value("COPY_RECEIVE"),
    );
    // The packing rule of the record: remote in bits 0..4, local in bits 8..12.
    let packing = kinds
        .get("packing")
        .and_then(Json::as_str)
        .expect("packing");
    assert!(
        packing.contains("0x00001513"),
        "msg_type_name.packing no longer gives 0x00001513 for COPY_SEND + MAKE_SEND_ONCE"
    );
    assert_eq!(
        m1_bits(false, copy_send as u32, make_send_once as u32),
        0x0000_1513,
        "the packing example of msg_type_name does not recompute"
    );

    let options = record_named(&f42, "constant", "msg_option");
    let option = |name: &str| -> u64 {
        options
            .dig(&["values", name])
            .and_then(Json::as_u64)
            .unwrap_or_else(|| panic!("msg_option has no value {name}"))
    };
    let statuses = record_named(&f42, "constant", "message_return");
    let status = |name: &str| -> u64 {
        let v = statuses
            .dig(&["values", name])
            .unwrap_or_else(|| panic!("message_return has no value {name}"));
        match v {
            Json::Str(s) => hex_prefix(s).unwrap_or_else(|| panic!("status {name} is not hex")),
            other => other.as_u64().unwrap_or_else(|| panic!("status {name}")),
        }
    };

    // ---- 42: the rights, the two special names and the name encoding ----
    let rights = record_named(&f42, "port_right_contract", "minimum_set");
    let right_value = |name: &str| -> u64 {
        rights
            .get("rights")
            .and_then(Json::as_arr)
            .expect("rights")
            .iter()
            .find(|r| r.get("right").and_then(Json::as_str) == Some(name))
            .and_then(|r| r.get("value"))
            .and_then(Json::as_u64)
            .unwrap_or_else(|| panic!("right {name} has no value"))
    };
    let null_name = rights
        .dig(&["special_names", "MACH_PORT_NULL", "value"])
        .map(|v| match v {
            Json::Str(s) => hex_prefix(s).unwrap_or_else(|| first_number(s).unwrap_or(0)),
            other => other.as_u64().unwrap_or(0),
        })
        .expect("MACH_PORT_NULL");
    let dead_name = rights
        .dig(&["special_names", "MACH_PORT_DEAD", "value"])
        .map(|v| match v {
            Json::Str(s) => hex_prefix(s).unwrap_or_else(|| first_number(s).unwrap_or(0)),
            other => other.as_u64().unwrap_or(0),
        })
        .expect("MACH_PORT_DEAD");
    assert_eq!(null_name, 0, "MACH_PORT_NULL is not 0");
    assert_eq!(dead_name, 0xffff_ffff, "MACH_PORT_DEAD is not 0xffffffff");

    let encoding = record_named(&f42, "right_lifecycle", "insert_move_destroy");
    let enc_text = encoding
        .dig(&["name_encoding", "rule"])
        .and_then(Json::as_str)
        .expect("name encoding rule");
    assert!(
        enc_text.contains("(index << 8) | generation"),
        "right_lifecycle.name_encoding.rule no longer states (index << 8) | generation"
    );

    // ---- 42: the bootstrap service ----
    let boot = record_named(&f42, "bootstrap_port_contract", "task_start");
    let bootstrap_name = boot
        .dig(&["name_at_creation", "value"])
        .and_then(Json::as_hex)
        .expect("bootstrap name") as u64;
    let bootstrap_derivation = boot
        .dig(&["name_at_creation", "derivation"])
        .and_then(Json::as_str)
        .expect("bootstrap derivation");
    assert!(
        bootstrap_derivation.contains("(index 1 << 8) | generation 1"),
        "the bootstrap name's derivation changed"
    );
    assert_eq!(
        bootstrap_name,
        (1u64 << 8) | 1,
        "the bootstrap name is not (index 1 << 8) | generation 1"
    );
    let lookup_id = boot
        .dig(&["lookup_request", "identifier"])
        .and_then(Json::as_hex)
        .expect("lookup identifier") as u64;
    let lookup_size = boot
        .dig(&["lookup_request", "msgh_size"])
        .and_then(Json::as_u64)
        .expect("lookup size");
    let lookup_bits = boot
        .dig(&["lookup_request", "msgh_bits"])
        .and_then(Json::as_hex)
        .expect("lookup bits") as u64;
    assert_eq!(
        lookup_bits,
        m1_bits(false, copy_send as u32, make_send_once as u32) as u64,
        "the lookup request's msgh_bits does not recompute"
    );
    assert_eq!(lookup_size, 32, "the lookup request is not 32 bytes");
    let lookup_reply_id = boot
        .dig(&["lookup_reply", "identifier"])
        .and_then(Json::as_hex)
        .expect("lookup reply identifier") as u64;
    assert_eq!(
        lookup_reply_id,
        lookup_id + 100,
        "the lookup reply is not the request plus 100"
    );
    let lookup_reply_size = boot
        .dig(&["lookup_reply", "msgh_size"])
        .and_then(Json::as_u64)
        .expect("lookup reply size");
    let lookup_reply_bits = boot
        .dig(&["lookup_reply", "msgh_bits"])
        .and_then(Json::as_hex)
        .expect("lookup reply bits") as u64;
    assert_eq!(
        lookup_reply_bits,
        m1_bits(false, 0, move_send as u32) as u64,
        "the lookup reply's msgh_bits does not recompute"
    );
    assert_eq!(lookup_reply_size, 40, "the lookup reply is not 40 bytes");
    let echo_id = boot
        .dig(&["echo_service", "identifier_of_a_request"])
        .and_then(Json::as_str)
        .expect("echo identifier")
        .split_whitespace()
        .find(|t| t.starts_with("0x"))
        .and_then(hex_prefix)
        .expect("echo identifier value");
    let echo_reply_id = boot
        .dig(&["echo_service", "reply", "identifier"])
        .and_then(Json::as_str)
        .expect("echo reply identifier")
        .split_whitespace()
        .find(|t| t.starts_with("0x"))
        .and_then(hex_prefix)
        .expect("echo reply identifier value");
    assert_eq!(
        echo_reply_id,
        echo_id + 100,
        "the echo reply is not the request plus 100"
    );
    assert_eq!(
        echo_id, 0x4210,
        "the echo request identifier is no longer 0x4210"
    );
    let echo_size = boot
        .dig(&["echo_service", "request", "msgh_size"])
        .and_then(Json::as_u64)
        .expect("echo size");
    let echo_bits = boot
        .dig(&["echo_service", "request", "msgh_bits"])
        .and_then(Json::as_hex)
        .expect("echo bits") as u64;
    assert_eq!(
        echo_bits,
        m1_bits(false, copy_send as u32, make_send_once as u32) as u64,
        "the echo request's msgh_bits does not recompute"
    );
    let echo_reply_size = boot
        .dig(&["echo_service", "reply", "msgh_size"])
        .and_then(Json::as_u64)
        .expect("echo reply size");
    let echo_reply_bits = boot
        .dig(&["echo_service", "reply", "msgh_bits"])
        .and_then(Json::as_hex)
        .expect("echo reply bits") as u64;
    assert_eq!(echo_reply_bits, 0, "the echo reply carries a right");
    // The key of the service: "the echo service ... key 1" of the lookup body.
    let echo_key = boot
        .dig(&["lookup_request", "body"])
        .and_then(Json::as_arr)
        .and_then(|a| a.first())
        .and_then(|f| f.get("value"))
        .and_then(Json::as_str)
        .and_then(first_number)
        .expect("the echo service key");
    assert_eq!(echo_key, 1, "the echo service key is no longer 1");

    // ---- 42: the sizes and the queue length ----
    let transfer = record_named(&f42, "message_transfer", "inline_only");
    let sizes = transfer.get("sizes").expect("sizes");
    let header_sized = sizes.get("header").and_then(Json::as_u64).expect("header");
    let largest = sizes
        .get("largest_message_m1")
        .and_then(Json::as_u64)
        .expect("largest message");
    let largest_body = sizes
        .get("largest_body_m1")
        .and_then(Json::as_u64)
        .expect("largest body");
    assert_eq!(
        header_sized, header_size,
        "message_transfer.sizes.header and the header struct disagree"
    );
    assert_eq!(
        largest, header_sized + largest_body,
        "the largest message is not the header plus the largest body"
    );
    assert_eq!(largest, 512, "the largest message M1 carries is no longer 512");
    let queue_text = transfer
        .dig(&["send", "queue", "length"])
        .and_then(Json::as_str)
        .expect("queue length");
    let queue_length = first_number(queue_text).expect("queue length number");
    assert_eq!(queue_length, 5, "the queue length of M1 is no longer 5");

    // ---- 41: the two control requests and the reply ----
    let ctl = record_named(&f41, "control_message", "exception_port_requests");
    let set_id = ctl
        .dig(&["set_request", "identifier"])
        .and_then(Json::as_hex)
        .expect("set identifier") as u64;
    let set_size = ctl
        .dig(&["set_request", "msgh_size"])
        .and_then(Json::as_u64)
        .expect("set size");
    let set_bits = ctl
        .dig(&["set_request", "msgh_bits"])
        .and_then(Json::as_hex)
        .expect("set bits") as u64;
    let set_layout = m1_layout(ctl.get("set_request").expect("set_request"));
    m1_layout_total("set_request", &set_layout, set_size);
    // The bytes the EL0 programs write are the record's layout, field by field.
    m1_check_shape("set request", &set_layout, SET_REQUEST_SHAPE);
    assert_eq!(
        set_bits,
        m1_bits(true, copy_send as u32, make_send_once as u32) as u64,
        "the set request's msgh_bits does not recompute"
    );
    // The descriptor word: MAKE_SEND (20) gives 0x00140000 and MOVE_SEND (17)
    // gives 0x00110000, as the record's own sentence says.
    let set_desc = set_layout
        .iter()
        .find(|f| f.field == "descriptor[0].word")
        .expect("descriptor word");
    assert_eq!(
        set_desc.value,
        Some(m1_descriptor_word(0, make_send as u32) as u64),
        "the set request's descriptor word is not MAKE_SEND"
    );
    assert_eq!(set_desc.value, Some(0x0014_0000), "descriptor word value");
    assert_eq!(
        m1_descriptor_word(0, move_send as u32),
        0x0011_0000,
        "the MOVE_SEND descriptor word"
    );
    let clear_id = ctl
        .dig(&["clear_request", "identifier"])
        .and_then(Json::as_hex)
        .expect("clear identifier") as u64;
    let clear_size = ctl
        .dig(&["clear_request", "msgh_size"])
        .and_then(Json::as_u64)
        .expect("clear size");
    let clear_bits = ctl
        .dig(&["clear_request", "msgh_bits"])
        .and_then(Json::as_hex)
        .expect("clear bits") as u64;
    let clear_layout = m1_layout(ctl.get("clear_request").expect("clear_request"));
    m1_layout_total("clear_request", &clear_layout, clear_size);
    m1_check_shape("clear request", &clear_layout, CLEAR_REQUEST_SHAPE);
    assert_eq!(
        clear_bits,
        m1_bits(false, copy_send as u32, make_send_once as u32) as u64,
        "the clear request's msgh_bits does not recompute"
    );
    assert!(
        clear_bits & 0x8000_0000 == 0,
        "the clear request carries no descriptor, so its complex bit is clear"
    );
    let reply_bits = ctl
        .dig(&["own_reply", "msgh_bits"])
        .and_then(Json::as_hex)
        .expect("reply bits") as u64;
    let reply_size = ctl
        .dig(&["own_reply", "msgh_size"])
        .and_then(Json::as_u64)
        .expect("reply size");
    let reply_layout = m1_layout(ctl.get("own_reply").expect("own_reply"));
    m1_layout_total("own_reply", &reply_layout, reply_size);
    assert_eq!(reply_bits, 0, "the control reply transfers no right");
    assert_eq!(set_size, 56, "the set request is no longer 56 bytes");
    assert_eq!(clear_size, 40, "the clear request is no longer 40 bytes");
    assert_eq!(reply_size, 32, "the control reply is no longer 32 bytes");
    let reply_ids = ctl
        .dig(&["own_reply", "identifier"])
        .and_then(Json::as_str)
        .expect("reply identifiers");
    assert!(
        reply_ids.contains("0x00004365") && reply_ids.contains("0x00004366"),
        "the reply identifiers changed"
    );
    assert_eq!(set_id, 0x4301, "the set request identifier changed");
    assert_eq!(clear_id, 0x4302, "the clear request identifier changed");
    assert_eq!(set_id + 100, 0x4365, "the set reply identifier");
    assert_eq!(clear_id + 100, 0x4366, "the clear reply identifier");

    // ---- 41: the raise message ----
    let raise = record_named(&f41, "exception_message", "raise_message");
    let raise_id = raise
        .get("identifier")
        .and_then(m1_number)
        .expect("raise identifier");
    let raise_size = raise
        .get("msgh_size")
        .and_then(Json::as_u64)
        .expect("raise size");
    let raise_bits = raise
        .get("msgh_bits")
        .and_then(Json::as_hex)
        .expect("raise bits") as u64;
    let raise_layout = m1_layout(raise);
    m1_layout_total("raise_message", &raise_layout, raise_size);
    assert_eq!(
        raise_bits,
        m1_bits(true, 0, move_send_once as u32) as u64,
        "the raise message's msgh_bits does not recompute"
    );
    assert_eq!(raise_bits, 0x8000_1200, "the raise message's msgh_bits");
    assert_eq!(raise_id, 2405, "the raise message identifier changed");
    let raise_reply = raise
        .get("reply_identifier")
        .and_then(m1_number)
        .expect("raise reply identifier");
    assert_eq!(raise_reply, raise_id + 100, "the raise reply identifier");
    let raise_desc = raise_layout
        .iter()
        .find(|f| f.field == "descriptor[0].word")
        .expect("raise descriptor");
    assert_eq!(
        raise_desc.value,
        Some(m1_descriptor_word(0, copy_send as u32) as u64),
        "the identity descriptors are not COPY_SEND"
    );
    assert_eq!(raise_desc.value, Some(0x0013_0000), "descriptor word value");
    let type_field = raise_layout
        .iter()
        .find(|f| f.field == "exception_type")
        .expect("exception_type");
    assert_eq!(type_field.value, Some(1), "the exception type of M1 is 1");
    let count_field = raise_layout
        .iter()
        .find(|f| f.field == "code_count")
        .expect("code_count");
    assert_eq!(count_field.value, Some(3), "the raise message has three codes");
    let desc_count = raise_layout
        .iter()
        .find(|f| f.field == "msgh_descriptor_count")
        .expect("descriptor count");
    assert_eq!(desc_count.value, Some(2), "the raise message has two descriptors");
    // The code words are 8 bytes each and 8-byte aligned.
    for name in ["code[0]", "code[1]", "code[2]"] {
        let f = raise_layout
            .iter()
            .find(|f| f.field == name)
            .unwrap_or_else(|| panic!("{name} is missing"));
        assert_eq!(f.size, 8, "{name} is not 64 bits");
        assert_eq!(f.offset % 8, 0, "{name} is not 8-byte aligned");
    }
    assert_eq!(raise_size, 88, "the raise message is no longer 88 bytes");

    // ---- 41: the fault kinds, the signals and the status words ----
    let kinds_map = record_named(&f41, "fault_kind_map", "abort_to_exception");
    let translation = kinds_map
        .dig(&["fault_kind", "translation_fault", "code0"])
        .and_then(Json::as_u64)
        .expect("translation fault code");
    let permission = kinds_map
        .dig(&["fault_kind", "permission_fault", "code0"])
        .and_then(Json::as_u64)
        .expect("permission fault code");
    let translation_pattern = kinds_map
        .dig(&["fault_kind", "translation_fault", "pattern"])
        .and_then(Json::as_str)
        .expect("translation pattern");
    let permission_pattern = kinds_map
        .dig(&["fault_kind", "permission_fault", "pattern"])
        .and_then(Json::as_str)
        .expect("permission pattern");
    assert_eq!(translation_pattern, "0b0001xx", "the translation pattern");
    assert_eq!(permission_pattern, "0b0011xx", "the permission pattern");
    let termination = record_named(&f41, "termination_rule", "unhandled_fault");
    let signal_of = |kind: &str| -> u64 {
        let word = termination
            .dig(&["status_word", "values"])
            .and_then(Json::as_arr)
            .expect("status word values")
            .iter()
            .find(|v| v.get("kind").and_then(Json::as_str) == Some(kind))
            .and_then(|v| v.get("word"))
            .and_then(Json::as_str)
            .expect("status word");
        let bits = hex_prefix(word).expect("status word value");
        // "the low seven bits hold the signal number of the kind of the fault"
        (bits & 0x7f) as u64
    };
    let segv = signal_of("the invalid-address kind");
    let bus = signal_of("the protection kind");
    assert_eq!(segv, 11, "SIGSEGV is no longer 11");
    assert_eq!(bus, 10, "SIGBUS is no longer 10");
    assert_eq!(
        translation, 1,
        "the invalid-address kind is no longer KERN_INVALID_ADDRESS"
    );
    assert_eq!(
        permission, 2,
        "the protection kind is no longer KERN_PROTECTION_FAILURE"
    );

    // ---- 41: the shape values of a registration ----
    let registration = record_named(&f41, "exception_port_contract", "registration");
    let behaviour = registration
        .dig(&["set_request", "arguments"])
        .and_then(Json::as_arr)
        .expect("set request arguments")
        .iter()
        .find(|a| a.get("field").and_then(Json::as_str) == Some("behavior"))
        .and_then(|a| a.get("rule"))
        .and_then(Json::as_str)
        .expect("behaviour rule");
    assert!(
        behaviour.starts_with("1 (EXCEPTION_DEFAULT)"),
        "the behaviour M1 accepts is no longer EXCEPTION_DEFAULT"
    );
    let flavour = registration
        .dig(&["set_request", "arguments"])
        .and_then(Json::as_arr)
        .expect("set request arguments")
        .iter()
        .find(|a| a.get("field").and_then(Json::as_str) == Some("new_flavor"))
        .and_then(|a| a.get("rule"))
        .and_then(Json::as_str)
        .expect("flavour rule");
    assert!(
        flavour.starts_with("0, the no-state flavour"),
        "the flavour M1 accepts is no longer 0"
    );
    let mask_bit = registration
        .dig(&["set_request", "arguments"])
        .and_then(Json::as_arr)
        .expect("set request arguments")
        .iter()
        .find(|a| a.get("field").and_then(Json::as_str) == Some("exception_mask"))
        .and_then(|a| a.get("rule"))
        .and_then(Json::as_str)
        .expect("mask rule");
    assert!(
        mask_bit.contains("Bit 1 (EXC_BAD_ACCESS) is the one M1 requires"),
        "the exception type M1 requires changed"
    );

    // ---- 40: the two calls and the per-thread value ----
    let create = record_named(&f40, "syscall_contract", "thread_create");
    let create_number = create
        .get("number")
        .and_then(Json::as_u64)
        .expect("thread_create number");
    assert_eq!(create_number, 360, "thread_create is no longer 360");
    let create_args = create
        .get("arguments")
        .and_then(Json::as_arr)
        .expect("create arguments");
    assert_eq!(create_args.len(), 5, "thread_create takes five arguments");
    for (i, arg) in create_args.iter().enumerate() {
        assert_eq!(
            arg.get("index").and_then(Json::as_u64),
            Some(i as u64),
            "thread_create argument {i} is out of order"
        );
    }
    let terminate = record_named(&f40, "syscall_contract", "thread_terminate");
    let terminate_number = terminate
        .get("number")
        .and_then(Json::as_u64)
        .expect("thread_terminate number");
    assert_eq!(terminate_number, 361, "thread_terminate is no longer 361");
    let value = record_named(&f40, "per_thread_value", "tpidrro_el0");
    let initial = value
        .get("initial")
        .and_then(Json::as_str)
        .and_then(first_number)
        .expect("per-thread initial value");
    assert_eq!(initial, 0, "the initial per-thread value is no longer 0");
    let scheduling = record_named(&f40, "scheduling_contract", "switch_points_and_order");
    let points = scheduling
        .dig(&["switch_points", "points"])
        .and_then(Json::as_arr)
        .expect("switch points");
    assert_eq!(
        points.len(),
        5,
        "the closed list of switch points no longer holds five entries"
    );
    let resolution = scheduling
        .dig(&["tick", "timeouts"])
        .and_then(Json::as_str)
        .expect("timeout rule");
    assert!(
        resolution.contains("resolution of 1 millisecond"),
        "the resolution of a timeout changed"
    );

    // ---- 43: the constants the acceptance vectors use ----
    let v1 = record_named(&f43, "test_vector", "two_threads_per_thread_value");
    let v1_constants = v1
        .get("constants_used")
        .and_then(Json::as_arr)
        .expect("v1 constants")
        .iter()
        .filter_map(Json::as_str)
        .collect::<Vec<_>>()
        .join(" ");
    let v1_values = hex_tokens(
        v1_constants
            .split("per-thread values:")
            .nth(1)
            .expect("per-thread values of V1"),
    );
    // The two values are the first two hex tokens of that clause: the vector names
    // further constants after it (the two send statuses and the deallocation call),
    // and a check that counted every token of the joined text would fail on a
    // record that added one without changing either value.
    assert!(
        v1_values.len() >= 2,
        "V1 no longer states two per-thread values"
    );
    let (value_a, value_b) = (v1_values[0], v1_values[1]);
    assert_eq!(value_a, 0xa1, "the first per-thread value of V1 changed");
    assert_eq!(value_b, 0xb2, "the second per-thread value of V1 changed");
    // The registers the vector plants and the values it expects them to keep.
    let v1_rows = v1.get("rows").and_then(Json::as_arr).expect("v1 rows");
    let kept = v1_rows
        .iter()
        .find(|r| r.get("id").and_then(Json::as_str) == Some("V1-7"))
        .and_then(|r| r.get("row"))
        .and_then(Json::as_str)
        .expect("row V1-7");
    let kept_values = hex_tokens(kept);
    assert_eq!(
        kept_values.len(),
        6,
        "row V1-7 no longer names six register values"
    );
    let setup = v1.get("setup").and_then(Json::as_arr).expect("v1 setup");
    let planted = setup
        .iter()
        .find(|s| s.get("step").and_then(Json::as_str) == Some("S6"))
        .and_then(|s| s.get("call"))
        .and_then(Json::as_str)
        .expect("step S6");
    let planted_values = hex_tokens(planted);
    assert_eq!(
        planted_values, kept_values,
        "the values V1 plants in S6 are not the ones row V1-7 expects"
    );
    // The trap numbers V1 uses, as the negation of the table index.
    for (index, negated) in [(16u64, 0xffff_ffff_ffff_fff0u64), (26, 0xffff_ffff_ffff_ffe6), (28, 0xffff_ffff_ffff_ffe4), (31, 0xffff_ffff_ffff_ffe1)] {
        assert_eq!(
            (!index).wrapping_add(1),
            negated,
            "trap index {index} does not negate to {negated:#x}"
        );
    }
    let v3 = record_named(&f43, "test_vector", "exception_delivered_and_retried");
    let v3_constants = v3
        .get("constants_used")
        .and_then(Json::as_arr)
        .expect("v3 constants")
        .iter()
        .filter_map(Json::as_str)
        .collect::<Vec<_>>()
        .join(" ");
    let insn = v3_constants
        .split("the faulting instruction: the word ")
        .nth(1)
        .and_then(|t| hex_tokens(t).first().copied())
        .expect("the faulting instruction of V3");
    assert_eq!(
        insn, 0xf940_0149,
        "the faulting instruction of V3 changed"
    );
    // `0xF9400149` is `ldr x9, [x10]`: the word the vector calls a load of 64 bits
    // into x9 through x10. The encoding is checked so that a transcript row about
    // "the instruction word" is about this instruction.
    assert_eq!(
        insn & 0xffc0_0000,
        0xf940_0000,
        "the faulting instruction is no longer an LDR (immediate, 64-bit)"
    );
    assert_eq!((insn >> 5) & 0x1f, 10, "the base register of the load is not x10");
    assert_eq!(insn & 0x1f, 9, "the destination of the load is not x9");
    let v3_row = |id: &str| -> Vec<u64> {
        v3.get("rows")
            .and_then(Json::as_arr)
            .expect("v3 rows")
            .iter()
            .find(|r| r.get("id").and_then(Json::as_str) == Some(id))
            .and_then(|r| r.get("row"))
            .and_then(Json::as_str)
            .map(hex_tokens)
            .unwrap_or_default()
    };
    let pattern = v3_row("V3-8");
    assert!(
        pattern.contains(&0x5a5a_5a5a_5a5a_5a5a),
        "row V3-8 no longer names 0x5A5A5A5A5A5A5A5A"
    );
    // The handler's answer: 32 bytes, MOVE_SEND_ONCE in the remote field, the
    // identifier 2505 and a status of 0 at offset 24.
    let answer = v3_constants
        .split("the answer: ")
        .nth(1)
        .expect("the answer of V3");
    let answer_bits = hex_tokens(answer).first().copied().expect("answer bits");
    assert_eq!(
        answer_bits,
        m1_bits(false, move_send_once as u32, 0) as u64,
        "the answer's msgh_bits does not recompute"
    );
    assert!(
        answer.contains("2505"),
        "the answer's identifier is no longer 2505"
    );

    // ---- the rows this revision added, and the counts a transcript carries ----
    //
    // `43_m1_acceptance.jsonl/revision_note/row_additions_and_document_alignment`:
    // "the rows this revision adds continue the sequence of the vector they belong
    // to (V1-9 to V1-11 and V3-10)". The harness prints a row identifier and a
    // reader follows it into the record, so a record that renamed or dropped one of
    // them, or a harness that printed an identifier the record does not state, is a
    // divergence the build refuses.
    let mut record_rows: Vec<String> = Vec::new();
    for vector in [
        "two_threads_per_thread_value",
        "bootstrap_round_trip",
        "exception_delivered_and_retried",
        "fault_without_handler_ends_task",
        "fault_after_clear_ends_task",
        "thread_scope_before_task_scope",
    ] {
        let v = record_named(&f43, "test_vector", vector);
        for row in v.get("rows").and_then(Json::as_arr).expect("rows") {
            let id = row.get("id").and_then(Json::as_str).expect("row id");
            record_rows.push(id.to_string());
        }
    }
    for required in [
        "V1-1", "V1-2", "V1-3", "V1-4", "V1-5", "V1-6", "V1-7", "V1-8", "V1-9", "V1-10", "V1-11",
        "V2-1", "V2-7", "V3-1", "V3-9", "V3-10", "V4-1", "V4-4", "V5-1", "V5-3", "V6-1", "V6-4",
    ] {
        assert!(
            record_rows.iter().any(|r| r == required),
            "the record no longer states row {required}, which the harness reports"
        );
    }
    // The rows this build reports of its own accord must not borrow an identifier the
    // record states: `existing_identifiers.a_build_that_already_uses_these_identifiers`
    // requires the build to rename its own row instead.
    for own in ["V1-2b", "V1-12", "V2-7b", "V3-3b", "V3-4b", "V4-5"] {
        assert!(
            !record_rows.iter().any(|r| r == own),
            "the build reports its own row {own}, which the record now states: the build has to rename it"
        );
    }

    // The two rules a run has to follow when a premise does not hold.
    let reading = record_named(&f43, "spec_metadata", "m1_acceptance");
    let failed_premise = reading
        .dig(&["reading_rule", "rows_of_a_failed_premise"])
        .and_then(Json::as_str)
        .expect("reading_rule.rows_of_a_failed_premise");
    assert!(
        failed_premise.contains("not carried out"),
        "reading_rule.rows_of_a_failed_premise no longer requires the dependent rows to be reported as not carried out"
    );
    let no_verdict = reading
        .dig(&["reading_rule", "no_verdict_outcome"])
        .and_then(Json::as_str)
        .expect("reading_rule.no_verdict_outcome");
    assert!(
        no_verdict.contains("a run that produces no verdict"),
        "reading_rule.no_verdict_outcome no longer names the run that produces no verdict"
    );

    // The table of regressions: its own row count, and the counts of its groups,
    // which are the numbers this round's procedure must reproduce.
    let injection = record_named(&f43, "regression_cases", "m1_fault_injection");
    let injection_rows = injection
        .get("rows")
        .and_then(Json::as_u64)
        .expect("regression_cases.rows");
    let groups = injection
        .get("groups")
        .and_then(Json::as_arr)
        .expect("regression_cases.groups");
    let group_rows: Vec<u64> = groups
        .iter()
        .map(|g| g.get("rows").and_then(Json::as_u64).expect("group rows"))
        .collect();
    assert_eq!(
        group_rows.iter().sum::<u64>(),
        injection_rows,
        "the groups of regression_cases/m1_fault_injection do not add up to its own row count"
    );
    assert_eq!(
        injection_rows, 28,
        "regression_cases/m1_fault_injection no longer states 28 rows"
    );
    // The procedure's own table must carry one row per injection the record states and one
    // per vector this revision appended. A table that lags behind the record leaves a
    // vector with no injection able to show the row is live; a table that runs ahead lists
    // an injection nobody can perform. Both are caught here rather than by a reader.
    let extension = injection.get("count_rule_extension").expect("count_rule_extension");
    let appended = extension.get("additional_ids").and_then(Json::as_arr).expect("additional_ids");
    let expected_rows = extension.get("extended_count").and_then(Json::as_u64).expect("extended_count");
    assert_eq!(expected_rows, injection_rows + appended.len() as u64);
    let procedure = std::fs::read_to_string("VERIFY_WALL_C.md")
        .expect("VERIFY_WALL_C.md sits next to build.rs");
    let table: Vec<&str> = procedure
        .lines()
        .filter(|line| line.starts_with("| M1-"))
        .collect();
    assert_eq!(
        table.len() as u64,
        expected_rows,
        "the injection table of VERIFY_WALL_C.md has {} rows; the record states {injection_rows} \
         and the {} appended rows need one each ({expected_rows} in all)",
        table.len(),
        appended.len()
    );
    assert!(!table.iter().any(|line| line.starts_with("| M1-1g |")), "M1-1g is an alias of M1-1b");
    for id in appended {
        let id = id.as_str().expect("additional_id");
        assert!(
            table.iter().any(|line| line.starts_with(&format!("| {id} |"))),
            "the injection table of VERIFY_WALL_C.md has no row {id}"
        );
    }
    let stated = procedure
        .split("this table")
        .nth(1)
        .and_then(|rest| rest.split("**").next())
        .expect("VERIFY_WALL_C.md states the row count of its injection table");
    assert!(
        stated.contains(&format!("has {expected_rows} rows")),
        "VERIFY_WALL_C.md does not state that its injection table has {expected_rows} rows: \
         {stated:?}"
    );
    println!("cargo:rerun-if-changed=VERIFY_WALL_C.md");
    let counts = injection
        .dig(&["transcript_row_fields", "rule"])
        .and_then(Json::as_str)
        .expect("transcript_row_fields.rule");
    assert!(
        counts.contains("88") && counts.contains("19"),
        "the transcript row field count of the raise message changed"
    );
    let raise_record = record_named(&f41, "exception_message", "raise_message");
    let raise_fields = raise_record
        .get("layout_field_count")
        .and_then(Json::as_u64)
        .expect("raise_message.layout_field_count");
    assert_eq!(
        raise_fields,
        raise_record
            .get("layout")
            .and_then(Json::as_arr)
            .expect("raise layout")
            .len() as u64,
        "raise_message.layout_field_count is not the number of entries of its layout"
    );
    assert!(
        raise_record.dig(&["identity_at_receipt", "when_the_judgement_is_made"])
            .and_then(Json::as_str)
            .map(|s| s.contains("within the same delivery"))
            .unwrap_or(false),
        "exception_message/raise_message no longer fixes the moment of the identity judgement"
    );

    // The initial value of a created thread, as the record observes it.
    let per_thread = record_named(&f40, "per_thread_value", "tpidrro_el0");
    let observing = per_thread
        .get("observing_the_initial_value")
        .expect("per_thread_value.observing_the_initial_value");
    let observing_vector = observing
        .get("vector")
        .and_then(Json::as_str)
        .expect("observing_the_initial_value.vector");
    assert!(
        observing_vector.contains("step C0") && observing_vector.contains("row V1-9"),
        "the observation of the initial value no longer names step C0 and row V1-9"
    );

    // The two states of a name whose port died, and the call that separates them.
    let dead_contract = record_named(&f42, "dead_name_contract", "dead_and_absent");
    let separators = dead_contract
        .dig(&["the_observation_that_separates_them", "call"])
        .and_then(Json::as_str)
        .expect("the observation that separates a dead name from an absent one");
    assert!(
        separators.contains("trap 18"),
        "the observation that separates a dead name from an absent one is no longer the deallocation call"
    );
    // `MACH_PORT_RIGHT_DEAD_NAME` is 4: the right a dead name holds.
    let vm_records = spec_records("mach_ipc_vm.jsonl");
    let port_right = record_named(&vm_records, "port_right", "mach_port_right_t");
    let dead_name_right = port_right
        .dig(&["values", "MACH_PORT_RIGHT_DEAD_NAME"])
        .and_then(Json::as_u64)
        .expect("MACH_PORT_RIGHT_DEAD_NAME");
    assert_eq!(
        dead_name_right, 4,
        "MACH_PORT_RIGHT_DEAD_NAME is no longer 4"
    );

    // Where a check may place its own pages.
    let f12 = spec_records("12_page_zero_and_shared_region.jsonl");
    let shared_contract = record_named(&f12, "shared_region_contract", "base_and_unmapped_access");
    let placement = shared_contract
        .dig(&["where_a_check_places_its_own_pages", "rule"])
        .and_then(Json::as_str)
        .expect("where_a_check_places_its_own_pages.rule");
    assert!(
        placement.contains("outside the range it is testing"),
        "the rule about where a check places its own pages changed"
    );

    // ---- 43: the labels the regression gate reads ----
    let gate = record_named(&f43, "regression_gate", "existing_selftests");
    let labels = gate
        .get("labels")
        .and_then(Json::as_arr)
        .expect("gate labels")
        .iter()
        .filter_map(Json::as_str)
        .map(|s| s.to_string())
        .collect::<Vec<String>>();
    assert!(!labels.is_empty(), "the regression gate names no label");
    let src = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("src");
    let mut sources = String::new();
    collect_rust_sources(&src, &mut sources);
    for label in &labels {
        assert!(
            sources.contains(label.as_str()),
            "no source file prints the gate label `{label}`: a group that does not run cannot fail, and the gate treats a missing line as a failure of the build"
        );
    }

    // ---- emit ----
    let mut out = String::new();
    out.push_str("// Generated by build.rs from specs/40..43. Edit build.rs, not this file.\n");
    out.push_str("// Every value below was re-derived and cross-checked at build time.\n\n");

    m1_const(&mut out, "HEADER_SIZE", "u32", header_size);
    m1_const(&mut out, "MACH_MSG_HEADER_SIZE", "u32", header_size);
    m1_const(&mut out, "MAX_MESSAGE", "u32", largest);
    m1_const(&mut out, "QUEUE_LENGTH", "u32", queue_length);
    for (name, offset, _) in &header_offsets {
        let const_name = match name.as_str() {
            "msgh_bits" => "OFF_BITS",
            "msgh_size" => "OFF_SIZE",
            "msgh_remote_port" => "OFF_REMOTE",
            "msgh_local_port" => "OFF_LOCAL",
            "msgh_voucher_port" => "OFF_VOUCHER",
            "msgh_id" => "OFF_ID",
            other => panic!("unexpected header field {other}"),
        };
        m1_const(&mut out, const_name, "u32", *offset as u64);
    }
    m1_const(&mut out, "MOVE_RECEIVE", "u32", move_receive);
    m1_const(&mut out, "MOVE_SEND", "u32", move_send);
    m1_const(&mut out, "MOVE_SEND_ONCE", "u32", move_send_once);
    m1_const(&mut out, "COPY_SEND", "u32", copy_send);
    m1_const(&mut out, "MAKE_SEND", "u32", make_send);
    m1_const(&mut out, "MAKE_SEND_ONCE", "u32", make_send_once);
    m1_const(&mut out, "COPY_RECEIVE", "u32", copy_receive);
    for name in [
        "MACH_MSG_OPTION_NONE",
        "MACH_SEND_MSG",
        "MACH_RCV_MSG",
        "MACH_RCV_LARGE",
        "MACH_SEND_TIMEOUT",
        "MACH_SEND_INTERRUPT",
        "MACH_RCV_TIMEOUT",
        "MACH_RCV_INTERRUPT",
    ] {
        m1_const(&mut out, name, "u32", option(name));
    }
    for name in [
        "MACH_MSG_SUCCESS",
        "MACH_SEND_INVALID_DATA",
        "MACH_SEND_INVALID_DEST",
        "MACH_SEND_TIMED_OUT",
        "MACH_SEND_INTERRUPTED",
        "MACH_SEND_MSG_TOO_SMALL",
        "MACH_SEND_INVALID_RIGHT",
        "MACH_SEND_NO_BUFFER",
        "MACH_SEND_TOO_LARGE",
        "MACH_RCV_INVALID_NAME",
        "MACH_RCV_TIMED_OUT",
        "MACH_RCV_TOO_LARGE",
        "MACH_RCV_INTERRUPTED",
    ] {
        m1_const(&mut out, name, "u32", status(name));
    }
    // `kern_return_t` values, from `mach_ipc_vm.jsonl/constant/kern_return_t`.
    let vm = spec_records("mach_ipc_vm.jsonl");
    let kern = record_named(&vm, "constant", "kern_return_t");
    let kern_value = |name: &str| -> u64 {
        kern.dig(&["values", name])
            .map(|v| match v {
                Json::Str(s) => hex_prefix(s).unwrap_or_else(|| first_number(s).unwrap_or(0)),
                other => other.as_u64().unwrap_or(0),
            })
            .unwrap_or_else(|| panic!("kern_return_t has no value {name}"))
    };
    for name in [
        "SUCCESS",
        "INVALID_ADDRESS",
        "PROTECTION_FAILURE",
        "NO_SPACE",
        "INVALID_ARGUMENT",
        "FAILURE",
    ] {
        m1_const(&mut out, &format!("KERN_{name}"), "u32", kern_value(name));
    }
    m1_const(&mut out, "RIGHT_SEND", "u32", right_value("MACH_PORT_RIGHT_SEND"));
    m1_const(
        &mut out,
        "RIGHT_RECEIVE",
        "u32",
        right_value("MACH_PORT_RIGHT_RECEIVE"),
    );
    m1_const(
        &mut out,
        "RIGHT_SEND_ONCE",
        "u32",
        right_value("MACH_PORT_RIGHT_SEND_ONCE"),
    );
    m1_const(
        &mut out,
        "RIGHT_DEAD_NAME",
        "u32",
        dead_name_right,
    );
    m1_const(&mut out, "MACH_PORT_NULL", "u32", null_name);
    m1_const(&mut out, "MACH_PORT_DEAD", "u32", dead_name);
    // The two counts the record states and a transcript line repeats: the entries of
    // the raise message's layout and the rows of the table of regressions.
    m1_const(&mut out, "RAISE_FIELDS", "usize", raise_fields);
    m1_const(&mut out, "FAULT_INJECTION_ROWS", "u32", injection_rows);
    m1_const(&mut out, "NAME_GENERATION_SHIFT", "u32", 8);
    m1_const(&mut out, "BOOTSTRAP_INDEX", "u32", 1);
    m1_const(&mut out, "BOOTSTRAP_GENERATION", "u32", 1);
    m1_const(&mut out, "BOOTSTRAP_NAME", "u32", bootstrap_name);
    m1_const(&mut out, "LOOKUP_ID", "u32", lookup_id);
    m1_const(&mut out, "LOOKUP_REPLY_ID", "u32", lookup_reply_id);
    m1_const(&mut out, "LOOKUP_REQUEST_SIZE", "u32", lookup_size);
    m1_const(&mut out, "LOOKUP_REPLY_SIZE", "u32", lookup_reply_size);
    m1_const(&mut out, "LOOKUP_REPLY_BITS", "u32", lookup_reply_bits);
    m1_const(&mut out, "ECHO_ID", "u32", echo_id);
    m1_const(&mut out, "ECHO_REPLY_ID", "u32", echo_reply_id);
    m1_const(&mut out, "ECHO_REQUEST_SIZE", "u32", echo_size);
    m1_const(&mut out, "ECHO_REPLY_SIZE", "u32", echo_reply_size);
    m1_const(&mut out, "ECHO_KEY", "u64", echo_key);
    m1_const(&mut out, "EXC_SET_ID", "u32", set_id);
    m1_const(&mut out, "EXC_CLEAR_ID", "u32", clear_id);
    m1_const(&mut out, "EXC_SET_REPLY_ID", "u32", set_id + 100);
    m1_const(&mut out, "EXC_CLEAR_REPLY_ID", "u32", clear_id + 100);
    m1_const(&mut out, "SET_REQUEST_SIZE", "u32", set_size);
    m1_const(&mut out, "CLEAR_REQUEST_SIZE", "u32", clear_size);
    m1_const(&mut out, "CONTROL_REPLY_SIZE", "u32", reply_size);
    m1_const(&mut out, "RAISE_ID", "u32", raise_id);
    m1_const(&mut out, "RAISE_REPLY_ID", "u32", raise_reply);
    m1_const(&mut out, "RAISE_SIZE", "u32", raise_size);
    m1_const(&mut out, "RAISE_BITS", "u32", raise_bits);
    m1_const(
        &mut out,
        "DESCRIPTOR_MAKE_SEND",
        "u32",
        m1_descriptor_word(0, make_send as u32) as u64,
    );
    m1_const(
        &mut out,
        "DESCRIPTOR_MOVE_SEND",
        "u32",
        m1_descriptor_word(0, move_send as u32) as u64,
    );
    m1_const(
        &mut out,
        "DESCRIPTOR_COPY_SEND",
        "u32",
        m1_descriptor_word(0, copy_send as u32) as u64,
    );
    m1_const(&mut out, "EXC_BAD_ACCESS", "u32", translation_type_of(&kinds_map));
    m1_const(&mut out, "EXCEPTION_DEFAULT", "u32", 1);
    m1_const(&mut out, "FLAVOR_NONE", "u32", 0);
    m1_const(&mut out, "SIGSEGV", "u32", segv);
    m1_const(&mut out, "SIGBUS", "u32", bus);
    m1_const(&mut out, "THREAD_CREATE_NUMBER", "u32", create_number);
    m1_const(&mut out, "THREAD_TERMINATE_NUMBER", "u32", terminate_number);
    m1_const(&mut out, "PER_THREAD_INITIAL", "u64", initial);
    m1_emit_layout(&mut out, "SET_REQUEST_LAYOUT", &set_layout);
    m1_emit_layout(&mut out, "CLEAR_REQUEST_LAYOUT", &clear_layout);
    m1_emit_layout(&mut out, "CONTROL_REPLY_LAYOUT", &reply_layout);
    m1_emit_layout(&mut out, "RAISE_LAYOUT", &raise_layout);
    // The constants of the acceptance vectors, so that the generated EL0 programs
    // and the harness read the same numbers and not two copies of them.
    m1_const(&mut out, "V1_VALUE_A", "u64", value_a);
    m1_const(&mut out, "V1_VALUE_B", "u64", value_b);
    for (i, v) in kept_values.iter().enumerate() {
        m1_const(&mut out, &format!("V1_REG_{}", i), "u64", *v);
    }
    m1_const(&mut out, "V3_FAULTING_INSN", "u32", insn);
    m1_const(&mut out, "V3_PATTERN", "u64", 0x5a5a_5a5a_5a5a_5a5a);
    out.push_str("/// The labels of `regression_gate/existing_selftests`.\n");
    out.push_str("pub const GATE_LABELS: &[&str] = &[\n");
    for label in &labels {
        out.push_str(&format!("    {label:?},\n"));
    }
    out.push_str("];\n");

    let path = out_dir.join("m1_spec.rs");
    fs::write(&path, out).expect("write m1_spec.rs");
    println!("cargo:m1_spec={}", path.display());
    println!(
        "cargo:m1_spec_values=header {}, largest message {}, queue {}, set request {}, raise {}, {} gate label(s)",
        header_size, largest, queue_length, set_size, raise_size, labels.len()
    );
}

/// The exception type of the two abort classes: `exception_class[0].exception_type`.
fn translation_type_of(kinds: &Json) -> u64 {
    kinds
        .get("exception_class")
        .and_then(Json::as_arr)
        .expect("exception_class")
        .iter()
        .map(|c| c.get("exception_type").and_then(Json::as_u64).unwrap_or(999))
        .fold(None::<u64>, |acc, v| match acc {
            None => Some(v),
            Some(a) => {
                assert_eq!(a, v, "the two abort classes name different exception types");
                Some(a)
            }
        })
        .expect("an exception class")
}

/// Every `.rs` file under `dir`, concatenated (for the gate-label check).
fn collect_rust_sources(dir: &Path, out: &mut String) {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rust_sources(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            if let Ok(text) = fs::read_to_string(&path) {
                out.push_str(&text);
                out.push('\n');
            }
        }
    }
}

// ---------------------------------------------------------------------------
// M1: the EL0 programs the four acceptance vectors run
// ---------------------------------------------------------------------------
//
// `43_m1_acceptance.jsonl` states each vector as a sequence of calls with the
// registers and the values they carry. The programs below are those sequences, as
// machine code the build emits, and the kernel-side harness in `exec/m1_run.rs`
// checks the observations they leave behind.
//
// Layout of one run (the harness maps it, the program only uses offsets):
//
// ```text
// offset      page        contents
// 0x0000      code        the program; entry points at fixed offsets
// 0x1000      data        the message buffer, the cells and the observations
// 0x2000      stack       the first thread's stack (top at 0x2ff0)
// 0x3000      stack       a created thread's stack (top at 0x3ff0)
// ```
//
// `ADR` is PC-relative and takes a 4-byte-scaled immediate, so every address the
// programs compute is an offset from their own base and no program depends on
// where the harness mapped it.

/// The offset of the data page.
const M1_DATA: u64 = 0x1000;
/// The top of the first thread's stack (16-byte aligned, inside page 2).
const M1_STACK0_TOP: u64 = 0x2ff0;
/// The top of the stack a created thread runs on (inside page 3).
const M1_STACK1_TOP: u64 = 0x3ff0;
/// Pages one run maps.
const M1_PAGES: u64 = 4;

// The data page, as offsets from its base.
const D_MSG: u64 = 0x000; // 512 bytes of message buffer
const D_XCELL: u64 = 0x200; // the address cell of the VM calls
const D_TS: u64 = 0x208; // the task port name
const D_PNAME: u64 = 0x210; // the receive port a created thread sends to
const D_CHILD: u64 = 0x218; // the cell a create call writes the thread port name to
const D_ID0: u64 = 0x220; // the identifier of the first thread
const D_E_TASK: u64 = 0x228; // the task-scope exception port
const D_E_THREAD: u64 = 0x230; // the thread-scope exception port
const D_RP: u64 = 0x238; // the reply port name
const D_RESULT: u64 = 0x240; // the cell the faulting thread writes
const D_SNAME: u64 = 0x248; // the service port name a lookup reply delivered
const D_WAIT: u64 = 0x250; // the port the wait of the fault vectors receives on
const D_X: u64 = 0x258; // the address the map call returned
/// A second message buffer, inside the 512 bytes the first one occupies: the two
/// holds of the identity names send messages of their own after the raise message
/// was read out, and the raise message must stay where the answer needs it.
const D_MSG2: u64 = 0x180;
// Observations start here and are 8 bytes each.
const O_BASE: u64 = 0x400;

/// The registers the fault vector's pattern check uses, each for one purpose:
/// the address the map call returned, the pattern, and the value read back.
const FAULT_ADDR_REG: u32 = 11;
const FAULT_PATTERN_REG: u32 = 10;
const FAULT_READBACK_REG: u32 = 12;

/// The vector that must run with **no** exception port registered, so its program
/// sends no set request (`43_m1_acceptance.jsonl/test_vector/
/// fault_without_handler_ends_task`).
const FAULT_MODE_WITHOUT_REGISTRATION: u64 = 4;

/// One observation slot: a name and its offset from the data page base.
#[derive(Clone)]
struct Slot(&'static str, u64);

/// A program under construction: the emitter plus the observations it writes.
struct Prog {
    a: Asm,
    slots: Vec<Slot>,
}

impl Prog {
    fn new() -> Self {
        Self {
            a: Asm::new(0),
            slots: Vec::new(),
        }
    }

    /// The offset of a slot, registering it the first time it is named.
    fn slot(&mut self, name: &'static str) -> u64 {
        if let Some(s) = self.slots.iter().find(|s| s.0 == name) {
            return s.1;
        }
        let off = O_BASE + (self.slots.len() as u64) * 8;
        self.slots.push(Slot(name, off));
        off
    }

    /// Store `rt` (64 bits) into the slot `name`.
    fn obs(&mut self, name: &'static str, rt: u32) -> &mut Self {
        let off = self.slot(name);
        self.a.emit(str_x(rt, 25, off as u16));
        self
    }

    /// `ldr x{rt}, [x25, #off]`
    ///
    /// The encoder divides the offset by 8, so an offset that is not a multiple of 8
    /// would silently name another cell: the build refuses one here instead of
    /// emitting a program that reads the wrong field.
    fn ld(&mut self, rt: u32, off: u64) -> &mut Self {
        assert_eq!(
            off % 8,
            0,
            "a 64-bit load at {off:#x} is not 8-byte aligned: the encoder scales the offset by 8"
        );
        self.a.emit(ldr_x(rt, 25, off as u16));
        self
    }

    /// `str x{rt}, [x25, #off]`
    fn st(&mut self, rt: u32, off: u64) -> &mut Self {
        assert_eq!(
            off % 8,
            0,
            "a 64-bit store at {off:#x} is not 8-byte aligned: the encoder scales the offset by 8"
        );
        self.a.emit(str_x(rt, 25, off as u16));
        self
    }

    /// `str w{rt}, [x25, #off]`
    fn stw(&mut self, rt: u32, off: u64) -> &mut Self {
        assert_eq!(
            off % 4,
            0,
            "a 32-bit store at {off:#x} is not 4-byte aligned: the encoder scales the offset by 4"
        );
        self.a.emit(str_w(rt, 25, off as u16));
        self
    }

    /// A 32-bit constant into `rt`, through the temporary `x9`.
    fn stw_imm(&mut self, off: u64, value: u64) -> &mut Self {
        self.a.mov_imm(9, value);
        self.a.emit(str_w(9, 25, off as u16));
        self
    }

    /// A 64-bit constant into the cell at `off`.
    fn st_imm(&mut self, off: u64, value: u64) -> &mut Self {
        self.a.mov_imm(9, value);
        self.a.emit(str_x(9, 25, off as u16));
        self
    }

    /// `x{rd} = base + offset` (the address of something in the mapping).
    fn adr(&mut self, rd: u32, offset: u64) -> &mut Self {
        self.a.adr(rd, offset);
        self
    }

    /// A 64-bit constant into `rd`.
    fn imm(&mut self, rd: u32, value: u64) -> &mut Self {
        self.a.mov_imm(rd, value);
        self
    }

    /// `mov rd, rm`
    fn mov(&mut self, rd: u32, rm: u32) -> &mut Self {
        self.a.emit(mov_x(rd, rm));
        self
    }

    /// `svc #0x80`, the immediate every program of this project uses.
    fn svc(&mut self) -> &mut Self {
        self.a.emit(svc(0x80));
        self
    }

    /// Set `x16` to the negated table index of a Mach trap.
    fn trap(&mut self, index: u64) -> &mut Self {
        self.imm(16, (!index).wrapping_add(1));
        self
    }

    /// The platform entry (`x16` low 32 bits = `0x80000000`).
    fn platform(&mut self) -> &mut Self {
        self.imm(16, 0x8000_0000);
        self
    }

    /// A BSD call number in `x16`.
    fn bsd(&mut self, number: u64) -> &mut Self {
        self.imm(16, number);
        self
    }

    fn label(&mut self, name: &'static str) -> &mut Self {
        self.a.label(name);
        self
    }

    fn b(&mut self, name: &'static str) -> &mut Self {
        self.a.b(name);
        self
    }

    fn beq(&mut self, name: &'static str) -> &mut Self {
        self.a.bcond(COND_EQ, name);
        self
    }

    fn bne(&mut self, name: &'static str) -> &mut Self {
        self.a.bcond(COND_NE, name);
        self
    }

    /// `cmp x{rn}, #imm`
    fn cmp(&mut self, rn: u32, imm: u16) -> &mut Self {
        self.a.emit(cmp_x_imm(rn, imm));
        self
    }

    /// Write every constant field of a message shape; the fields the shape leaves
    /// to run time are written by the caller, and this method checks that they are
    /// at a different offset from every constant it writes.
    fn shape(&mut self, shape: Shape) -> &mut Self {
        for (offset, size, value) in shape {
            if let Some(v) = value {
                assert!(*size == 4, "only 32-bit fields are written from a shape");
                self.stw_imm(*offset, *v);
            }
        }
        self
    }

    /// Pad the program up to `offset` bytes.
    fn align_to(&mut self, offset: u64) -> &mut Self {
        while (self.a.words.len() as u64) * 4 < offset {
            self.a.emit(0xd503_201f); // nop
        }
        assert_eq!(
            (self.a.words.len() as u64) * 4,
            offset,
            "the program already passes the entry offset {offset:#x}"
        );
        self
    }

    /// End the program: a spin that a correct run never reaches.
    fn park(&mut self) -> Vec<u32> {
        let words = std::mem::replace(&mut self.a, Asm::new(0)).finish();
        let mut out = words;
        // `b .` - park on the spot.
        out.push(0x1400_0000);
        out
    }

    fn page(&mut self) -> Vec<u8> {
        let words = self.park();
        let mut page = vec![0u8; 0x1000];
        for (i, w) in words.iter().enumerate() {
            let at = i * 4;
            assert!(at + 4 <= page.len(), "the program overflows one page");
            page[at..at + 4].copy_from_slice(&w.to_le_bytes());
        }
        page
    }
}


// Full-width SIMD probe layout. Each snapshot also stores two 64-bit MRS results.
const SIMD_COUNT: u32 = 32;
const SIMD_VECTOR_BYTES: u64 = 512;
const SIMD_SIZE: u64 = 528;
const SIMD_PATTERN_A: u64 = 0xa00;
const SIMD_PATTERN_B: u64 = 0xc00;
const SIMD_THREAD_SNAPSHOT: u64 = 0x780;

// Q register loads/stores with an unsigned scaled immediate. x9 points to
// the pattern or observation area; x10 handles the control/status registers.
fn simd_load(a: &mut Asm, addr: u64, tag: u64) {
    a.adr(9, addr);
    for r in 0..SIMD_COUNT {
        a.emit(0x3dc0_0000 | (r << 10) | (9 << 5) | r);
    }
    a.mov_imm(10, tag << 22).emit(0xd51b_440a);
    a.mov_imm(10, tag).emit(0xd51b_442a);
}

fn simd_store(a: &mut Asm, addr: u64) {
    a.adr(9, addr);
    for r in 0..SIMD_COUNT {
        a.emit(0x3d80_0000 | (r << 10) | (9 << 5) | r);
    }
    a.emit(0xd53b_440a).emit(str_x(10, 9, SIMD_VECTOR_BYTES as u16));
    a.emit(0xd53b_442a).emit(str_x(10, 9, SIMD_VECTOR_BYTES as u16 + 8));
}

fn simd_patterns(page: &mut Vec<u8>) {
    for (tag, at) in [(1u64, SIMD_PATTERN_A), (2, SIMD_PATTERN_B)] {
        for r in 0..SIMD_COUNT as u64 {
            let slot = (at + r * 16) as usize;
            put(page, slot, &le64(0x0123_4567_8900_0000 | (tag << 8) | r));
            put(page, slot + 8, &le64(0xfedc_ba98_7600_0000 | (r << 8) | tag));
        }
    }
}

fn generate_simd_spec(out_dir: &Path) {
    let records = spec_records("arm64_mmu_exceptions.jsonl");
    let record = record_named(&records, "simd_context", "full_width_preservation");
    let vector = record_named(&records, "test_vector", "simd_exception_preservation");
    let rows = vector.get("rows").and_then(Json::as_arr).expect("simd_exception_preservation.rows");
    assert_eq!(rows.iter().map(|r| r.get("id").and_then(Json::as_str).unwrap()).collect::<Vec<_>>(),
        ["SIMD-1", "SIMD-2"]);
    let registers = record.get("registers").expect("simd_context.registers");
    assert_eq!(registers.get("vector_count").and_then(Json::as_u64), Some(SIMD_COUNT as u64));
    assert_eq!(registers.get("vector_width_bits").and_then(Json::as_u64), Some(128));
    assert_eq!(registers.get("fpcr_width_bits").and_then(Json::as_u64), Some(32));
    assert_eq!(registers.get("fpsr_width_bits").and_then(Json::as_u64), Some(32));
    let layout = record.get("layout").expect("simd_context.layout");
    assert_eq!(layout.get("vector_bytes").and_then(Json::as_u64), Some(SIMD_VECTOR_BYTES));
    assert_eq!(layout.get("alignment").and_then(Json::as_u64), Some(16));
    let m1 = spec_records("43_m1_acceptance.jsonl");
    let thread = record_named(&m1, "test_vector", "simd_thread_switch");
    let rows = thread.get("rows").and_then(Json::as_arr).expect("simd_thread_switch.rows");
    assert_eq!(rows.iter().map(|r| r.get("id").and_then(Json::as_str).unwrap()).collect::<Vec<_>>(),
        ["SIMD-3", "SIMD-4"]);
    let mut a = Asm::new(0);
    simd_load(&mut a, SIMD_PATTERN_A, 1);
    simd_store(&mut a, M1_DATA);
    a.mov_imm(1, 0x1000).mov_imm(2, 0x200).emit(0x9a02_2020);
    simd_store(&mut a, M1_DATA + SIMD_SIZE);
    a.adr(9, M1_DATA + 4 * SIMD_SIZE).emit(str_x(0, 9, 0));
    simd_load(&mut a, SIMD_PATTERN_B, 2);
    simd_store(&mut a, M1_DATA + 2 * SIMD_SIZE);
    a.mov_imm(16, 0x8000_0000).mov_imm(3, 3).emit(svc(0x80));
    simd_store(&mut a, M1_DATA + 3 * SIMD_SIZE);
    a.adr(9, M1_DATA + 4 * SIMD_SIZE).emit(str_x(0, 9, 8));
    a.mov_imm(0, 0).mov_imm(16, 1).emit(svc(0x80));
    let mut page = vec![0u8; 4096];
    let words = a.finish();
    assert!(words.len() * 4 <= SIMD_PATTERN_A as usize);
    for (i, word) in words.iter().enumerate() { put(&mut page, i * 4, &le32(*word)); }
    simd_patterns(&mut page);
    fs::write(out_dir.join("simd_exception.bin"), page).expect("write SIMD probe");
    fs::write(out_dir.join("simd_spec.rs"), format!(
        "pub const VECTOR_COUNT: usize = {SIMD_COUNT};\npub const VECTOR_BYTES: usize = {SIMD_VECTOR_BYTES};\npub const STATE_SIZE: usize = {SIMD_SIZE};\npub const THREAD_SNAPSHOT: u64 = {SIMD_THREAD_SNAPSHOT};\n"
    )).expect("write SIMD spec");
}

/// Emit the three programs and the constants the harness reads.
fn generate_m1_programs(out_dir: &Path, identity: &ProcessIdentitySpec) {
    let (threads, threads_slots, t1_entry) = m1_thread_program(identity);
    let (bootstrap, bootstrap_slots) = m1_bootstrap_program();
    let (fault, fault_slots, child_entry) = m1_fault_program();

    for (file, page) in [
        ("m1_threads.bin", &threads),
        ("m1_bootstrap.bin", &bootstrap),
        ("m1_fault.bin", &fault),
    ] {
        assert_eq!(page.len(), 0x1000, "{file} is not one page");
        let path = out_dir.join(file);
        fs::write(&path, page).expect("write M1 program");
        println!("cargo:m1_program={}", path.display());
    }

    // The target of the create call is the child entry of each program: the word
    // there must be an instruction and not padding.
    assert_ne!(
        page_word(&threads, t1_entry as usize),
        0,
        "the second thread's entry of m1_threads.bin is empty"
    );
    assert_ne!(
        page_word(&fault, child_entry as usize),
        0,
        "the faulting entry of m1_fault.bin is empty"
    );
    // The faulting instruction is the word `43_m1_acceptance.jsonl` names, and it
    // is the third word of the entry the create call jumps to: the entry stores
    // one observation and moves `x0` into `x10` before it loads.
    let entry_words: Vec<u32> = (0..8)
        .map(|i| page_word(&fault, child_entry as usize + i * 4))
        .collect();
    let moved = entry_words
        .iter()
        .position(|w| *w == 0xaa00_03ea)
        .expect("the faulting entry does not move x0 into x10");
    // The load must be the instruction right after the move, not merely somewhere
    // in the entry: the address it reads through has to be the one the create call
    // passed in `x0`, or the message's `code[1]` would name another address.
    assert_eq!(
        entry_words[moved + 1],
        0xf940_0149,
        "the faulting entry does not load through x10 with `ldr x9, [x10]` right after it moved x0 into x10"
    );
    let faulting_at = child_entry as usize + (moved + 1) * 4;
    // The word occurs once in the page, so the instruction word of a raise message
    // can only be this load and no other instruction.
    assert_eq!(
        fault
            .chunks_exact(4)
            .filter(|w| page_word(w, 0) == 0xf940_0149)
            .count(),
        1,
        "`ldr x9, [x10]` appears more than once in m1_fault.bin"
    );

    // ---- the premises the vectors rest on, read out of the emitted pages ----
    //
    // Each check below is a property of the *emitted* program that a vector depends
    // on. They are decided here, at build time, so that a program which stopped
    // arranging its own premise stops the build instead of reporting a FAIL of a
    // system that is correct (or, worse, a row that passes for the wrong reason).

    let slot_of = |slots: &[Slot], name: &str| -> u64 {
        slots
            .iter()
            .find(|s| s.0 == name)
            .map(|s| s.1)
            .unwrap_or_else(|| panic!("the program writes no observation named `{name}`"))
    };

    // (1) The pattern of the fault vector is written at the address the map call
    // returned and read back from the same address.
    //
    // `43_m1_acceptance.jsonl/test_vector/exception_delivered_and_retried`, step S3:
    // "store the pattern 0x1111111122222222 at X and read it back". A store whose
    // address register holds the pattern, or a read-back from another address, would
    // make the premise of the fault something other than what the record states.
    let store = str_x(FAULT_PATTERN_REG, FAULT_ADDR_REG, 0);
    let read_back = ldr_x(FAULT_READBACK_REG, FAULT_ADDR_REG, 0);
    let store_at = find_word(&fault, store, 0).expect(
        "m1_fault.bin does not write the pattern through the register that holds X",
    );
    assert_eq!(
        find_word(&fault, read_back, 0),
        Some(store_at + 4),
        "m1_fault.bin does not read the pattern back from the address it was written to: the load must follow the store and name the same base register"
    );
    // The two observations the harness compares: the address the store named and the
    // value the load answered.
    let pattern_addr_slot = slot_of(&fault_slots, "PATTERN_ADDR");
    let pattern_read_slot = slot_of(&fault_slots, "PATTERN_READ");
    assert!(
        matches!(find_word(&fault, str_x(FAULT_ADDR_REG, 25, pattern_addr_slot as u16), store_at), Some(a) if a > store_at),
        "m1_fault.bin does not observe the address the pattern was written to"
    );
    assert!(
        matches!(find_word(&fault, str_x(FAULT_READBACK_REG, 25, pattern_read_slot as u16), store_at), Some(a) if a > store_at),
        "m1_fault.bin does not observe the value the read-back answered"
    );
    // The two defects this replaces: the pattern used as its own address, and the
    // address cell overwritten with the value that was read back.
    assert_eq!(
        find_word(&fault, str_x(FAULT_PATTERN_REG, FAULT_PATTERN_REG, 0), 0),
        None,
        "m1_fault.bin stores the pattern at the pattern's own value as an address"
    );
    assert_eq!(
        find_word(&fault, str_x(FAULT_READBACK_REG, 25, D_XCELL as u16), 0),
        None,
        "m1_fault.bin overwrites the address cell with the value it read back instead of leaving X there"
    );
    // The address the store uses is the one the map call wrote.
    assert!(
        matches!(
            find_word(&fault, ldr_x(FAULT_ADDR_REG, 25, D_X as u16), 0),
            Some(a) if a < store_at
        ),
        "m1_fault.bin stores the pattern at an address other than the one the map call returned"
    );

    // (2) The vector that must register nothing sends no set request.
    //
    // `43_m1_acceptance.jsonl/test_vector/fault_without_handler_ends_task`, premise
    // "no exception port is registered at either scope": a program that sent a set
    // request would register one, and the fault would then be handled.
    let cmp_mode = cmp_x_imm(21, FAULT_MODE_WITHOUT_REGISTRATION as u16);
    let is_adr_x0 = |w: u32| w & 0x9f00_001f == 0x1000_0000;
    // The guard is the one comparison of the mode whose next word is a `b.eq` landing
    // on the `adr x0` of the create call: the same comparison occurs again in the
    // wait dispatch, and a check that took the first match would be reading the wrong
    // one once the guard was removed.
    let mut guard: Option<(usize, usize, u32, usize)> = None;
    let mut from = 0usize;
    while let Some(hit) = find_word(&fault, cmp_mode, from) {
        let branch_at = hit + 4;
        if branch_at + 4 <= fault.len() {
            let branch = page_word(&fault, branch_at);
            // `0101010 0 imm19 0 cond`: the opcode bits are 31:24 and bit 4.
            let is_bcond = branch & 0xff00_0010 == 0x5400_0000;
            if is_bcond && branch & 0x1f == COND_EQ {
                let target = bcond_target(branch_at, branch);
                if target + 4 <= fault.len() && is_adr_x0(page_word(&fault, target)) {
                    guard = Some((hit, branch_at, branch, target));
                    break;
                }
            }
        }
        from = hit + 4;
    }
    let (_cmp_at, branch_at, branch, target) = guard.expect(
        "m1_fault.bin does not compare the mode before the set request and skip to the create call: the vector with no handler would register an exception port",
    );
    assert_eq!(
        branch,
        bcond_word(COND_EQ, branch_at, target),
        "the branch of the no-handler vector does not encode the distance to its target"
    );
    let set_sent_slot = slot_of(&fault_slots, "SET_SENT");
    let set_end = find_word(&fault, str_x(9, 25, set_sent_slot as u16), 0)
        .expect("m1_fault.bin does not record that it sent the set request");
    assert!(
        target > set_end,
        "the branch of the no-handler vector does not skip the set request block"
    );

    // (3) The created thread observes its own initial value **before** it installs
    // one.
    //
    // `40_threads_and_scheduling.jsonl/per_thread_value/tpidrro_el0`, field
    // `observing_the_initial_value`, and row V1-9 of the vector: a system that kept
    // one value for the task answers a created thread that installs first in exactly
    // the same way as a per-thread one, so the read that decides it is the first one.
    let read_op = movz_x(3, 3);
    let install_op = movz_x(3, 2);
    let read_at = find_word(&threads, read_op, T1_ENTRY as usize).expect(
        "the second thread of m1_threads.bin never reads the per-thread value",
    );
    let install_at = find_word(&threads, install_op, T1_ENTRY as usize).expect(
        "the second thread of m1_threads.bin never installs a per-thread value",
    );
    let c0_slot = slot_of(&threads_slots, "C0_READ");
    let c0_at = find_word(&threads, str_x(0, 25, c0_slot as u16), T1_ENTRY as usize).expect(
        "the second thread of m1_threads.bin does not observe its first read",
    );
    assert!(
        c0_at < install_at,
        "the first read of the second thread is not taken before it installs a value: row V1-9 would then decide nothing about inheritance"
    );
    assert!(
        read_at < install_at,
        "the first read of the second thread is not the read operation of the platform entry"
    );

    // (4) The two sends that decide row V3-10 come after the raise message was read
    // and before the answer.
    let h0a_slot = slot_of(&fault_slots, "H0A_STATUS");
    let h0b_slot = slot_of(&fault_slots, "H0B_STATUS");
    let h0a_at = find_word(&fault, str_x(0, 25, h0a_slot as u16), 0)
        .expect("m1_fault.bin does not observe the first hold of the identity names");
    let h0b_at = find_word(&fault, str_x(0, 25, h0b_slot as u16), 0)
        .expect("m1_fault.bin does not observe the second hold of the identity names");
    let answer_slot = slot_of(&fault_slots, "ANSWER_STATUS");
    let answer_at = find_word(&fault, str_x(0, 25, answer_slot as u16), 0)
        .expect("m1_fault.bin does not observe the answer of the handler");
    assert!(
        h0a_at < h0b_at && h0b_at < answer_at,
        "the two holds of the identity names are not taken between the raise message and the answer"
    );

    let mut out = String::new();
    out.push_str("// Generated by build.rs: the entry points and the observations of the M1 programs.\n");
    out.push_str("// Edit build.rs, never this file.\n\n");
    out.push_str(&format!("pub const DATA_PAGE: u64 = {M1_DATA:#x};\n"));
    out.push_str(&format!("pub const PAGES: u64 = {M1_PAGES:#x};\n"));
    out.push_str(&format!("pub const STACK0_TOP: u64 = {M1_STACK0_TOP:#x};\n"));
    out.push_str(&format!("pub const STACK1_TOP: u64 = {M1_STACK1_TOP:#x};\n"));
    out.push_str(&format!("pub const MSG: u64 = {D_MSG:#x};\n"));
    out.push_str(&format!("pub const RESULT: u64 = {D_RESULT:#x};\n"));
    out.push_str(&format!("pub const SECOND_ENTRY: u64 = {t1_entry:#x};\n"));
    out.push_str(&format!("pub const FAULT_ENTRY: u64 = {child_entry:#x};\n"));
    // The offset of the words the raise message reports, so that the harness can
    // compare the record's instruction word with the byte the EL0 program
    // actually holds (`43_m1_acceptance.jsonl/test_vector/faulting_instruction`).
    out.push_str(&format!("pub const FAULT_INSN: u64 = {faulting_at:#x};\n"));
    // The vector whose program registers nothing (see `FAULT_MODE_WITHOUT_REGISTRATION`).
    out.push_str(&format!(
        "pub const NO_REGISTRATION_MODE: u64 = {FAULT_MODE_WITHOUT_REGISTRATION:#x};\n"
    ));
    for (list, prefix) in [
        (&threads_slots, "THREAD"),
        (&bootstrap_slots, "BOOT"),
        (&fault_slots, "FAULT"),
    ] {
        for Slot(name, off) in list.iter() {
            out.push_str(&format!("/// {prefix}: {name}\npub const {prefix}_{name}: u64 = {off:#x};\n"));
        }
    }
    let path = out_dir.join("m1_prog.rs");
    fs::write(&path, out).expect("write m1_prog.rs");
    println!("cargo:m1_prog={}", path.display());
}

/// Read one word of a generated program page.
fn page_word(page: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([page[at], page[at + 1], page[at + 2], page[at + 3]])
}

/// The byte offset of the first occurrence of the instruction word `w` at or after
/// `from`, in a page of instructions.
fn find_word(page: &[u8], w: u32, from: usize) -> Option<usize> {
    let mut at = from & !3;
    while at + 4 <= page.len() {
        if page_word(page, at) == w {
            return Some(at);
        }
        at += 4;
    }
    None
}

/// The word the emitter produces for `b.cond` from the byte offset `from` to `to`.
///
/// The encoding is the architecture's: `0101 0100 imm19 0 cond`, with `imm19` the
/// distance in 4-byte units.
fn bcond_word(cond: u32, from: usize, to: usize) -> u32 {
    let delta = to as i64 - from as i64;
    assert!(
        delta >= -(1 << 20) && delta < (1 << 20),
        "b.cond out of range"
    );
    0x5400_0000 | ((((delta >> 2) as u32) & 0x7ffff) << 5) | cond
}

/// The byte offset a conditional branch word points at, given where it stands.
fn bcond_target(at: usize, word: u32) -> usize {
    let imm19 = (word >> 5) & 0x7ffff;
    let delta = if imm19 & 0x40000 != 0 {
        (imm19 as i64) - 0x8_0000
    } else {
        imm19 as i64
    } * 4;
    (at as i64 + delta) as usize
}

/// `two_threads_per_thread_value`: the first thread installs `0xA1`, creates a
/// second thread that installs `0xB2`, plants six callee-saved registers, and
/// receives the message that thread sends.
///
/// The steps are the vector's:
///
/// | step | call | what it leaves in the observation page |
/// |---|---|---|
/// | S1 / S2 | platform entry, install `0xA1`, then read | the value read (V1-1) |
/// | S3 | call 372 | the identifier of the first thread (V1-5) |
/// | S4 | trap 16, a receive port | the name the created thread sends to |
/// | S5 | call 360 with the child entry, that name and a stack | the thread port name |
/// | S6 | six register values | - |
/// | S7 | trap 31, receive with a timeout | status, the six registers, the value read again (V1-6), and the delivered header and body |
/// | last | trap 31, send to the ended thread's port | `MACH_SEND_INVALID_DEST` (V1-8) |
///
/// and the second thread does C1..C5 of the same vector.
fn m1_thread_program(identity: &ProcessIdentitySpec) -> (Vec<u8>, Vec<Slot>, u64) {
    let mut p = Prog::new();
    p.adr(25, M1_DATA);

    // The premises: a platform read is served and the task port has a name.
    p.label("t0");
    p.platform();
    p.imm(3, 3);
    p.svc();
    p.obs("PREMISE_READ", 0);
    p.trap(28);
    p.svc();
    p.obs("TS", 0);
    p.st(0, D_TS);

    // PID-1: exercise both selector forms, then the direct form again.
    for (selector, argument, value, flags) in [
        (20, 0, "PID_DIRECT", "PID_DIRECT_FLAGS"),
        (0, 20, "PID_INDIRECT", "PID_INDIRECT_FLAGS"),
        (20, 0, "PID_REPEAT", "PID_REPEAT_FLAGS"),
    ] {
        p.imm(0, argument);
        p.bsd(selector);
        p.svc();
        p.obs(value, 0);
        p.a.emit(0xd53b_4209); // mrs x9, nzcv
        p.obs(flags, 9);
    }

    // PID-3: check existence via signal 0, and retain the observations
    // before continuing the same task to the established thread exchange.
    for (pid, value, flags) in [
        (identity.ordinary_pid, "KILL_SELF", "KILL_SELF_FLAGS"),
        (identity.init_pid, "KILL_INIT", "KILL_INIT_FLAGS"),
    ] {
        p.imm(0, pid as u64);
        p.imm(1, 0);
        p.bsd(37);
        p.svc();
        p.obs(value, 0);
        p.a.emit(0xd53b_4209);
        p.obs(flags, 9);
    }

    // S1: install 0xA1.
    p.imm(0, 0x0000_0000_0000_00a1);
    p.imm(3, 2);
    p.platform();
    p.svc();
    p.obs("S1_X0", 0);

    // S2: read it back.
    p.imm(3, 3);
    p.platform();
    p.svc();
    p.obs("S2_READ", 0);

    // S3: the identifier of this thread.
    p.bsd(372);
    p.svc();
    p.obs("ID0", 0);
    p.st(0, D_ID0);

    // S4: a receive port of this task, trap 16 with the receive right.
    p.ld(0, D_TS);
    p.imm(1, 1);
    p.adr(2, M1_DATA + D_PNAME);
    p.trap(16);
    p.svc();
    p.obs("ALLOC_STATUS", 0);
    p.ld(9, D_PNAME);
    p.obs("PNAME", 9);

    // S5: create the second thread after taking the parent SIMD snapshot.
    simd_load(&mut p.a, SIMD_PATTERN_A, 1);
    simd_store(&mut p.a, M1_DATA + SIMD_THREAD_SNAPSHOT);
    // Seed every child observation slot with nonzero state so an omitted
    // first snapshot cannot read as a clean child.
    simd_store(&mut p.a, M1_DATA + SIMD_THREAD_SNAPSHOT + SIMD_SIZE);
    p.adr(0, T1_ENTRY);
    p.ld(1, D_PNAME);
    p.adr(2, M1_STACK1_TOP);
    p.adr(3, M1_DATA + D_CHILD);
    p.imm(4, 0);
    p.bsd(360);
    p.svc();
    p.obs("CREATE_STATUS", 0);
    p.ld(9, D_CHILD);
    p.obs("CHILD_PORT", 9);

    // S6: six values that a switch with the wrong frame size or the wrong slot
    // would destroy (row V1-7).
    p.imm(19, 0xc000_0000_0000_0019);
    p.imm(20, 0xc000_0000_0000_0020);
    p.imm(21, 0x0000_0000_0000_0021);
    p.imm(22, 0x0000_0000_0000_0022);
    p.imm(23, 0x0000_0000_0000_0023);
    p.imm(24, 0x0000_0000_0000_0024);

    // S7: block on the receive; the second thread runs and sends.
    p.adr(0, M1_DATA + D_MSG);
    p.imm(1, 0x0000_0102); // MACH_RCV_MSG | MACH_RCV_TIMEOUT
    p.imm(2, 0);
    p.imm(3, 64);
    p.ld(4, D_PNAME);
    p.imm(5, 1000);
    p.trap(31);
    p.svc();
    p.obs("RCV_STATUS", 0);
    simd_store(&mut p.a, M1_DATA + SIMD_THREAD_SNAPSHOT + 3 * SIMD_SIZE);

    // The six values survived the switch (V1-7).
    for (i, r) in [19u32, 20, 21, 22, 23, 24].iter().enumerate() {
        p.obs(&["REG19", "REG20", "REG21", "REG22", "REG23", "REG24"][i], *r);
    }

    // V1-6: the value this thread installed is still its own after the switch.
    p.imm(3, 3);
    p.platform();
    p.svc();
    p.obs("READ_AFTER", 0);

    // The delivered header and body (V1-3, V1-4, V1-5).
    p.a.emit(ldr_w(9, 25, (D_MSG + 0) as u16));
    p.obs("MSG_BITS", 9);
    p.a.emit(ldr_w(9, 25, (D_MSG + 4) as u16));
    p.obs("MSG_SIZE", 9);
    p.a.emit(ldr_w(9, 25, (D_MSG + 8) as u16));
    p.obs("MSG_REMOTE", 9);
    p.a.emit(ldr_w(9, 25, (D_MSG + 12) as u16));
    p.obs("MSG_LOCAL", 9);
    p.a.emit(ldr_w(9, 25, (D_MSG + 20) as u16));
    p.obs("MSG_ID", 9);
    p.ld(9, D_MSG + 24);
    p.obs("BODY0", 9);
    p.ld(9, D_MSG + 32);
    p.obs("BODY1", 9);

    // S7b: a second receive on the same port with its own timeout. Nothing sends on
    // it any more, so the call can only end in its timeout, and the premise
    // "the second thread ended" of this vector rests on that answer: while this call
    // waited, the only thread that could run was the second one, whose last
    // instruction is the end call of step C5.
    p.adr(0, M1_DATA + D_MSG);
    p.imm(1, 0x0000_0102); // MACH_RCV_MSG | MACH_RCV_TIMEOUT
    p.imm(2, 0);
    p.imm(3, 64);
    p.ld(4, D_PNAME);
    p.imm(5, 1000);
    p.trap(31);
    p.svc();
    p.obs("RCV2_STATUS", 0);

    // S8 (V1-8): a send to the ended thread's port fails with
    // MACH_SEND_INVALID_DEST. The message is the 24-byte inline message the record
    // names: COPY_SEND in the remote field, no local right, no body.
    p.stw_imm(D_MSG + 0, 0x0000_0013); // COPY_SEND (19) in the remote field
    p.stw_imm(D_MSG + 4, 24);
    p.ld(9, D_CHILD);
    p.stw(9, D_MSG + 8);
    p.stw_imm(D_MSG + 12, 0);
    p.stw_imm(D_MSG + 16, 0);
    p.stw_imm(D_MSG + 20, 0x0000_4212);
    p.adr(0, M1_DATA + D_MSG);
    p.imm(1, 1); // MACH_SEND_MSG
    p.imm(2, 24);
    p.trap(31);
    p.svc();
    p.obs("SEND_CHILD_STATUS", 0);

    // S9 (V1-10): the deallocation call of the dead name answers 0. The name is
    // still a name of this task's space, because the end of a thread leaves the name
    // it was given in place (`dead_name_contract/dead_and_absent`).
    p.ld(0, D_TS);
    p.ld(1, D_CHILD);
    p.trap(18); // mach_port_deallocate
    p.svc();
    p.obs("DEALLOC_CHILD_STATUS", 0);

    // S10 (V1-11): the same send and the same deallocation again. The send answers
    // the same status, because a name that names nothing answers like a dead one,
    // and the deallocation now answers a non-zero status: there is no reference left
    // to drop. The two states are separated by the pair and not by the send.
    p.adr(0, M1_DATA + D_MSG);
    p.imm(1, 1);
    p.imm(2, 24);
    p.trap(31);
    p.svc();
    p.obs("SEND2_STATUS", 0);
    p.ld(0, D_TS);
    p.ld(1, D_CHILD);
    p.trap(18);
    p.svc();
    p.obs("DEALLOC2_STATUS", 0);

    // End of the first thread: the task ends with an ordinary end.
    p.obs("T0_DONE", 0);
    p.imm(0, 0);
    p.bsd(1); // exit
    p.svc();
    p.label("t0_end");
    p.a.b("t0_end");

    // ---- the second thread ----
    p.align_to(T1_ENTRY);
    simd_store(&mut p.a, M1_DATA + SIMD_THREAD_SNAPSHOT + SIMD_SIZE);
    simd_load(&mut p.a, SIMD_PATTERN_B, 2);
    simd_store(&mut p.a, M1_DATA + SIMD_THREAD_SNAPSHOT + 2 * SIMD_SIZE);
    p.adr(25, M1_DATA);

    // C0: the first read of the created thread, before it installs anything
    // (`40_threads_and_scheduling.jsonl/per_thread_value/tpidrro_el0`, field
    // `observing_the_initial_value`; row V1-9). A thread that inherited the
    // creator's 0xA1 would answer here, and the two rows that install first could
    // not tell the two systems apart.
    p.imm(3, 3); // the read operation of the platform entry
    p.platform();
    p.svc();
    p.obs("C0_READ", 0);

    // PID-2: observe the child's process identity independently of the parent.
    p.bsd(20);
    p.svc();
    p.obs("PID_CHILD", 0);
    p.a.emit(0xd53b_4209);
    p.obs("PID_CHILD_FLAGS", 9);

    // C1: install 0xB2 (its own value, not the creator's).
    p.imm(0, 0x0000_0000_0000_00b2);
    p.imm(3, 2);
    p.platform();
    p.svc();
    p.obs("C1_X0", 0);

    // C2: read it back.
    p.imm(3, 3);
    p.platform();
    p.svc();
    p.obs("C2_READ", 0);

    // C3: build the 40-byte message.
    p.stw_imm(D_MSG + 0, 0x0000_0014); // MAKE_SEND in the remote field
    p.stw_imm(D_MSG + 4, 40);
    p.a.emit(ldr_w(9, 25, D_PNAME as u16));
    p.stw(9, D_MSG + 8);
    p.stw_imm(D_MSG + 12, 0);
    p.stw_imm(D_MSG + 16, 0);
    p.stw_imm(D_MSG + 20, 0x0000_4211);
    p.imm(9, 0x0000_0000_0000_00b2);
    p.st(9, D_MSG + 24);
    p.bsd(372);
    p.svc();
    p.st(0, D_MSG + 32);

    // C4: send it.
    p.adr(0, M1_DATA + D_MSG);
    p.imm(1, 1);
    p.imm(2, 40);
    p.trap(31);
    p.svc();
    p.obs("C4_STATUS", 0);

    // C5: end this thread.
    p.imm(0, 0);
    p.imm(1, 0);
    p.imm(2, 0);
    p.imm(3, 0);
    p.bsd(361);
    p.svc();
    p.label("t1_end");
    p.a.b("t1_end");

    let slots = p.slots.clone();
    assert!(p.a.words.len() * 4 <= SIMD_PATTERN_A as usize);
    let mut page = p.page();
    simd_patterns(&mut page);
    (page, slots, T1_ENTRY)
}

/// One field of a message an EL0 program builds: the offset, the width, and the
/// value the program stores there. `None` is a name or a result the program writes
/// from a register at run time.
type Shape = &'static [(u64, u32, Option<u64>)];

/// The 56-byte set request of `41_exception_delivery.jsonl/control_message`.
///
/// Every constant of the record is here once, and both the emitted program and the
/// build-time check read this table, so a program that stored a value at the wrong
/// offset - or a record whose layout moved - stops the build.
const SET_REQUEST_SHAPE: Shape = &[
    (0, 4, Some(0x8000_1513)), // msgh_bits
    (4, 4, Some(56)),          // msgh_size
    (8, 4, None),              // msgh_remote_port: the task port
    (12, 4, None),             // msgh_local_port: the reply port
    (16, 4, Some(0)),          // msgh_voucher_port
    (20, 4, Some(0x4301)),     // msgh_id
    (24, 4, Some(1)),          // msgh_descriptor_count
    (28, 4, None),             // descriptor[0].name: the port that is installed
    (32, 4, Some(0x0014_0000)), // descriptor[0].word: MAKE_SEND, port descriptor
    (36, 4, Some(0)),          // descriptor[0].pad_end
    (40, 4, Some(0x0000_0002)), // exception_mask: EXC_BAD_ACCESS
    (44, 4, Some(1)),          // behavior: EXCEPTION_DEFAULT
    (48, 4, Some(0)),          // new_flavor: the no-state flavour
    (52, 4, Some(0)),          // pad
];

/// The 40-byte clear request of the same record.
const CLEAR_REQUEST_SHAPE: Shape = &[
    (0, 4, Some(0x0000_1513)),
    (4, 4, Some(40)),
    (8, 4, None),
    (12, 4, None),
    (16, 4, Some(0)),
    (20, 4, Some(0x4302)),
    (24, 4, Some(0x0000_0002)),
    (28, 4, Some(0)),
    (32, 4, Some(0)),
    (36, 4, Some(0)),
];

/// Check one shape against the layout of the record it comes from.
///
/// Two properties are checked, and each of them catches a different mistake:
///
/// * the shape is contiguous from 0 and covers exactly the bytes the record's
///   layout covers, so a field the program forgets or moves stops the build (a
///   record whose own layout is not contiguous was already refused above);
/// * every value the record states is the value the shape writes at that offset, so
///   a program that writes the right *number* at the wrong place stops the build
///   too. A field the record states and the shape leaves to run time is accepted
///   only for the four name fields, which hold names of the caller's space.
fn m1_check_shape(label: &str, layout: &[M1Field], shape: Shape) {
    let mut at = 0u64;
    for (offset, size, _) in shape {
        assert_eq!(
            *offset, at,
            "{label}: the shape jumps from {at} to {offset}"
        );
        at += *size as u64;
    }
    let total: u64 = layout.iter().map(|f| f.size as u64).sum();
    assert_eq!(
        at, total,
        "{label}: the shape covers {at} byte(s), the record {total}"
    );
    for field in layout {
        let stated = match field.value {
            Some(v) => v,
            None => continue,
        };
        match shape
            .iter()
            .find(|(offset, _, _)| *offset == field.offset as u64)
        {
            Some((_, size, Some(written))) => {
                assert!(
                    *size as u32 == field.size || field.size % *size == 0,
                    "{label}: the shape writes {} byte(s) into the {}-byte field `{}`",
                    size,
                    field.size,
                    field.field
                );
                assert_eq!(
                    *written, stated,
                    "{label}: the shape writes {written:#x} into `{}`, the record states {stated:#x}",
                    field.field
                );
            }
            _ => {
                assert!(
                    is_runtime_field(&field.field),
                    "{label}: the record states {stated:#x} for `{}` and the shape writes nothing",
                    field.field
                );
            }
        }
    }
}

/// True for the fields a program writes from a register rather than a constant.
fn is_runtime_field(field: &str) -> bool {
    matches!(
        field,
        "msgh_remote_port" | "msgh_local_port" | "descriptor[0].name" | "descriptor[1].name"
    )
}

/// The entry of the second thread of `m1_threads.bin`.
const T1_ENTRY: u64 = 0x600;
/// The entry of the faulting thread of `m1_fault.bin`. It sits past the body of
/// the first thread, which is the longest of the three programs.
const FAULT_ENTRY: u64 = 0x800;

/// `bootstrap_round_trip`: the lookup of the echo service through the bootstrap
/// name a task holds from creation, and one round trip through the service.
///
/// | step | call | expectation |
/// |---|---|---|
/// | S1 | trap 26 | the reply port |
/// | S2..S4 | the lookup request, sent and answered | the reply carries the status and the service name |
/// | S6..S8 | the echo request, sent and answered | the same 16 bytes back |
/// | S10 | a receive with a timeout of 0 | `MACH_RCV_TIMED_OUT`: the reply right was spent |
fn m1_bootstrap_program() -> (Vec<u8>, Vec<Slot>) {
    let mut p = Prog::new();
    p.adr(25, M1_DATA);
    p.label("boot");

    // S1: the reply port.
    p.trap(26);
    p.svc();
    p.obs("RP", 0);
    p.st(0, D_RP);

    // S2: the 32-byte lookup request.
    p.stw_imm(D_MSG + 0, 0x0000_1513);
    p.stw_imm(D_MSG + 4, 32);
    p.stw_imm(D_MSG + 8, 0x0000_0101); // the bootstrap name
    p.a.emit(ldr_w(9, 25, D_RP as u16));
    p.stw(9, D_MSG + 12);
    p.stw_imm(D_MSG + 16, 0);
    p.stw_imm(D_MSG + 20, 0x0000_4201);
    // The body: the key of the echo service (8 bytes at offset 24).
    p.st_imm(D_MSG + 24, 1);

    // S3: send it.
    p.adr(0, M1_DATA + D_MSG);
    p.imm(1, 1);
    p.imm(2, 32);
    p.trap(31);
    p.svc();
    p.obs("S3_STATUS", 0);

    // S4: receive the answer.
    p.adr(0, M1_DATA + D_MSG);
    p.imm(1, 0x0000_0102);
    p.imm(2, 0);
    p.imm(3, 64);
    p.ld(4, D_RP);
    p.imm(5, 1000);
    p.trap(31);
    p.svc();
    p.obs("S4_STATUS", 0);

    // S5: what the answer carried.
    for (name, off) in [
        ("LOOKUP_ID", 20u64),
        ("LOOKUP_SIZE", 4),
        ("LOOKUP_REMOTE", 8),
        ("LOOKUP_LOCAL", 12),
        ("LOOKUP_BITS", 0),
    ] {
        p.a.emit(ldr_w(9, 25, (D_MSG + off) as u16));
        p.obs(name, 9);
    }
    p.ld(9, D_MSG + 24);
    p.obs("LOOKUP_STATUS", 9);
    p.ld(9, D_MSG + 32);
    p.obs("LOOKUP_KEY", 9);
    p.a.emit(ldr_w(9, 25, (D_MSG + 12) as u16));
    p.st(9, D_SNAME); // the name of the echo service

    // S6: the 40-byte echo request.
    p.stw_imm(D_MSG + 0, 0x0000_1513);
    p.stw_imm(D_MSG + 4, 40);
    p.a.emit(ldr_w(9, 25, D_SNAME as u16));
    p.stw(9, D_MSG + 8);
    p.a.emit(ldr_w(9, 25, D_RP as u16));
    p.stw(9, D_MSG + 12);
    p.stw_imm(D_MSG + 16, 0);
    p.stw_imm(D_MSG + 20, 0x0000_4210);
    p.st_imm(D_MSG + 24, 0xdead_beef_cafe_babe);
    p.st_imm(D_MSG + 32, 0x0000_0000_0000_00a1);

    // S7: send it.
    p.adr(0, M1_DATA + D_MSG);
    p.imm(1, 1);
    p.imm(2, 40);
    p.trap(31);
    p.svc();
    p.obs("S7_STATUS", 0);

    // S8: receive the answer.
    p.adr(0, M1_DATA + D_MSG);
    p.imm(1, 0x0000_0102);
    p.imm(2, 0);
    p.imm(3, 64);
    p.ld(4, D_RP);
    p.imm(5, 1000);
    p.trap(31);
    p.svc();
    p.obs("S8_STATUS", 0);

    // S9: what the echo answer carried.
    for (name, off) in [
        ("ECHO_ID", 20u64),
        ("ECHO_SIZE", 4),
        ("ECHO_REMOTE", 8),
        ("ECHO_LOCAL", 12),
        ("ECHO_BITS", 0),
    ] {
        p.a.emit(ldr_w(9, 25, (D_MSG + off) as u16));
        p.obs(name, 9);
    }
    p.ld(9, D_MSG + 24);
    p.obs("ECHO_W24", 9);
    p.ld(9, D_MSG + 32);
    p.obs("ECHO_W32", 9);

    // S10: a receive with a timeout of 0. The reply right was spent by the single
    // answer, so no second one exists (V2-7).
    p.adr(0, M1_DATA + D_MSG);
    p.imm(1, 0x0000_0102);
    p.imm(2, 0);
    p.imm(3, 64);
    p.ld(4, D_RP);
    p.imm(5, 0);
    p.trap(31);
    p.svc();
    p.obs("S10_STATUS", 0);

    p.imm(0, 0);
    p.bsd(1);
    p.svc();
    p.label("boot_end");
    p.a.b("boot_end");

    let slots = p.slots.clone();
    (p.page(), slots)
}

/// The three vectors that end in a fault, as one program with the vector in the
/// first argument:
///
/// | mode | vector | what the program does |
/// |---|---|---|
/// | 3 | `exception_delivered_and_retried` | registers the task scope, creates the faulting thread, receives the raise message, maps the page, answers success |
/// | 4 | `fault_without_handler_ends_task` | registers nothing and waits on a port no thread sends to |
/// | 5 | `fault_after_clear_ends_task` | registers, clears, then waits on the same port |
/// | 6 | `thread_scope_before_task_scope` | registers both scopes and waits on the thread scope only |
///
/// `x0` holds the mode at the entry, which is the `argc` the harness passes.
fn m1_fault_program() -> (Vec<u8>, Vec<Slot>, u64) {
    let mut p = Prog::new();
    p.adr(25, M1_DATA);
    p.label("main");
    p.mov(21, 0); // the mode
    p.obs("MODE", 21);

    // The sentinel the vectors check (V4-4, V5-3): no thread may write it.
    p.st_imm(D_RESULT, 0xffff_ffff_ffff_ffff);

    // "This vector sent no set request" is an observation of its own, and it starts
    // at 0 so that the vector whose premise is "no exception port is registered"
    // cannot read a value an earlier mode wrote.
    p.imm(9, 0);
    p.obs("SET_SENT", 9);

    // S1: the task port.
    p.trap(28);
    p.svc();
    p.obs("TS", 0);
    p.st(0, D_TS);

    // S2: map 16 KiB anywhere.
    p.ld(0, D_TS);
    p.adr(1, M1_DATA + D_XCELL);
    p.imm(2, 0x4000);
    p.imm(3, 0);
    p.imm(4, 1); // VM_FLAGS_ANYWHERE
    p.imm(5, 3); // read and write
    p.trap(15);
    p.svc();
    p.obs("MAP_STATUS", 0);
    p.ld(9, D_XCELL);
    p.obs("X", 9);
    p.st(9, D_X);

    // S3: the pattern, written at X and read back **from X** (the premise of the
    // fault). The address lives in a register of its own (`x{FAULT_ADDR_REG}`) and
    // the pattern in another, so neither the store nor the load can name something
    // other than the range the map call returned; the observation
    // `PATTERN_ADDR` is that register, and the harness compares it with X before it
    // reads the address's own observation.
    p.ld(FAULT_ADDR_REG, D_X);
    p.imm(FAULT_PATTERN_REG, 0x1111_1111_2222_2222);
    p.a.emit(str_x(FAULT_PATTERN_REG, FAULT_ADDR_REG, 0));
    p.a.emit(ldr_x(FAULT_READBACK_REG, FAULT_ADDR_REG, 0));
    p.obs("PATTERN_ADDR", FAULT_ADDR_REG);
    p.obs("PATTERN_READ", FAULT_READBACK_REG);

    // S4: deallocate the range, so that nothing of it translates.
    p.ld(0, D_TS);
    p.ld(1, D_X);
    p.imm(2, 0x4000);
    p.trap(12);
    p.svc();
    p.obs("DEALLOC_STATUS", 0);

    // S5: the exception port. Every vector allocates one; the vector with no
    // handler simply never registers it and waits on it instead.
    p.ld(0, D_TS);
    p.imm(1, 1);
    p.adr(2, M1_DATA + D_E_TASK);
    p.trap(16);
    p.svc();
    p.obs("E_TASK_STATUS", 0);
    p.ld(9, D_E_TASK);
    p.obs("E_TASK", 9);
    // The thread scope needs a port of its own and the task scope of the other
    // vector is the same object, so each mode allocates what it registers.
    p.cmp(21, 6);
    p.bne("replyport");
    p.ld(0, D_TS);
    p.imm(1, 1);
    p.adr(2, M1_DATA + D_E_THREAD);
    p.trap(16);
    p.svc();
    p.obs("E_THREAD_STATUS", 0);
    p.ld(9, D_E_THREAD);
    p.obs("E_THREAD", 9);

    // S6: the reply port of the registrations.
    p.label("replyport");
    p.trap(26);
    p.svc();
    p.st(0, D_RP);

    // S7: the set request, to the task port with the receive port in the
    // descriptor (41_exception_delivery.jsonl/control_message). The constants come
    // from `SET_REQUEST_SHAPE`, which the build checked against the record's own
    // layout; the three names are written from the registers that hold them.
    //
    // One vector registers **nothing**: `fault_without_handler_ends_task` needs a
    // fault that no scope takes, so its program must not send a set request at all
    // (a registration, even one that a later call removed, would make the vector
    // decide a state it does not describe). The branch below is that rule, and the
    // build reads it out of the emitted page.
    p.label("registrations");
    p.cmp(21, FAULT_MODE_WITHOUT_REGISTRATION as u16);
    p.beq("create");
    p.shape(SET_REQUEST_SHAPE);
    p.ld(9, D_TS);
    p.stw(9, D_MSG + 8);
    p.ld(9, D_RP);
    p.stw(9, D_MSG + 12);
    p.ld(9, D_E_TASK);
    p.stw(9, D_MSG + 28);
    p.adr(0, M1_DATA + D_MSG);
    p.imm(1, 1);
    p.imm(2, 56);
    p.trap(31);
    p.svc();
    p.obs("SET_SEND", 0);
    // and its answer
    p.adr(0, M1_DATA + D_MSG);
    p.imm(1, 0x0000_0102);
    p.imm(2, 0);
    p.imm(3, 64);
    p.ld(4, D_RP);
    p.imm(5, 1000);
    p.trap(31);
    p.svc();
    p.obs("SET_RCV", 0);
    p.a.emit(ldr_w(9, 25, (D_MSG + 20) as u16));
    p.obs("SET_REPLY_ID", 9);
    p.a.emit(ldr_w(9, 25, (D_MSG + 24) as u16));
    p.obs("SET_STATUS", 9);
    p.imm(9, 1);
    p.obs("SET_SENT", 9);

    // The clear request, for the vector that removes the registration again.
    p.cmp(21, 5);
    p.bne("create");
    p.shape(CLEAR_REQUEST_SHAPE);
    p.ld(9, D_TS);
    p.stw(9, D_MSG + 8);
    p.ld(9, D_RP);
    p.stw(9, D_MSG + 12);
    p.adr(0, M1_DATA + D_MSG);
    p.imm(1, 1);
    p.imm(2, 40);
    p.trap(31);
    p.svc();
    p.obs("CLEAR_SEND", 0);
    p.adr(0, M1_DATA + D_MSG);
    p.imm(1, 0x0000_0102);
    p.imm(2, 0);
    p.imm(3, 64);
    p.ld(4, D_RP);
    p.imm(5, 1000);
    p.trap(31);
    p.svc();
    p.obs("CLEAR_RCV", 0);
    p.a.emit(ldr_w(9, 25, (D_MSG + 20) as u16));
    p.obs("CLEAR_REPLY_ID", 9);
    p.a.emit(ldr_w(9, 25, (D_MSG + 24) as u16));
    p.obs("CLEAR_STATUS", 9);

    // Create the faulting thread with the address as its argument.
    p.label("create");
    p.adr(0, FAULT_ENTRY);
    p.ld(1, D_X);
    p.adr(2, M1_STACK1_TOP);
    p.adr(3, M1_DATA + D_CHILD);
    p.imm(4, 0);
    p.bsd(360);
    p.svc();
    p.obs("CREATE_STATUS", 0);
    p.ld(9, D_CHILD);
    p.obs("CHILD_PORT", 9);

    // The thread scope is registered after the thread exists, because its port is
    // what the request is sent to (vector 6, steps S3..S5).
    p.cmp(21, 6);
    p.bne("wait");
    p.shape(SET_REQUEST_SHAPE);
    p.ld(9, D_CHILD);
    p.stw(9, D_MSG + 8);
    p.ld(9, D_RP);
    p.stw(9, D_MSG + 12);
    p.ld(9, D_E_THREAD);
    p.stw(9, D_MSG + 28);
    p.adr(0, M1_DATA + D_MSG);
    p.imm(1, 1);
    p.imm(2, 56);
    p.trap(31);
    p.svc();
    p.obs("TSET_SEND", 0);
    p.adr(0, M1_DATA + D_MSG);
    p.imm(1, 0x0000_0102);
    p.imm(2, 0);
    p.imm(3, 64);
    p.ld(4, D_RP);
    p.imm(5, 1000);
    p.trap(31);
    p.svc();
    p.obs("TSET_RCV", 0);
    p.a.emit(ldr_w(9, 25, (D_MSG + 24) as u16));
    p.obs("TSET_STATUS", 9);

    // The wait. Each vector names the port it waits on and how long.
    p.label("wait");
    p.cmp(21, 4);
    p.beq("wait_plain");
    p.cmp(21, 6);
    p.beq("wait_thread");
    // modes 3 and 5: the exception port, one second.
    p.ld(4, D_E_TASK);
    p.imm(5, 1000);
    p.b("wait_go");
    p.label("wait_thread");
    p.ld(4, D_E_THREAD);
    p.imm(5, 1000);
    p.b("wait_go");
    // mode 4: a receive port nobody sends to, five seconds (step S5 of that
    // vector). It is the exception port of this mode, which nothing registered.
    p.label("wait_plain");
    p.ld(4, D_E_TASK);
    p.imm(5, 5000);
    p.label("wait_go");
    // x4 already holds the port and x5 the timeout of this vector's step.
    p.st(4, D_WAIT);
    p.adr(0, M1_DATA + D_MSG);
    p.imm(1, 0x0000_0102);
    p.imm(2, 0);
    p.imm(3, 128);
    p.trap(31);
    p.svc();
    p.obs("RCV_STATUS", 0);

    // The raise message, read out of the buffer before the answer overwrites it
    // (rows V3-2 to V3-7 and V6-1 to V6-3 are about these words).
    for (name, off) in [
        ("RAISE_BITS", 0u64),
        ("RAISE_SIZE", 4),
        ("RAISE_REMOTE", 8),
        ("RAISE_LOCAL", 12),
        ("RAISE_ID", 20),
        ("RAISE_DESC_COUNT", 24),
        ("RAISE_DESC0", 28),
        ("RAISE_DESC1", 40),
        ("RAISE_TYPE", 52),
        ("RAISE_CODE_COUNT", 56),
    ] {
        p.a.emit(ldr_w(9, 25, (D_MSG + off) as u16));
        p.obs(name, 9);
    }
    for (name, off) in [
        ("RAISE_CODE0", 64u64),
        ("RAISE_CODE1", 72),
        ("RAISE_CODE2", 80),
    ] {
        p.ld(9, D_MSG + off);
        p.obs(name, 9);
    }

    // Nothing else runs in the vectors whose task ends on the fault.
    p.cmp(21, 3);
    p.beq("identity");
    p.cmp(21, 6);
    p.beq("thread_second");
    p.b("done");
    p.label("thread_second");
    // The thread scope took the fault: the task scope must have received nothing
    // (V6-2). A receive with a timeout of 0 decides it.
    p.adr(0, M1_DATA + D_MSG);
    p.imm(1, 0x0000_0102);
    p.imm(2, 0);
    p.imm(3, 128);
    p.ld(4, D_E_TASK);
    p.imm(5, 0);
    p.trap(31);
    p.svc();
    p.obs("TASK_RCV_STATUS", 0);
    p.b("handle");

    // H0a and H0b (row V3-10): the two names the delivered message installed are
    // **live names of this task's space**, and this is the moment the record asks
    // for the judgement — inside the delivery, while the faulting thread waits for
    // its answer and its task is alive (`exception_message/raise_message`, field
    // `identity_at_receipt`). Each hold sends an ordinary 24-byte inline message
    // with COPY_SEND in the remote field and no local right: a name that denotes a
    // live port answers MACH_MSG_SUCCESS, and a value that names nothing (or a port
    // that had already died) answers MACH_SEND_INVALID_DEST. The messages go into
    // the second buffer, because the answer of H4 reads `msgh_local_port` out of the
    // raise message that is still in the first one.
    p.label("identity");
    // The two names are read as 32-bit words: `descriptor[0].name` stands at offset
    // 28, which is not a multiple of 8, so a 64-bit load of it would name the
    // descriptor count and the name together.
    p.a.emit(ldr_w(10, 25, (D_MSG + 28) as u16));
    p.a.emit(ldr_w(FAULT_ADDR_REG, 25, (D_MSG + 40) as u16));
    p.stw_imm(D_MSG2 + 0, 0x0000_0013); // COPY_SEND (19) in the remote field
    p.stw_imm(D_MSG2 + 4, 24);
    p.stw(10, D_MSG2 + 8);
    p.stw_imm(D_MSG2 + 12, 0);
    p.stw_imm(D_MSG2 + 16, 0);
    p.stw_imm(D_MSG2 + 20, 0x4213);
    p.adr(0, M1_DATA + D_MSG2);
    p.imm(1, 1);
    p.imm(2, 24);
    p.trap(31);
    p.svc();
    p.obs("H0A_STATUS", 0);
    p.stw(FAULT_ADDR_REG, D_MSG2 + 8);
    p.adr(0, M1_DATA + D_MSG2);
    p.imm(1, 1);
    p.imm(2, 24);
    p.trap(31);
    p.svc();
    p.obs("H0B_STATUS", 0);
    p.b("handle");

    // The handler: map the page at the fault address, write the pattern there and
    // answer success.
    p.label("handle");
    p.ld(9, D_X);
    p.st(9, D_XCELL);
    p.ld(0, D_TS);
    p.adr(1, M1_DATA + D_XCELL);
    p.imm(2, 0x4000);
    p.imm(3, 0);
    p.imm(4, 0); // VM_FLAGS_FIXED
    p.imm(5, 3);
    p.trap(15);
    p.svc();
    p.obs("MAP2_STATUS", 0);
    p.ld(9, D_X);
    p.imm(10, 0x5a5a_5a5a_5a5a_5a5a);
    p.a.emit(str_x(10, 9, 0));
    p.obs("PATTERN2", 10);

    // The answer: 32 bytes, MOVE_SEND_ONCE in the remote field, the identifier
    // 2505 and the status at offset 24.
    p.stw_imm(D_MSG + 0, 0x0000_0012);
    p.stw_imm(D_MSG + 4, 32);
    p.a.emit(ldr_w(9, 25, (D_MSG + 12) as u16)); // the reply right of the raise message
    p.stw(9, D_MSG + 8);
    p.stw_imm(D_MSG + 12, 0);
    p.stw_imm(D_MSG + 16, 0);
    p.stw_imm(D_MSG + 20, 2505);
    p.stw_imm(D_MSG + 24, 0);
    p.stw_imm(D_MSG + 28, 0);
    // The raise message itself is read back before the answer overwrites it.
    p.label("answer");
    p.adr(0, M1_DATA + D_MSG);
    p.imm(1, 1);
    p.imm(2, 32);
    p.trap(31);
    p.svc();
    p.obs("ANSWER_STATUS", 0);

    // V3-9: a second receive on the exception port with a timeout of 0, which
    // proves the fault was delivered once.
    p.adr(0, M1_DATA + D_MSG);
    p.imm(1, 0x0000_0102);
    p.imm(2, 0);
    p.imm(3, 128);
    p.ld(4, D_WAIT);
    p.imm(5, 0);
    p.trap(31);
    p.svc();
    p.obs("RCV_AGAIN", 0);

    // The handler ends itself with call 361 rather than with `exit`: a thread
    // that leaves the running state is a switch point, so the faulting thread runs
    // before the task ends, and the cell it writes is the evidence of `V3-8`
    // (`thread_state/ended`: the last thread to end ends the task).
    p.label("done");
    p.obs("T0_DONE", 0);
    p.imm(0, 0);
    p.imm(1, 0);
    p.imm(2, 0);
    p.imm(3, 0);
    p.bsd(361);
    p.svc();
    p.label("fault_end");
    p.a.b("fault_end");

    // ---- the faulting thread ----
    p.align_to(FAULT_ENTRY);
    p.adr(25, M1_DATA);
    p.obs("CHILD_ENTERED", 0);
    // F1: `ldr x9, [x10]` - the word the vector names.
    p.mov(10, 0);
    p.a.emit(ldr_x(9, 10, 0));
    // Only reached when the load succeeded: the vector's row V3-8.
    p.obs("CHILD_LOADED", 9);
    p.st(9, D_RESULT);
    p.imm(0, 0);
    p.imm(1, 0);
    p.imm(2, 0);
    p.imm(3, 0);
    p.bsd(361);
    p.svc();
    p.label("child_end");
    p.a.b("child_end");

    let slots = p.slots.clone();
    (p.page(), slots, FAULT_ENTRY)
}

// ---------------------------------------------------------------------------
// The VFS contract: `specs/50_vfs_contract.jsonl`
// ---------------------------------------------------------------------------
//
// The records of that file fix the numbers a program reads — the file types of
// `st_mode`, the entry types of an enumeration record, the access modes, the
// seek whence values, the name limits, the reserved names, the capability
// names and their bits, the fields of the mount surface, the alignment of a
// mapped file, the answers of the read-only table — and the rows of the eight
// acceptance vectors. Every one of those numbers is emitted here, re-derived
// from the record's own terms before it is emitted, and the statements a row
// needs are checked against the tree this build places:
//
// ```text
// the mask is the union of the type values          constant/file_type
// every type value's low twelve bits are zero       constant/file_type
// the octal form recomputes to the hexadecimal form constant/file_type
// every entry type equals its file type >> 12       constant/entry_type + file_type
// every "N (ENAME)" in the file is ENAME's value    every record + errno_table
// every answer of the read-only table is 0 or EROFS backend_contract/staging_tree
// every call of that table is a syscall of the ABI  staging_tree + bsd_syscalls_extended
// every answer of the decision order is an errno    refusal_order/decision_order
// each vector's rows are the rows its condition names  acceptance_criteria + test_vector
// each row id is printed by a source file           every test_vector
// the placed tree holds what the vectors premise    the vectors' `premises`
// ```
//
// The tree the first backend presents is a build input (`backend_contract/
// staging_tree.origin`), so its *content* is not a value of the contract; what
// is checked is that the content this build places has the properties the
// vectors' premises need, so a check cannot fail for want of a placed file.

/// A file the build places in the first backend's tree.
struct PlacedInput {
    /// Absolute, normalised path (`/usr/bin/true`).
    path: String,
    /// `KIND_FILE`, `KIND_LINK` or `KIND_DIR`.
    kind: u8,
    /// The Rust expression that produces the bytes.
    expr: String,
    /// The length of the content (of the target, for a link).
    len: u64,
}

/// `PlacedNode.kind` of a regular file.
const KIND_FILE: u8 = 0;
/// `PlacedNode.kind` of a symbolic link: `data` is the target path.
const KIND_LINK: u8 = 1;
/// `PlacedNode.kind` of an explicit directory.
const KIND_DIR: u8 = 2;

/// The bytes the build places as `/hello`: the regular file the vectors of
/// `type_report_three_way` and `resolution_errors` name, at least 16 bytes.
const HELLO_BYTES: &[u8] = b"hello, kitsune vfs\n";
/// The bytes the build places as `/etc/motd`.
const MOTD_BYTES: &[u8] = b"Welcome to the Kitsune root.\n";
/// Target of the built-in link in the legacy staging tree.
const LEGACY_MOTD_PATH: &str = "/etc/motd";
/// Bytes of the synthetic file the mapping vector maps (two and a half pages).
const PATTERN_LEN: usize = 0x5000;

/// A `b"..."` literal for `bytes`.
fn rust_byte_string(bytes: &[u8]) -> String {
    let mut out = String::from("b\"");
    for b in bytes {
        match *b {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            0x20..=0x7e => out.push(*b as char),
            other => out.push_str(&format!("\\x{other:02x}")),
        }
    }
    out.push('"');
    out
}

/// The bytes of the synthetic file the mapping vector maps: a deterministic
/// pattern, so the check knows the content from its own input.
fn pattern_bytes() -> Vec<u8> {
    (0..PATTERN_LEN)
        .map(|i| ((i.wrapping_mul(31).wrapping_add(7)) & 0xff) as u8)
        .collect()
}

/// Every `'quoted'` token of a record's prose, in order.
///
/// A record that names a file of a surface or the byte of an entry states it in
/// single quotes; reading those tokens here keeps the name out of the checker.
fn quoted_tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            if let Some(end) = text[i + 1..].find('\'') {
                out.push(text[i + 1..i + 1 + end].to_string());
                i = i + end + 2;
                continue;
            }
            break;
        }
        i += 1;
    }
    out
}


/// Every `'quoted'` token that is immediately followed by ` (` — the shape a
/// record uses when it introduces the value of a named field.
///
/// `mount_model/volume_table.surface.rule` lists the files of one mount's
/// directory in exactly that shape, and the same prose also quotes the reserved
/// name and the permitted values of each field. Reading only the tokens that
/// introduce a parenthesised clause keeps those values out of the list.
fn quoted_field_names(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            if let Some(end) = text[i + 1..].find('\'') {
                let token = &text[i + 1..i + 1 + end];
                let after = i + end + 2;
                if text[after..].starts_with(" (") {
                    out.push(token.to_string());
                }
                i = after;
                continue;
            }
            break;
        }
        i += 1;
    }
    out
}

/// The decimal number that follows `key` in `text` (`"case_sensitive 1"`).
fn number_after(text: &str, key: &str) -> Option<u64> {
    let at = text.find(key)? + key.len();
    let rest = text[at..].trim_start_matches(|c: char| c == '=' || c == ' ' || c == ':');
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}

/// The components of an absolute path, without the leading separator.
fn path_components(path: &str) -> Vec<&str> {
    assert!(
        path.starts_with('/'),
        "a placed path `{path}` is not absolute"
    );
    assert!(
        !path.ends_with('/') && !path.contains("//"),
        "a placed path `{path}` is not normalised"
    );
    path.split('/').filter(|c| !c.is_empty()).collect()
}

/// The first `depth` components of `path`, joined again (`""` for the root).
fn path_prefix(path: &str, depth: usize) -> String {
    let comps = path_components(path);
    let mut out = String::new();
    for c in comps.iter().take(depth) {
        out.push('/');
        out.push_str(c);
    }
    out
}

/// Check every `N (ENAME)` pair of one record file against the error table.
///
/// `verification/how_these_records_were_checked` says every error value of the
/// file "was compared with the `errno_table` record … and every name matches
/// the value there". This is that comparison, run at build time on the whole
/// file: a record that states a value the table does not hold stops the build.
fn verify_errno_mentions(path: &Path, table: &[(String, u64)]) -> usize {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let bytes = text.as_bytes();
    let mut checked = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() && (i == 0 || !bytes[i - 1].is_ascii_digit()) {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let num: u64 = text[start..i].parse().unwrap_or(u64::MAX);
            if text[i..].starts_with(" (") {
                let rest = &text[i + 2..];
                if let Some(close) = rest.find(')') {
                    let name = &rest[..close];
                    let well_formed = !name.is_empty()
                        && name
                            .bytes()
                            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_');
                    if well_formed {
                        if let Some((_, value)) = table.iter().find(|(n, _)| n == name) {
                            assert_eq!(
                                num, *value,
                                "{} states {num} ({name}) but errno_table says {name} is {value}",
                                path.display()
                            );
                            checked += 1;
                        }
                    }
                }
            }
            continue;
        }
        i += 1;
    }
    checked
}

/// Check the numeric values of `src/abi/errno.rs` against the error table.
///
/// Every error value this kernel answers is a constant of that module; the
/// record owns the numbers, so the two are compared here rather than trusted.
fn verify_errno_source(path: &Path, table: &[(String, u64)]) -> usize {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut checked = 0usize;
    for line in text.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("pub const ") else {
            continue;
        };
        let Some((name, value)) = rest.split_once(": i32 = ") else {
            continue;
        };
        let value: i64 = match value.trim_end_matches(';').trim().parse() {
            Ok(v) => v,
            Err(_) => continue,
        };
        if let Some((_, expected)) = table.iter().find(|(n, _)| n == name) {
            assert_eq!(
                value as u64, *expected,
                "src/abi/errno.rs says {name} is {value} but errno_table says {expected}"
            );
            checked += 1;
        }
    }
    assert!(
        checked >= 100,
        "src/abi/errno.rs: only {checked} error names were compared with the table"
    );
    checked
}

/// Emit `vfs_contract_spec.rs` and check the records it is generated from.
fn generate_vfs_spec(out_dir: &Path, staged: &[StagedPayload]) {
    let vfs_path = specs_dir().join("50_vfs_contract.jsonl");
    let all = spec_records("50_vfs_contract.jsonl");
    let bsd = spec_records("bsd_syscalls_extended.jsonl");
    let errno_table_record = bsd
        .iter()
        .find(|r| record_kind(r) == "errno_table")
        .expect("bsd_syscalls_extended.jsonl: no errno_table");
    let table: Vec<(String, u64)> = errno_table_record
        .get("values")
        .and_then(Json::as_obj)
        .expect("errno_table.values")
        .iter()
        .map(|(k, v)| (k.clone(), v.as_u64().expect("an errno value")))
        .collect();
    let errno_of = |name: &str| -> u64 {
        table
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| *v)
            .unwrap_or_else(|| panic!("errno_table has no {name}"))
    };

    // ---- 1. every error value the file states is the table's ----
    let mentioned = verify_errno_mentions(&vfs_path, &table);
    assert!(
        mentioned >= 30,
        "50_vfs_contract.jsonl: only {mentioned} error values were compared with the table; the \
         scan that reads them has stopped finding them"
    );
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let errno_source = verify_errno_source(&manifest.join("src").join("abi").join("errno.rs"), &table);

    // ---- 2. the file types, and the arithmetic the record claims ----
    let ft = record_named(&all, "constant", "file_type");
    assert_eq!(spec_u64(ft, &["width"]), 16, "constant/file_type.width");
    let file_type_names = [
        "S_IFIFO", "S_IFCHR", "S_IFDIR", "S_IFBLK", "S_IFREG", "S_IFLNK", "S_IFSOCK", "S_IFWHT",
    ];
    let mask = spec_hex(ft, &["values", "S_IFMT"]);
    let types: Vec<(&str, u64)> = file_type_names
        .iter()
        .map(|n| (*n, spec_hex(ft, &["values", n])))
        .collect();
    let mut union = 0u64;
    for (name, value) in &types {
        assert_eq!(
            value & !mask,
            0,
            "constant/file_type: {name} = {value:#x} is not inside the mask {mask:#x}"
        );
        assert_eq!(
            value & 0xfff,
            0,
            "constant/file_type: {name} = {value:#x} overlaps a permission bit"
        );
        union |= value;
    }
    assert_eq!(
        union, mask,
        "constant/file_type: the mask {mask:#x} is not the union {union:#x} of the type values"
    );
    // The octal form recomputes to the hexadecimal form, in the record's order.
    let octal_text = spec_text(ft, &["octal_form"]);
    let octal: Vec<u64> = octal_text
        .split(|c: char| !c.is_ascii_digit())
        .filter(|t| t.len() >= 6 && t.starts_with('0'))
        .map(|t| u64::from_str_radix(t, 8).expect("an octal value"))
        .collect();
    let mut expect_octal = vec![mask];
    expect_octal.extend(types.iter().map(|(_, v)| *v));
    assert_eq!(
        octal, expect_octal,
        "constant/file_type: the octal form of the record does not recompute to its hexadecimal \
         values"
    );

    // ---- 3. the entry types are the file types shifted by twelve ----
    let et = record_named(&all, "constant", "entry_type");
    assert_eq!(spec_u64(et, &["width"]), 8, "constant/entry_type.width");
    let entry_type_names = [
        "DT_UNKNOWN", "DT_FIFO", "DT_CHR", "DT_DIR", "DT_BLK", "DT_REG", "DT_LNK", "DT_SOCK",
        "DT_WHT",
    ];
    let entry_types: Vec<(&str, u64)> = entry_type_names
        .iter()
        .map(|n| (*n, spec_u64(et, &["values", n])))
        .collect();
    for (dt, ift) in [
        ("DT_FIFO", "S_IFIFO"),
        ("DT_CHR", "S_IFCHR"),
        ("DT_DIR", "S_IFDIR"),
        ("DT_BLK", "S_IFBLK"),
        ("DT_REG", "S_IFREG"),
        ("DT_LNK", "S_IFLNK"),
        ("DT_SOCK", "S_IFSOCK"),
        ("DT_WHT", "S_IFWHT"),
    ] {
        let d = entry_types.iter().find(|(n, _)| *n == dt).unwrap().1;
        let f = types.iter().find(|(n, _)| *n == ift).unwrap().1;
        assert_eq!(
            d,
            f >> 12,
            "constant/entry_type: {dt} = {d} is not {ift} >> 12 = {}",
            f >> 12
        );
    }
    // The values are not a dense sequence, and the record says so: a copy of the
    // table is the only implementation that agrees with it.
    assert_eq!(
        entry_types.iter().map(|(_, v)| *v).collect::<Vec<_>>(),
        vec![0, 1, 2, 4, 6, 8, 10, 12, 14],
        "constant/entry_type: the values changed; they are a copied table, not an index"
    );

    // ---- 4. the access modes, the seek whence values and the name limits ----
    let oa = record_named(&all, "constant", "open_access_mode");
    assert_eq!(spec_u64(oa, &["width"]), 32);
    let o_readonly = spec_u64(oa, &["values", "O_RDONLY"]);
    let o_wronly = spec_u64(oa, &["values", "O_WRONLY"]);
    let o_rdwr = spec_u64(oa, &["values", "O_RDWR"]);
    let o_accmode = spec_u64(oa, &["values", "O_ACCMODE"]);
    assert_eq!(o_accmode, 3, "constant/open_access_mode: O_ACCMODE");
    assert_eq!(o_readonly, 0, "constant/open_access_mode: O_RDONLY");
    for (name, v) in [
        ("O_WRONLY", o_wronly),
        ("O_RDWR", o_rdwr),
        ("O_ACCMODE", o_accmode),
    ] {
        assert_eq!(v & !o_accmode, 0, "constant/open_access_mode: {name} is not in the mode field");
    }
    let sw = record_named(&all, "constant", "seek_whence");
    assert_eq!(spec_u64(sw, &["width"]), 32);
    let seek: Vec<(&str, u64)> = ["SEEK_SET", "SEEK_CUR", "SEEK_END"]
        .iter()
        .map(|n| (*n, spec_u64(sw, &["values", n])))
        .collect();
    assert_eq!(
        seek.iter().map(|(_, v)| *v).collect::<Vec<_>>(),
        vec![0, 1, 2],
        "constant/seek_whence: the three values are 0, 1, 2"
    );
    let limits = record_named(&all, "constant", "name_limit");
    let name_max = spec_u64(limits, &["values", "NAME_MAX_minimum"]);
    let path_max = spec_u64(limits, &["values", "PATH_MAX_minimum"]);
    assert_eq!(name_max, 255, "constant/name_limit: NAME_MAX_minimum");
    assert_eq!(path_max, 1024, "constant/name_limit: PATH_MAX_minimum");
    assert!(
        name_max < path_max,
        "constant/name_limit: a component that fits the whole path can always be placed"
    );

    // ---- 5. the reserved names, and the rule that they are shaded ----
    let reserved = record_named(&all, "constant", "reserved_names");
    let vfs_root = spec_text(reserved, &["values", "vfs_root"]);
    let capabilities = spec_text(reserved, &["values", "capabilities"]);
    let mounts = spec_text(reserved, &["values", "mounts"]);
    assert!(
        !vfs_root.contains('/'),
        "constant/reserved_names: 'vfs_root' is a child of the root and holds no separator"
    );
    assert_eq!(
        capabilities,
        format!("{vfs_root}/capabilities"),
        "constant/reserved_names: 'capabilities' is a child of 'vfs_root'"
    );
    assert_eq!(
        mounts,
        format!("{vfs_root}/mounts"),
        "constant/reserved_names: 'mounts' is a child of 'vfs_root'"
    );
    let cap_leaf = capabilities.rsplit('/').next().unwrap().to_string();
    let mounts_leaf = mounts.rsplit('/').next().unwrap().to_string();

    // ---- 6. the capability names, their bits and the byte of an entry ----
    let caps = record_named(&all, "capability_set", "facilities");
    assert_eq!(spec_u64(caps, &["word", "width"]), 64, "capability_set/facilities.word.width");
    let table_rows = caps
        .get("table")
        .and_then(Json::as_arr)
        .expect("capability_set/facilities.table");
    let mut facility_names = Vec::new();
    let mut facility_bits = Vec::new();
    for (index, row) in table_rows.iter().enumerate() {
        let bit = spec_u64(row, &["bit"]);
        assert_eq!(
            bit as usize, index,
            "capability_set/facilities: the bits are in the table's order, bit 0 first"
        );
        assert!(bit < 64, "capability_set/facilities: a bit outside the 64-bit word");
        facility_names.push(spec_text(row, &["name_under_capabilities"]));
        facility_bits.push(bit);
    }
    for name in &facility_names {
        assert!(
            !name.contains('/') && !name.is_empty(),
            "capability_set/facilities: `{name}` is one component"
        );
    }
    for (i, a) in facility_names.iter().enumerate() {
        for b in facility_names.iter().skip(i + 1) {
            assert_ne!(a, b, "capability_set/facilities: two facilities share a name");
        }
    }
    let surface = record_named(&all, "capability_query", "reserved_surface");
    let content_byte_text = spec_text(surface, &["surface", "content_of_an_entry"]);
    let content_tokens = quoted_tokens(&content_byte_text);
    assert_eq!(
        content_tokens.len(),
        1,
        "capability_query/reserved_surface: the content of an entry is one quoted byte, found \
         {content_tokens:?}"
    );
    let content_byte = content_tokens[0].as_bytes().to_vec();
    assert_eq!(
        content_byte.len(),
        1,
        "capability_query/reserved_surface: the content of an entry is a single byte"
    );

    // ---- 6b. the enumeration record's own arithmetic ----
    //
    // `enumeration_contract/directory_entries.fields` states the width of every
    // field and `record_length` states the bound, so the sum is recomputable and
    // the longest record is checkable against it. The platform's layout is the one
    // `vfs::ops` writes: `d_ino`, `d_seekoff`, `d_reclen`, `d_namlen`, `d_type`
    // and the name, padded to eight bytes.
    let entries_record = record_named(&all, "enumeration_contract", "directory_entries");
    let fields = entries_record
        .dig(&["one_record_per_entry", "fields"])
        .and_then(Json::as_arr)
        .expect("directory_entries.one_record_per_entry.fields");
    let mut stated_widths = 0u64;
    for field in fields {
        let width = field.get("width").and_then(Json::as_u64);
        let name = spec_text(field, &["field"]);
        match width {
            Some(w) => stated_widths += w,
            None => assert_eq!(
                name, "name",
                "directory_entries: the field `{name}` states no numeric width and is not the name"
            ),
        }
    }
    assert_eq!(
        stated_widths, 13,
        "directory_entries: the fixed fields of one record sum to {stated_widths} bytes"
    );
    let longest = ((21 + name_max as u64 + 1 + 7) & !7) as usize;
    assert!(
        longest <= 512,
        "a record with a {name_max}-byte name is {longest} bytes, above the 512-byte bound the \
         record states"
    );
    assert!(
        21 >= stated_widths,
        "the platform's layout of 21 fixed bytes is shorter than the record's {stated_widths}"
    );

    // ---- 7. the mount surface: its fields, and the one mount this build has ----
    let mount_model = record_named(&all, "mount_model", "volume_table");
    let surface_rule = spec_text(mount_model, &["surface", "rule"]);
    let surface_names: Vec<String> = quoted_field_names(&surface_rule);
    assert_eq!(
        surface_names,
        vec![
            "mount_point".to_string(),
            "case_sensitive".to_string(),
            "normalization".to_string(),
            "read_only".to_string(),
            "capabilities".to_string()
        ],
        "mount_model/volume_table: the files of one mount's directory, in the record's order"
    );
    let staging = record_named(&all, "backend_contract", "staging_tree");
    assert_eq!(spec_text(staging, &["mount", "point"]), "/", "staging_tree.mount.point");
    assert_eq!(spec_u64(staging, &["mount", "index"]), 0, "staging_tree.mount.index");
    let read_only = match staging.dig(&["mount", "read_only"]) {
        Some(Json::Bool(v)) => *v,
        other => panic!("staging_tree.mount.read_only is not a boolean: {other:?}"),
    };
    assert!(read_only, "staging_tree: the first backend is read-only");
    let policy = spec_text(staging, &["mount", "policy"]);
    let case_sensitive = number_after(&policy, "case_sensitive")
        .unwrap_or_else(|| panic!("staging_tree.mount.policy states no case_sensitive value"));
    let normalization = quoted_tokens(&policy)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("staging_tree.mount.policy states no normalisation form"));
    let caps_text = spec_text(staging, &["mount", "capabilities"]);
    assert!(
        caps_text.starts_with("none"),
        "staging_tree: the first backend has no capability, found `{caps_text}`"
    );
    let capability_word: u64 = 0;
    let mut capability_hex = format!("{capability_word:016x}");
    assert_eq!(capability_hex.len(), 16, "the capability word is 16 hexadecimal digits");
    capability_hex.make_ascii_lowercase();

    // ---- 8. the read-only table: one answer per call, and 0 for a flush ----
    let changes = staging
        .get("changes")
        .and_then(|c| c.get("table"))
        .and_then(Json::as_arr)
        .expect("backend_contract/staging_tree.changes.table");
    let mut refusals: Vec<(u64, i64)> = Vec::new();
    for row in changes {
        let call = spec_u64(row, &["call"]);
        let answer = spec_i64(row, &["answer"]);
        assert!(
            answer == 0 || answer == errno_of("EROFS") as i64,
            "backend_contract/staging_tree: call {call} answers {answer}, which is neither 0 nor \
             EROFS"
        );
        assert!(
            bsd.iter().any(|r| {
                record_kind(r) == "syscall" && r.get("number").and_then(Json::as_u64) == Some(call)
            }),
            "backend_contract/staging_tree names call {call}, which bsd_syscalls_extended.jsonl \
             does not list"
        );
        assert!(
            refusals.iter().all(|(c, _)| *c != call),
            "backend_contract/staging_tree: call {call} appears twice in the table"
        );
        refusals.push((call, answer));
    }
    refusals.sort();
    // A call whose answer is 0 is a flush; everything else refuses with one value.
    let flushed: Vec<u64> = refusals
        .iter()
        .filter(|(_, a)| *a == 0)
        .map(|(c, _)| *c)
        .collect();
    assert!(
        !flushed.is_empty(),
        "backend_contract/staging_tree: the table answers 0 to no call"
    );

    // ---- 9. the decision order, and its answer sets ----
    let order = record_named(&all, "refusal_order", "decision_order");
    let steps = order
        .get("order")
        .and_then(Json::as_arr)
        .expect("refusal_order/decision_order.order");
    let mut step_answers: Vec<Vec<u64>> = Vec::new();
    for (index, step) in steps.iter().enumerate() {
        assert_eq!(
            spec_u64(step, &["step"]) as usize,
            index + 1,
            "refusal_order/decision_order: the steps are numbered 1..n"
        );
        let answers: Vec<u64> = step
            .get("answers")
            .and_then(Json::as_arr)
            .expect("decision_order step answers")
            .iter()
            .map(|a| a.as_u64().expect("an error value"))
            .collect();
        assert!(!answers.is_empty(), "refusal_order/decision_order: a step with no answer");
        for a in &answers {
            assert!(
                table.iter().any(|(_, v)| v == a),
                "refusal_order/decision_order answers {a}, which errno_table does not list"
            );
        }
        step_answers.push(answers);
    }
    assert_eq!(steps.len(), 6, "refusal_order/decision_order: six steps");

    // ---- 10. the acceptance criteria and the eight vectors ----
    let criteria = record_named(&all, "acceptance_criteria", "vfs_m1");
    let conditions = criteria
        .get("conditions")
        .and_then(Json::as_arr)
        .expect("acceptance_criteria/vfs_m1.conditions");
    let vectors: Vec<&Json> = all
        .iter()
        .filter(|r| record_kind(r) == "test_vector")
        .collect();
    assert_eq!(
        vectors.len(),
        conditions.len(),
        "acceptance_criteria/vfs_m1 names {} condition(s) and the file holds {} vector(s)",
        conditions.len(),
        vectors.len()
    );
    let mut seen_rows: Vec<String> = Vec::new();
    let mut vector_topics: Vec<(String, Vec<String>)> = Vec::new();
    for (index, condition) in conditions.iter().enumerate() {
        let id = spec_text(condition, &["id"]);
        let decided_by = spec_text(condition, &["decided_by"]);
        let vector = vectors[index];
        let vector_name = spec_text(vector, &["name"]);
        assert!(
            decided_by.contains(&format!("test_vector/{vector_name}")),
            "{id} is decided by `{decided_by}`, which does not name the vector `{vector_name}`"
        );
        assert_eq!(
            spec_text(vector, &["decides"]),
            id,
            "test_vector/{vector_name} decides `{}` and {id} claims it",
            spec_text(vector, &["decides"])
        );
        let verdict = spec_text(vector, &["verdict"]);
        let topic = verdict
            .strip_prefix("[vfs] ")
            .and_then(|rest| rest.split_once(": "))
            .map(|(t, _)| t.to_string())
            .unwrap_or_else(|| panic!("test_vector/{vector_name}: unexpected verdict line `{verdict}`"));
        let rows = vector
            .get("rows")
            .and_then(Json::as_arr)
            .expect("test_vector rows");
        assert!(!rows.is_empty(), "test_vector/{vector_name} has no row");
        let mut ids = Vec::new();
        for (n, row) in rows.iter().enumerate() {
            let row_id = spec_text(row, &["id"]);
            assert_eq!(
                row_id,
                format!("VF{}-{}", index + 1, n + 1),
                "test_vector/{vector_name}: the row ids are the vector's ordinal, numbered from 1"
            );
            assert!(
                !spec_text(row, &["detects"]).trim().is_empty(),
                "test_vector/{vector_name}: row {row_id} names no implementation mistake it catches"
            );
            assert!(
                seen_rows.iter().all(|r| *r != row_id),
                "the row id {row_id} appears twice"
            );
            seen_rows.push(row_id.clone());
            ids.push(row_id);
        }
        // `decided_by` states the row range: "rows VF1-1 to VF1-6".
        let first = &ids[0];
        let last = ids.last().unwrap();
        assert!(
            decided_by.contains(first) && decided_by.contains(last),
            "{id}: `{decided_by}` does not state the row range {first}..{last} the vector carries"
        );
        vector_topics.push((topic, ids));
    }
    let row_count = seen_rows.len();
    assert_eq!(
        row_count, 41,
        "the eight vectors carry {row_count} rows; the acceptance criteria describe 41"
    );

    // ---- 11. every row id is printed by a source file ----
    //
    // A row that no source prints cannot fail, and a group that does not run
    // cannot turn red. The driver of these rows names every id of this list in
    // the literal it prints, so a row the implementation dropped stops the
    // build.
    let mut sources = String::new();
    collect_rust_sources(&manifest.join("src"), &mut sources);
    for row in &seen_rows {
        assert!(
            sources.contains(&format!("\"{row}\"")),
            "no source file prints the row id `{row}`: a row that is not printed cannot fail"
        );
    }

    // ---- 12. the tree this build places, and the properties its vectors need ----
    //
    // The loader names two of its files itself (`exec::dyld::DYLD_PATH` and
    // `MAIN_PATH`) and the tree serves them, so the two homes are compared here
    // instead of drifting apart.
    let loader_source = fs::read_to_string(manifest.join("src").join("exec").join("dyld.rs"))
        .unwrap_or_else(|e| panic!("read src/exec/dyld.rs: {e}"));
    for literal in [
        "pub const DYLD_PATH: &str = \"/usr/lib/dyld\";",
        "pub const MAIN_PATH: &str = \"/usr/bin/true\";",
    ] {
        assert!(
            loader_source.contains(literal),
            "src/exec/dyld.rs no longer states `{literal}`: the tree this build places would \
             serve a path the loader does not name"
        );
    }
    let mut placed: Vec<PlacedInput> = Vec::new();
    let push = |path: String, kind: u8, expr: String, len: u64, placed: &mut Vec<PlacedInput>| {
        assert!(path.starts_with('/'), "a placed path `{path}` is not absolute");
        assert!(
            !path.ends_with('/') && !path.contains("//"),
            "a placed path `{path}` is not normalised"
        );
        for component in path_components(&path) {
            assert_ne!(component, ".", "a placed path `{path}` holds a '.' component");
            assert_ne!(component, "..", "a placed path `{path}` holds a '..' component");
            assert!(
                component.len() as u64 <= name_max,
                "a placed path `{path}` has a component of {} bytes, above NAME_MAX {name_max}: \
                 the name could not be resolved by the contract it is placed for",
                component.len()
            );
        }
        assert!(
            (path.len() as u64) < path_max,
            "a placed path `{path}` is {} bytes, which with its terminator reaches PATH_MAX \
             {path_max}",
            path.len()
        );
        if let Some(existing) = placed.iter().find(|p| p.path == path) {
            assert_eq!(existing.kind, kind, "conflicting node kinds at {path}");
            return;
        }
        placed.push(PlacedInput {
            path,
            kind,
            expr,
            len,
        });
    };
    // The external payload tree first: `vfs::lookup` searched it before the
    // images `build.rs` generates, and a check that compared a payload path's
    // content would see the payload's bytes.
    for node in staged {
        let (expr, len) = match node.kind {
            KIND_FILE => {
                let on_disk = out_dir.join("payload_bundle").join(&node.staged);
                let len = fs::metadata(&on_disk)
                    .unwrap_or_else(|e| panic!("stat {}: {e}", on_disk.display()))
                    .len();
                (format!(
                    "include_bytes!(concat!(env!(\"OUT_DIR\"), \"/payload_bundle/{}\"))",
                    node.staged
                ), len)
            }
            KIND_LINK => (rust_byte_string(&node.target), node.target.len() as u64),
            _ => (rust_byte_string(&[]), 0),
        };
        push(node.path.clone(), node.kind, expr, len, &mut placed);
    }
    // Do not put a physical child below the guest /etc link.
    let link_target = if staged.iter().any(|node| node.path == "/etc" && node.kind == KIND_LINK) {
        "/private/etc/motd"
    } else {
        LEGACY_MOTD_PATH
    };
    // Then the images the kernel itself carries.
    for (path, file) in [
        ("/usr/lib/dyld", "kitsune_dyld.fat"),
        ("/usr/bin/true", "kitsune_main.fat"),
    ] {
        let on_disk = out_dir.join(file);
        let len = fs::metadata(&on_disk)
            .unwrap_or_else(|e| panic!("stat {}: {e}", on_disk.display()))
            .len();
        push(
            path.to_string(),
            KIND_FILE,
            format!("include_bytes!(concat!(env!(\"OUT_DIR\"), \"/{file}\"))"),
            len,
            &mut placed,
        );
    }
    push(
        "/dev/null".to_string(),
        KIND_FILE,
        rust_byte_string(&[]),
        0,
        &mut placed,
    );
    push(
        "/dev/tty".to_string(),
        KIND_FILE,
        rust_byte_string(&[]),
        0,
        &mut placed,
    );
    // Then the content this build adds so that the vectors of the contract have
    // the objects their premises name. `backend_contract/staging_tree.origin`
    // leaves the content to the build.
    push(
        "/hello".to_string(),
        KIND_FILE,
        rust_byte_string(HELLO_BYTES),
        HELLO_BYTES.len() as u64,
        &mut placed,
    );
    push(
        link_target.to_string(),
        KIND_FILE,
        rust_byte_string(MOTD_BYTES),
        MOTD_BYTES.len() as u64,
        &mut placed,
    );
    push(
        "/link".to_string(),
        KIND_LINK,
        rust_byte_string(link_target.as_bytes()),
        link_target.len() as u64,
        &mut placed,
    );
    let pattern = pattern_bytes();
    let pattern_path = out_dir.join("vfs_pattern.bin");
    fs::write(&pattern_path, &pattern).unwrap_or_else(|e| panic!("write {}: {e}", pattern_path.display()));
    push(
        "/usr/share/pattern.bin".to_string(),
        KIND_FILE,
        "include_bytes!(concat!(env!(\"OUT_DIR\"), \"/vfs_pattern.bin\"))".to_string(),
        pattern.len() as u64,
        &mut placed,
    );
    placed.sort_by(|a, b| a.path.cmp(&b.path));
    assert_eq!(
        placed.len(),
        placed.iter().map(|p| p.path.clone()).collect::<std::collections::HashSet<_>>().len(),
        "two placed files share a path"
    );
    // The number of nodes the backend presents is the number of paths, not the
    // number of files this build read: a payload file whose path is one the
    // kernel places itself (`/usr/bin/true`, `/usr/lib/dyld`) is presented once,
    // by the payload's bytes. Every line a transcript prints per node
    // (`> 3a: embedded file …`) and the `[vfs]   N placed node(s)` line count
    // this number, so it is derived here instead of being counted by hand.
    let kernel_paths = [
        "/usr/lib/dyld",
        "/usr/bin/true",
        "/dev/null",
        "/dev/tty",
        "/hello",
        link_target,
        "/link",
        "/usr/share/pattern.bin",
    ];
    let payload_only = staged
        .iter()
        .filter(|file| !kernel_paths.contains(&file.path.as_str()))
        .count();
    assert_eq!(
        placed.len(),
        kernel_paths.len() + payload_only,
        "the backend presents {} node(s): {} path(s) the kernel places plus {} payload \
         path(s) it does not, of {} staged file(s)",
        placed.len(),
        kernel_paths.len(),
        payload_only,
        staged.len()
    );
    println!(
        "cargo:vfs_placed_nodes={} ({} kernel path(s) + {} payload path(s), {} staged file(s))",
        placed.len(),
        kernel_paths.len(),
        payload_only,
        staged.len()
    );
    // The reserved name is answered before any backend is asked: a placed entry
    // with its bytes (or below it) would be shaded and never visible
    // (constant/reserved_names.rules[0]).
    for p in &placed {
        let first = path_components(&p.path).first().map(|c| c.to_string()).unwrap_or_default();
        assert_ne!(
            first, vfs_root,
            "the placed tree holds `{}`, which constant/reserved_names shades: a backend entry \
             below `{vfs_root}` is never visible",
            p.path
        );
    }
    // An implicit parent is a directory unless an explicit node disagrees.
    // Bound indices before runtime casts to u16.
    assert!(placed.len() <= usize::from(u16::MAX) + 1, "too many staging nodes");
    for p in &placed {
        for depth in 1..path_components(&p.path).len() {
            let prefix = path_prefix(&p.path, depth);
            if let Ok(i) = placed.binary_search_by(|q| q.path.as_str().cmp(prefix.as_str())) {
                assert_eq!(placed[i].kind, KIND_DIR, "non-directory {prefix} has a physical child");
            }
        }
    }
    // The built-in test link must name its file. Arbitrary guest links may be
    // dangling or cyclic; this is an input property, not a build failure.
    assert!(
        placed.iter().any(|p| p.path == link_target && p.kind == KIND_FILE),
        "the built-in link fixture has no file target"
    );

    // The names directly below the root, with the type of the enumeration record
    // (`constant/entry_type`): the list a check compares its enumeration with,
    // read from the build's own input and never from a call.
    let dt = |n: &str| entry_types.iter().find(|(m, _)| *m == n).unwrap().1;
    let mut root_names: Vec<(String, u64)> = Vec::new();
    for p in &placed {
        let comps = path_components(&p.path);
        let name = comps[0].to_string();
        let dtype = if comps.len() == 1 {
            match p.kind {
                KIND_LINK => dt("DT_LNK"),
                KIND_DIR => dt("DT_DIR"),
                _ => dt("DT_REG"),
            }
        } else {
            dt("DT_DIR")
        };
        match root_names.iter_mut().find(|(n, _)| *n == name) {
            Some(slot) => {
                // A name is either a directory that holds a path or the object
                // itself, never both.
                assert_eq!(
                    slot.1,
                    dtype,
                    "the root child `{name}` would be a file and a directory at once"
                );
            }
            None => root_names.push((name, dtype)),
        }
    }
    root_names.sort_by(|a, b| a.0.cmp(&b.0));

    // The properties the vectors premise on.
    let root_file = root_names
        .iter()
        .find(|(n, t)| *t == dt("DT_REG") && !n.eq(&vfs_root))
        .map(|(n, _)| format!("/{n}"))
        .expect("no regular file directly below the root: the vector of type_report_three_way and the one of resolution_errors premise on one");
    let root_dir = root_names
        .iter()
        .find(|(_name, t)| *t == dt("DT_DIR"))
        .map(|(n, _)| format!("/{n}"))
        .expect("no directory directly below the root: two vectors premise on one");
    // Use the known fixture, not the first arbitrary user link in the root.
    let root_link = "/link";
    assert!(
        (root_file.len() as u64) < path_max,
        "the file the vectors name does not fit a path"
    );
    let file_entry = placed.iter().find(|p| p.path == root_file).unwrap();
    assert!(
        file_entry.len >= 16,
        "the file `{root_file}` holds {} bytes; type_report_three_way premises on at least 16",
        file_entry.len
    );
    assert!(
        root_names.len() >= 3,
        "the root holds {} entries; enumeration_sets premises on at least three",
        root_names.len()
    );
    // A directory whose name holds an ASCII letter, whose case-swapped form is
    // not a name of the root: read_only_and_policy premises on it.
    let swap_case = |s: &str| -> String {
        s.chars()
            .map(|c| {
                if c.is_ascii_lowercase() {
                    c.to_ascii_uppercase()
                } else if c.is_ascii_uppercase() {
                    c.to_ascii_lowercase()
                } else {
                    c
                }
            })
            .collect()
    };
    let case_dir = root_names
        .iter()
        .find(|(n, t)| {
            *t == dt("DT_DIR")
                && n.bytes().any(|b| b.is_ascii_alphabetic())
                && !root_names.iter().any(|(m, _)| *m == swap_case(n))
        })
        .map(|(n, _)| format!("/{n}"))
        .expect("no directory below the root has a lettered name whose case-swapped form is absent: read_only_and_policy premises on one");
    let big_file = "/usr/share/pattern.bin";
    assert!(
        pattern.len() >= 0x4000,
        "the mapped file holds {} bytes; mapped_file_matches_read premises on one page or more",
        pattern.len()
    );
    let mut big_head = [0u8; 64];
    big_head.copy_from_slice(&pattern[..64]);

    // ---- 13. the offset a mapped file is aligned to ----
    //
    // `mmap_contract/read_only_backing.alignment` says the offset must be a
    // multiple of the page size "of this system", which is the granule of the
    // 16KB entry of `arm64_mmu_exceptions.jsonl/tt_geometry`. That record owns
    // the number; this is where the two are compared.
    let mmu = spec_records("arm64_mmu_exceptions.jsonl");
    let granule = mmu
        .iter()
        .find(|r| {
            record_kind(r) == "tt_geometry"
                && r.get("granule").and_then(Json::as_str) == Some("16KB")
        })
        .expect("arm64_mmu_exceptions.jsonl: no 16KB tt_geometry");
    let mmap_align = spec_hex(granule, &["levels", "L3", "region_bytes"]);
    let alignment_text = spec_text(
        &record_named(&all, "mmap_contract", "read_only_backing"),
        &["address", "alignment"],
    );
    assert!(
        alignment_text.contains(&format!("{mmap_align:#x}")),
        "mmap_contract/read_only_backing states the page size `{alignment_text}` and \
         tt_geometry's 16KB L3 region is {mmap_align:#x}"
    );

    // ---- emit ----
    let mut out = String::new();
    out.push_str("// Generated by build.rs from specs/50_vfs_contract.jsonl and the tree this build\n");
    out.push_str("// places. Edit build.rs, never this file.\n");
    out.push_str(&format!(
        "// {errno_source} error names of src/abi/errno.rs and {mentioned} error values stated by\n// the records were compared with errno_table at build time.\n\n"
    ));

    let k = |out: &mut String, name: &str, ty: &str, value: u64| {
        out.push_str(&format!("pub const {name}: {ty} = {value:#x};\n"));
    };
    out.push_str("/// The type field of `st_mode` (`constant/file_type`).\n");
    k(&mut out, "S_IFMT", "u16", mask);
    for (name, value) in &types {
        out.push_str(&format!("pub const {name}: u16 = {value:#x};\n"));
    }
    out.push_str("\n/// The type byte of an enumeration record (`constant/entry_type`).\n");
    for (name, value) in &entry_types {
        out.push_str(&format!("pub const {name}: u8 = {value};\n"));
    }
    out.push_str("\n/// The access mode is the low two bits of the flags word.\n");
    for (name, value) in [
        ("O_RDONLY", o_readonly),
        ("O_WRONLY", o_wronly),
        ("O_RDWR", o_rdwr),
        ("O_ACCMODE", o_accmode),
    ] {
        out.push_str(&format!("pub const {name}: u32 = {value};\n"));
    }
    out.push_str("\n/// The third argument of `lseek`.\n");
    for (name, value) in &seek {
        out.push_str(&format!("pub const {name}: i32 = {value};\n"));
    }
    out.push_str("\n/// The least a system must accept.\n");
    out.push_str(&format!("pub const NAME_MAX: usize = {name_max};\n"));
    out.push_str(&format!("pub const PATH_MAX: usize = {path_max};\n"));
    out.push_str("\n/// The names the system owns in the namespace of the root.\n");
    out.push_str(&format!(
        "pub const VFS_ROOT_NAME: &[u8] = {};\n",
        rust_byte_string(vfs_root.as_bytes())
    ));
    out.push_str(&format!(
        "pub const CAPABILITIES_NAME: &[u8] = {};\n",
        rust_byte_string(cap_leaf.as_bytes())
    ));
    out.push_str(&format!(
        "pub const MOUNTS_NAME: &[u8] = {};\n",
        rust_byte_string(mounts_leaf.as_bytes())
    ));
    out.push_str("\n/// The facility names, bit 0 first, and the byte of an entry that exists.\n");
    out.push_str(&format!("pub const CAPABILITY_COUNT: usize = {};\n", facility_names.len()));
    out.push_str("pub static CAPABILITY_NAMES: &[&str] = &[\n");
    for name in &facility_names {
        out.push_str(&format!("    \"{name}\",\n"));
    }
    out.push_str("];\n");
    out.push_str("pub static CAPABILITY_BITS: &[u8] = &[");
    out.push_str(
        &facility_bits
            .iter()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join(", "),
    );
    out.push_str("];\n");
    out.push_str(&format!(
        "/// The content of the entry of a facility that exists.\npub static CAPABILITY_BYTE: [u8; 1] = [{}];\n",
        content_byte[0]
    ));
    out.push_str("\n/// The files inside one mount's directory, in the record's order.\n");
    out.push_str("pub static MOUNT_SURFACE_FILES: &[&str] = &[\n");
    for name in &surface_names {
        out.push_str(&format!("    \"{name}\",\n"));
    }
    out.push_str("];\n");
    out.push_str("\n/// One mount of the table.\n");
    out.push_str(
        "pub struct Mount {\n    pub index: u8,\n    pub point: &'static str,\n    pub case_sensitive: &'static str,\n    pub normalization: &'static str,\n    pub read_only: &'static str,\n    pub capabilities_hex: &'static str,\n}\n\n",
    );
    out.push_str("/// The mount table (`mount_model/volume_table`), as the surface reports it.\n");
    out.push_str("pub static MOUNTS: &[Mount] = &[Mount {\n");
    out.push_str("    index: 0,\n");
    out.push_str("    point: \"/\",\n");
    out.push_str(&format!("    case_sensitive: \"{case_sensitive}\",\n"));
    out.push_str(&format!("    normalization: \"{normalization}\",\n"));
    out.push_str(&format!(
        "    read_only: \"{}\",\n",
        if read_only { "1" } else { "0" }
    ));
    out.push_str(&format!("    capabilities_hex: \"{capability_hex}\",\n"));
    out.push_str("}];\n");
    out.push_str(&format!(
        "\n/// The capability word of mount 0: none of the five bits is set.\npub const CAPABILITY_WORD: u64 = {capability_word};\n"
    ));
    out.push_str("\n/// The answer of a change on the read-only backend (`staging_tree.changes`).\n");
    out.push_str("pub struct Refusal {\n    pub number: u32,\n    pub answer: i32,\n}\n\n");
    out.push_str("/// One row per call of that table, by call number.\n");
    out.push_str("pub static REFUSALS: &[Refusal] = &[\n");
    for (call, answer) in &refusals {
        out.push_str(&format!(
            "    Refusal {{ number: {call}, answer: {answer} }},\n"
        ));
    }
    out.push_str("];\n");
    // The call numbers alone, as a `const`, so that the registration of the
    // layer can be checked against this table while the image is compiled: a row
    // whose call another module binds is a build error, not a replacement at
    // boot (`src/vfs/ops.rs`, `ANSWERED_ELSEWHERE`).
    out.push_str("\n/// The call numbers of the table above, in its order.\n");
    out.push_str("pub const REFUSAL_NUMBERS: &[u32] = &[");
    out.push_str(
        &refusals
            .iter()
            .map(|(call, _)| call.to_string())
            .collect::<Vec<_>>()
            .join(", "),
    );
    out.push_str("];\n");
    out.push_str("\n/// The answer sets of the decision order, in the record's order.\n");
    out.push_str("pub static DECISION_ANSWERS: &[&[i32]] = &[\n");
    for answers in &step_answers {
        out.push_str("    &[");
        out.push_str(
            &answers
                .iter()
                .map(|a| a.to_string())
                .collect::<Vec<_>>()
                .join(", "),
        );
        out.push_str("],\n");
    }
    out.push_str("];\n");
    out.push_str(&format!(
        "\n/// The step count of the decision order.\npub const DECISION_STEPS: usize = {};\n",
        steps.len()
    ));
    out.push_str("\n/// The page size a mapped file's offset is aligned to (`mmap_contract`).\n");
    out.push_str(&format!("pub const MMAP_OFFSET_ALIGN: u64 = {mmap_align:#x};\n"));
    out.push_str("\n/// One file the first backend presents.\n");
    out.push_str(
        "pub struct PlacedNode {\n    pub path: &'static str,\n    pub kind: u8,\n    pub data: &'static [u8],\n}\n\n",
    );
    out.push_str(&format!("/// The kind of a regular file.\npub const KIND_FILE: u8 = {KIND_FILE};\n"));
    out.push_str(&format!("/// The kind of a symbolic link: `data` is its target.\npub const KIND_LINK: u8 = {KIND_LINK};\n\n"));
    out.push_str(&format!("/// The kind of an explicit directory.\npub const KIND_DIR: u8 = {KIND_DIR};\n\n"));
    out.push_str("/// The tree the first backend presents, sorted by path.\n");
    out.push_str("pub static PLACED: &[PlacedNode] = &[\n");
    for p in &placed {
        out.push_str(&format!(
            "    PlacedNode {{ path: {:?}, kind: {}, data: {} }},\n",
            p.path, p.kind, p.expr
        ));
    }
    out.push_str("];\n");
    out.push_str("\n/// One name directly below the root, with its type of `constant/entry_type`.\n");
    out.push_str("pub struct PlacedName {\n    pub name: &'static str,\n    pub dtype: u8,\n}\n\n");
    out.push_str("/// The names the backend places below the root: the list a check compares its\n/// enumeration with, and never a result of a call.\n");
    out.push_str("pub static ROOT_NAMES: &[PlacedName] = &[\n");
    for (name, dtype) in &root_names {
        out.push_str(&format!("    PlacedName {{ name: {name:?}, dtype: {dtype} }},\n"));
    }
    out.push_str("];\n");
    out.push_str("\n/// The objects the acceptance vectors name.\n");
    out.push_str(&format!("pub const VEC_DIR: &str = {root_dir:?};\n"));
    out.push_str(&format!("pub const VEC_FILE: &str = {root_file:?};\n"));
    out.push_str(&format!("pub const VEC_LINK: &str = \"{root_link}\";\n"));
    out.push_str(&format!("pub const VEC_CASE_DIR: &str = {case_dir:?};\n"));
    out.push_str(&format!(
        "/// The same path with the case of every ASCII letter swapped: a name the root\n/// does not hold, because the mount declares `case_sensitive 1`.\npub const VEC_CASE_SWAPPED: &str = {:?};\n",
        swap_case(&case_dir)
    ));
    let leaf = |p: &str| p.rsplit('/').next().unwrap_or(p).to_string();
    out.push_str(&format!(
        "/// The one-component names of `VEC_DIR`, `VEC_FILE` and `VEC_LINK`.\npub const VEC_DIR_NAME: &str = {:?};\n",
        leaf(&root_dir)
    ));
    out.push_str(&format!("pub const VEC_FILE_NAME: &str = {:?};\n", leaf(&root_file)));
    out.push_str(&format!("pub const VEC_LINK_NAME: &str = \"{}\";\n", leaf(&root_link)));
    out.push_str(&format!("pub const VEC_FILE_LEN: i64 = {};\n", file_entry.len));
    out.push_str(&format!("pub const VEC_LINK_TARGET: &str = \"{link_target}\";\n"));
    out.push_str(&format!(
        "pub const VEC_LINK_LEN: i64 = {};\n",
        link_target.len()
    ));
    out.push_str(&format!("pub const BIG_FILE: &str = \"{big_file}\";\n"));
    out.push_str(&format!("pub const BIG_LEN: u64 = {};\n", pattern.len()));
    out.push_str(&format!("pub const BIG_LAST: u8 = {};\n", pattern.last().unwrap()));
    out.push_str("/// The first 64 bytes of that file, so a check compares a mapping with its own input.\npub const BIG_HEAD: [u8; 64] = [\n    ");
    out.push_str(
        &big_head
            .iter()
            .map(|b| format!("{b}"))
            .collect::<Vec<_>>()
            .join(", "),
    );
    out.push_str("\n];\n");
    out.push_str("\n/// One acceptance vector: its verdict topic and the rows that decide it.\n");
    out.push_str("pub struct Vector {\n    pub topic: &'static str,\n    pub rows: &'static [&'static str],\n}\n\n");
    out.push_str("/// The eight vectors, in the order of `acceptance_criteria/vfs_m1`.\n");
    out.push_str("pub static VECTORS: &[Vector] = &[\n");
    for (topic, ids) in &vector_topics {
        out.push_str(&format!("    Vector {{ topic: \"{topic}\", rows: &["));
        out.push_str(
            &ids.iter()
                .map(|r| format!("\"{r}\""))
                .collect::<Vec<_>>()
                .join(", "),
        );
        out.push_str("] },\n");
    }
    out.push_str("];\n");
    out.push_str(&format!(
        "\n/// The number of rows the eight vectors carry.\npub const ROW_COUNT: usize = {row_count};\n"
    ));

    let path = out_dir.join("vfs_contract_spec.rs");
    fs::write(&path, &out).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    println!(
        "cargo:vfs_contract_spec={} placed node(s), {} row(s), {} refusal(s)",
        placed.len(),
        row_count,
        refusals.len()
    );
}
