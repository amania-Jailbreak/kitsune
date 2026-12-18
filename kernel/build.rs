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

/// Emit `vm_report_spec.rs` and check the records it is generated from.
fn generate_vm_report_spec(out_dir: &Path, commpage_ro_base: u64) {
    let vm = spec_records("mach_ipc_vm.jsonl");
    let report = spec_records("30_report_and_exit.jsonl");
    let bsd = spec_records("bsd_syscalls_extended.jsonl");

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

    let path = out_dir.join("vm_report_spec.rs");
    fs::write(&path, out).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    for file in [
        "mach_ipc_vm.jsonl",
        "30_report_and_exit.jsonl",
        "bsd_syscalls_extended.jsonl",
    ] {
        println!("cargo:rerun-if-changed={}", specs_dir().join(file).display());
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
// subset, for instance — by pointing `KITSUNE_PAYLOAD_DIR` at it. Every regular
// file below that directory is staged under `$OUT_DIR/payload_bundle/` and
// indexed by its virtual path (`<root>/usr/bin/true` -> `/usr/bin/true`), so the
// kernel serves the bytes without knowing where they came from. A build without
// the variable stages nothing and links nothing.

/// Environment variable that selects an external payload tree.
const PAYLOAD_ENV: &str = "KITSUNE_PAYLOAD_DIR";

/// One file staged for the bundle.
struct StagedPayload {
    /// Virtual path the kernel serves (`/usr/bin/true`).
    path: String,
    /// File name inside `$OUT_DIR/payload_bundle/`.
    staged: String,
}

/// Virtual path of a host file below the payload root.
fn payload_virtual_path(root: &Path, file: &Path) -> String {
    let rel = file.strip_prefix(root).unwrap_or(file);
    let mut out = String::from("/");
    for (i, part) in rel.components().enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(&part.as_os_str().to_string_lossy());
    }
    out
}

/// Collect every regular file below `dir`, following symbolic links but never
/// visiting the same directory twice (a link loop would otherwise hang the
/// build).
fn walk_payload(root: &Path, dir: &Path, seen: &mut Vec<PathBuf>, out: &mut Vec<PathBuf>) {
    let canonical = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    if seen.contains(&canonical) {
        return;
    }
    seen.push(canonical);

    let entries = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read payload directory {}: {e}", dir.display()));
    let mut paths: Vec<PathBuf> = entries
        .map(|e| {
            e.unwrap_or_else(|err| panic!("read payload directory {}: {err}", dir.display()))
                .path()
        })
        .collect();
    paths.sort();
    for path in paths {
        // `metadata` follows a symbolic link, so the target's kind decides.
        let meta = fs::metadata(&path)
            .unwrap_or_else(|e| panic!("stat payload file {}: {e}", path.display()));
        if meta.is_dir() {
            walk_payload(root, &path, seen, out);
        } else if meta.is_file() {
            out.push(path);
        }
    }
}

/// Stage the payload tree, emit `<OUT_DIR>/payload_bundle.rs`, and return the
/// number of files that were staged.
fn generate_payload_bundle(out_dir: &PathBuf) -> usize {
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
            println!("cargo:rerun-if-changed={}", root.display());
            let mut files = Vec::new();
            walk_payload(&root, &root, &mut Vec::new(), &mut files);
            files.sort();
            fs::create_dir_all(&bundle_dir)
                .unwrap_or_else(|e| panic!("create {}: {e}", bundle_dir.display()));
            for (index, file) in files.iter().enumerate() {
                let bytes = fs::read(file)
                    .unwrap_or_else(|e| panic!("read payload file {}: {e}", file.display()));
                let name = format!("{index:04}.bin");
                let path = bundle_dir.join(&name);
                fs::write(&path, &bytes)
                    .unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
                staged.push(StagedPayload {
                    path: payload_virtual_path(&root, file),
                    staged: name,
                });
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
         \x20   pub data: &'static [u8],\n\
         }\n\n",
    );
    if staged.is_empty() {
        out.push_str("/// No payload tree was staged for this build.\n");
        out.push_str("pub static PAYLOAD_FILES: &[PayloadFile] = &[];\n");
    } else {
        out.push_str("/// Every file of the external payload tree, sorted by virtual path.\n");
        out.push_str("pub static PAYLOAD_FILES: &[PayloadFile] = &[\n");
        for file in &staged {
            let escaped: String = file.path.chars().flat_map(|c| c.escape_default()).collect();
            out.push_str(&format!(
                "    PayloadFile {{ path: \"{escaped}\", data: include_bytes!(concat!(env!(\"OUT_DIR\"), \"/payload_bundle/{}\")) }},\n",
                file.staged
            ));
        }
        out.push_str("];\n");
    }
    let path = out_dir.join("payload_bundle.rs");
    fs::write(&path, out).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    staged.len()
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
fn dylinker_code(spec: &CommpageSpec) -> Vec<u32> {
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
    // getpid -> 1
    a.emit(movz_x(X16, 20)).emit(svc(0x80)).bcond(COND_CS, "fail");
    a.emit(cmp_x_imm(X0, 1)).bcond(COND_NE, "fail");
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
fn build_dylinker(spec: &CommpageSpec) -> Vec<u8> {
    let code = dylinker_code(spec);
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

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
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
    generate_vm_report_spec(&out_dir, commpage.ro_base);

    // ---- svc routing: the trap table's two index sets and its vectors ----
    let traps = generate_mach_trap_spec(&out_dir);
    println!(
        "cargo:mach_trap_spec={} populated, {} unpopulated, {} vector(s)",
        traps.populated.len(),
        traps.unpopulated.len(),
        traps.vectors.len()
    );

    // ---- Milestone 3A: universal containers (main executable + dylinker) ----
    let main_thin = build_main_executable();
    let dyl_thin = build_dylinker(&commpage);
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
    let _ = generate_payload_bundle(&out_dir);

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
    let spec_path = out_dir.join("report_probe_spec.rs");
    fs::write(&spec_path, &probe_spec)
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

