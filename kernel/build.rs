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

/// The commpage layout the specification describes.
struct CommpageSpec {
    base: u64,
    size: u64,
    /// `(OFF_<NAME>, offset)` for every `commpage_field` record.
    fields: Vec<(String, u64)>,
}

impl CommpageSpec {
    fn offset(&self, name: &str) -> Option<u64> {
        self.fields
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, o)| *o)
    }
}

fn read_commpage_spec() -> CommpageSpec {
    let path = specs_dir().join("dyld_runtime_abi.jsonl");
    let text =
        fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut base = None;
    let mut size = None;
    let mut fields = Vec::new();
    for line in text.lines() {
        if line.contains("\"kind\": \"commpage\"") && line.contains("\"commpage_base\"") {
            base = spec_str(line, "base_address").and_then(hex_prefix);
            size = spec_str(line, "page_size").and_then(hex_prefix);
        } else if line.contains("\"kind\": \"commpage_field\"") {
            let name = spec_str(line, "name").expect("commpage_field without a name");
            let off = spec_str(line, "offset_from_base")
                .and_then(hex_prefix)
                .unwrap_or_else(|| panic!("{name}: no offset_from_base"));
            let short = name
                .strip_prefix("_COMM_PAGE_")
                .unwrap_or_else(|| panic!("{name}: unexpected field prefix"));
            fields.push((format!("OFF_{short}"), off));
        }
    }
    CommpageSpec {
        base: base.expect("dyld_runtime_abi.jsonl: commpage_base record missing"),
        size: size.expect("dyld_runtime_abi.jsonl: commpage_base page_size missing"),
        fields,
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
const COND_NE: u32 = 1;
const COND_CS: u32 = 2;
const COND_CC: u32 = 3;
const COND_LO: u32 = 3;
const COND_MI: u32 = 4;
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
    const OBS_PROBE_POST: u16 = 0x48;

    let off = |name: &str| -> u16 {
        spec.offset(name)
            .unwrap_or_else(|| panic!("commpage field {name} missing from the spec")) as u16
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
    a.emit(movn_x(X16, 27)).emit(svc(0xffe4)).cbz(X0, "fail");
    // ---- undefined Mach trap (-60) reports KERN_INVALID_ARGUMENT (4) ----
    a.emit(movn_x(X16, 59))
        .emit(svc(0xffc4))
        .emit(cmp_x_imm(X0, 4))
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
    a.emit(sub_x_imm(SP, SP, 16))
        .emit(str_x(31, SP, 0)) // *address = 0 => kernel picks
        .emit(movz_x(X0, 0))
        .emit(add_x_imm(X1, SP, 0))
        .emit(movz_x(X2, 0x1000))
        .emit(movz_x(X3, 3)) // PROT_READ | PROT_WRITE
        .emit(movz_x(X4, 0))
        .emit(movz_x(X5, 0))
        .emit(movn_x(X16, 14)) // svc -15
        .emit(svc(0xfff1))
        .emit(cmp_x_imm(X0, 0))
        .bcond(COND_NE, "fail");
    a.emit(ldr_x(X10, SP, 0))
        .cbz(X10, "fail")
        .emit(movz_x(X0, 0))
        .emit(mov_x(X1, X10))
        .emit(movz_x(X2, 0x1000))
        .emit(movn_x(X16, 11)) // svc -12
        .emit(svc(0xfff4))
        .emit(cmp_x_imm(X0, 0))
        .bcond(COND_NE, "fail")
        .emit(add_x_imm(SP, SP, 16));
    // mach -31 (mach_msg_trap) with no message -> KERN_INVALID_ARGUMENT
    a.emit(movz_x(X0, 0))
        .emit(movz_x(X1, 0))
        .emit(movz_x(X2, 0))
        .emit(movz_x(X3, 0))
        .emit(movn_x(X16, 30)) // svc -31
        .emit(svc(0xffe1))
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

/// The four constants the `0x800` block loads into `x9`..`x12`: distinct in
/// every halfword above the two low ones, so a register restored from the wrong
/// frame slot cannot be mistaken for a correct one.
const UD_SAVED_X9: u64 = 0x0f00_0000_0000_0009;
const UD_SAVED_X10: u64 = 0x0f00_0000_0000_0010;
const UD_SAVED_X11: u64 = 0x0f00_0000_0000_0011;
const UD_SAVED_X12: u64 = 0x0f00_0000_0000_0012;
/// `ADDPT x13, x9, x10`: the untagged sum, which is the whole result at
/// `cpta_policy` 0.
const UD_SAVED_SUM: u64 = UD_SAVED_X9 + UD_SAVED_X10;
/// BSD number the block issues: `getpid` (`bsd_syscalls_extended`, 0 arguments),
/// carried in `x16` with `svc #0x80` (`10_syscall_abi.jsonl`). Its answer is a
/// constant of the kernel's own handler, so the run side asks the dispatcher for
/// the value it expects rather than pinning one here.
const UD_SAVED_SYSCALL: u16 = 20;
/// Observation slots of the three stages of the block (each stage stores its
/// four registers, then the value the stage was expected to add).
const UD_SAVED_SVC: u16 = 0xa0;
const UD_SAVED_ADDPT: u16 = 0xc8;
const UD_SAVED_SYSREG: u16 = 0xf0;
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

    // ---- 0x800: x9..x12 across an exception ----
    // The entry/exit path in `src/arch/vectors.S` must hand every general
    // register back exactly as it found it. Three stages are checked, one per
    // kind of exception the kernel takes on behalf of EL0: a syscall round trip,
    // an emulated `ADDPT`, and an emulated system-register read. Each stage
    // stores `x9`..`x12` (plus the value the stage itself produced) once the
    // fault has returned, so a register clobbered by the entry stub or by the
    // epilogue shows up as a wrong slot. A fourth stage then pins the reading of
    // the `0b11111` source field of the three-source forms.
    let mut a = Asm::new(UD_ENTRY_SAVED as u64);
    a.adr(X21, UD_OBS);
    a.mov_imm(X9, UD_SAVED_X9)
        .mov_imm(X10, UD_SAVED_X10)
        .mov_imm(X11, UD_SAVED_X11)
        .mov_imm(X12, UD_SAVED_X12);
    // (a) syscall round trip: number in x16, `svc #0x80`, answer in x0.
    a.emit(movz_x(X16, UD_SAVED_SYSCALL)).emit(svc(0x80));
    let saved_stage = |a: &mut Asm, base: u16, extra: u32| {
        a.emit(str_x(X9, X21, base))
            .emit(str_x(X10, X21, base + 0x08))
            .emit(str_x(X11, X21, base + 0x10))
            .emit(str_x(X12, X21, base + 0x18))
            .emit(str_x(extra, X21, base + 0x20));
    };
    saved_stage(&mut a, UD_SAVED_SVC, X0);
    // (b) an emulated ADDPT — `addpt x13, x9, x10`.
    a.emit(0x9a0a_212d);
    saved_stage(&mut a, UD_SAVED_ADDPT, X13);
    // (c) an emulated system-register read — `mrs x9, S3_6_C15_C1_5`; the read
    // value is zero, so x9 is expected to be zero and the other three keep their
    // constants. The stage's own slot records x0, which the emulation must leave
    // alone, so the syscall answer above has to survive it too.
    a.emit(0xd53e_f1a9);
    saved_stage(&mut a, UD_SAVED_SYSREG, X0);
    // (d) the source field 0b11111 of the three-source forms is `XZR` in every
    // position, never the stack pointer (`sp_operand_rules`). The record carries
    // no test vector for that field value, so these three words pin the reading
    // derived in `exception::cpa`: with the multiplier and the addend small,
    // `X31` reads zero, and a kernel that read `SP` instead would store a value
    // built from the EL0 stack pointer here.
    a.emit(movz_x(X10, 3)).emit(movz_x(X11, 5));
    // maddpt x13, xzr, x10, x11  ->  X11 + (XZR * X10)
    a.emit(0x9b6a_2fed).emit(str_x(X13, X21, UD_SAVED_MADDPT + 0x00));
    // maddpt x13, x10, xzr, x11  ->  X11 + (X10 * XZR)
    a.emit(0x9b7f_2d4d).emit(str_x(X13, X21, UD_SAVED_MADDPT + 0x08));
    // maddpt x13, x10, x11, xzr  ->  XZR + (X10 * X11)
    a.emit(0x9b6b_7d4d).emit(str_x(X13, X21, UD_SAVED_MADDPT + 0x10));
    a.emit(movz_x(X0, 0))
        .emit(movz_x(X16, 1))
        .emit(svc(0x80))
        .emit(brk(0));
    let saved = a.finish();
    assert!(UD_ENTRY_SAVED + saved.len() * 4 <= 0x1000);
    put(&mut page, UD_ENTRY_SAVED, &words_bytes(&saved));

    page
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

/// Build-time check of the generated page and of the table it exercises: every
/// word under test is the encoding the specifications record, the negative
/// controls match no row, every word of each family matches its own row, and the
/// rows are pairwise disjoint — which is what makes "first match" the same thing
/// as "exactly one match" (`acceptance_criteria`).
fn verify_undefined_test(page: &[u8]) {
    assert_eq!(page.len(), 4096, "the EL0 test page must be one page");
    let words: Vec<u32> = page
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    let seen = |w: u32| words.iter().filter(|&&x| x == w).count();
    let rows = dispatch_rows();
    let matches = |w: u32| rows.iter().filter(|&&(m, v)| w & m == v).count();

    // The ten `FEAT_CPA` test vectors: the encodings come from `insn_encoding`,
    // and each one must be present once and match exactly one row. The runtime
    // run compares the destination register of each against `expected`.
    let cpa_words = [
        0x9a02_2020, // 1: addpt x0, x1, x2
        0x9a05_2c83, // 2: addpt x3, x4, x5, lsl #3
        0xda08_24e6, // 3: subpt x6, x7, x8, lsl #1
        0x9a0b_215f, // 4: addpt sp, x10, x11
        0x9a0d_23ec, // 5: addpt x12, sp, x13
        0x9a10_21ee, // 6: addpt x14, x15, x16
        0x9a1f_2020, // 7: addpt x0, x1, xzr
        0x9a02_2420, // 8: addpt x0, x1, x2, lsl #1
        0x9b62_0c20, // 9: maddpt x0, x1, x2, x3
        0x9b62_8c20, // 10: msubpt x0, x1, x2, x3
    ];
    for w in cpa_words {
        assert_eq!(seen(w), 1, "CPA word {w:#010x} must appear once");
        let n = matches(w);
        assert_eq!(n, 1, "CPA word {w:#010x} matched {n} rows");
    }
    // No word of the group may be wider than its own record: the two source
    // masks must leave the baseline neighbours of `encoding_disjointness` alone.
    for baseline in [
        0x9a08_014d, // adc x13, x10, x8
        0xda08_014d, // sbc x13, x10, x8
        0x9a88_014d, // csel x13, x10, x8, eq
        0x9b02_0c20, // madd x0, x1, x2, x3
        0x9b02_8c20, // msub x0, x1, x2, x3
        0x8b02_0020, // add x0, x1, x2
    ] {
        let n = matches(baseline);
        assert_eq!(n, 0, "baseline {baseline:#010x} matched {n} rows");
    }

    // The system-register group: the xzr read form, two more reads and one write.
    for w in [
        0xd53e_f1a8, // mrs x8, S3_6_C15_C1_5
        0xd53b_406b, // mrs x11, TINDEX_EL0
        0xd53e_f1bf, // mrs xzr, S3_6_C15_C1_5
        0xd53c_fac8, // mrs x8, S3_4_C15_C10_6
        0xd51e_f1a9, // msr S3_6_C15_C1_5, x9
        0xd53e_f1bd, // mrs x29, S3_6_C15_C1_5 (Rt=29 -> the saved FP)
        0xd53c_fade, // mrs x30, S3_4_C15_C10_6 (Rt=30 -> the saved LR)
    ] {
        assert_eq!(seen(w), 1, "sysreg word {w:#010x} must appear once");
        let n = matches(w);
        assert_eq!(n, 1, "sysreg word {w:#010x} matched {n} rows");
    }
    // A hint-space word is executed by the core and must match no row.
    assert_eq!(seen(0xd503_233f), 1, "PACIASP");
    assert_eq!(matches(0xd503_233f), 0);

    // The negative controls: each block holds the word the file records at
    // `base + 0x0c` (after `adr`, `movz` and `str`), and none of them matches a
    // row. `udf #0` is the zero word, so presence cannot be counted: the page is
    // zero-filled.
    for (base, label, w) in [
        (UD_ENTRY_UNDEFINED, "udf #0", 0x0000_0000u32),
        (UD_ENTRY_BIT21, "ADDPT with bit 21 set", 0x9a20_2000),
        (UD_ENTRY_SUBOP, "bits [15:13] = 0b011", 0x9a00_6000),
        (UD_ENTRY_ISAR3, "mrs x0, ID_AA64ISAR3_EL1", 0xd538_0660),
        (UD_ENTRY_TCHANGE, "tchangef x0, #2", 0xd590_0040),
    ] {
        assert_eq!(words[(base + 0x0c) / 4], w, "negative control {label}");
        assert_eq!(matches(w), 0, "negative control {label} matched a row");
    }

    // The `0x800` block keeps `x9`..`x12` alive across three exceptions. Its two
    // emulated words must each appear once and match exactly one row, and each
    // must be followed by the five stores that record the stage (`x9`..`x12`
    // plus the value the stage produced) — the stores are what turn the block
    // into a test of the entry/exit path rather than of the arithmetic.
    for w in [0x9a0a_212d, 0xd53e_f1a9] {
        assert_eq!(seen(w), 1, "0x800 word {w:#010x} must appear once");
        let n = matches(w);
        assert_eq!(n, 1, "0x800 word {w:#010x} matched {n} rows");
    }
    // The four constants and the two derived values the runtime compares
    // against: distinct from each other and from the sum, so a register restored
    // from the wrong frame slot can never read as a correct observation.
    let constants = [UD_SAVED_X9, UD_SAVED_X10, UD_SAVED_X11, UD_SAVED_X12];
    for i in 0..constants.len() {
        for j in (i + 1)..constants.len() {
            assert_ne!(constants[i], constants[j], "0x800 constants must differ");
        }
        assert_ne!(constants[i], UD_SAVED_SUM, "a constant equals the addpt sum");
    }
    assert_eq!(UD_SAVED_SUM, 0x1e00_0000_0000_0019, "the addpt sum");
    let block = {
        // The page is zero-filled past the block, and the block itself ends in
        // `brk #0` (never the zero word), so trailing zeros delimit it.
        let mut end = words.len();
        while end > UD_ENTRY_SAVED / 4 && words[end - 1] == 0 {
            end -= 1;
        }
        &words[UD_ENTRY_SAVED / 4..end]
    };
    let at = |w: u32| -> usize {
        block
            .iter()
            .position(|&x| x == w)
            .unwrap_or_else(|| panic!("0x800 block lost the word {w:#010x}"))
    };
    let stage = |word: u32, base: u16, regs: [u32; 5]| {
        let start = at(word);
        for (i, reg) in regs.iter().enumerate() {
            assert_eq!(
                block[start + 1 + i],
                str_x(*reg, 21, base + (i as u16) * 8),
                "0x800 stage {word:#010x} does not record register {reg}"
            );
        }
    };
    // `addpt x13, x9, x10`: Rm = 10, Rn = 9, Rd = 13, imm3 = 0.
    assert_eq!(0x9a0a_212d & 0xffe0_e000, CPA_RULES[0].1, "the ADDPT word");
    stage(0x9a0a_212d, UD_SAVED_ADDPT, [9, 10, 11, 12, 13]);
    // `mrs x9, S3_6_C15_C1_5`: a read whose destination is x9 itself.
    stage(0xd53e_f1a9, UD_SAVED_SYSREG, [9, 10, 11, 12, 0]);
    // Stage (d): each of the three `MADDPT` words puts `0b11111` in exactly one
    // source position (Rn, Rm, Ra), and each must be followed by the store of
    // `x13` that records its result.
    let maddpt_words = [0x9b6a_2fedu32, 0x9b7f_2d4du32, 0x9b6b_7d4du32];
    for (i, (word, shift)) in maddpt_words.iter().zip([5u32, 16, 10]).enumerate() {
        assert_eq!(seen(*word), 1, "0x800 word {word:#010x} must appear once");
        let n = matches(*word);
        assert_eq!(n, 1, "0x800 word {word:#010x} matched {n} rows");
        assert_eq!((word >> shift) & 0x1f, 31, "{word:#010x} must name 0b11111");
        let store = at(*word) + 1;
        assert_eq!(
            block[store],
            str_x(13, 21, UD_SAVED_MADDPT + (i as u16) * 8),
            "the store after {word:#010x}"
        );
    }
    // The results the run side expects: `X11 + XZR * X10`, `X11 + X10 * XZR`
    // and `XZR + X10 * X11` with the 3 and 5 the block loads into x10/x11.
    assert_eq!(UD_SAVED_MADDPT_VALUES, [5, 5, 15]);

    // The block must still end in `exit(0)`: `movz x0, #0`, `movz x16, #1`,
    // `svc #0x80`, `brk #0`.
    let tail = &block[block.len() - 4..];
    assert_eq!(
        tail,
        [movz_x(0, 0), movz_x(16, 1), svc(0x80), brk(0)],
        "the 0x800 block does not end in exit(0)"
    );

    // Pairwise disjointness of every row: a word can match both only if they
    // agree on every bit their masks share, so a differing shared bit is exactly
    // what keeps two rows apart.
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

