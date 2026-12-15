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
use std::path::PathBuf;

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

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let path = out_dir.join("test_prog.bin");

    let image = build_image();
    verify_image(&image);
    fs::write(&path, &image).expect("write test_prog.bin");

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:test_prog={}", path.display());
}
