//! Build script: emits the minimal arm64 Mach-O test program used by the EL0
//! milestone, so no external toolchain is required at runtime.
//!
//! The program (hand-assembled from encodings verified with `llvm-mc`) is:
//!
//!     adr   x1, msg          ; x1 = &msg
//!     mov   x0, #1           ; fd = stdout
//!     mov   x2, #24          ; nbyte = 24
//!     mov   x16, #4          ; BSD write (#4)
//!     svc   #0x80
//!     mov   x0, #42          ; exit status
//!     mov   x16, #1          ; BSD exit (#1)
//!     svc   #0x80
//!   loop: b loop             ; safety
//!   msg:  "Hello from Kitsune EL0!\n"
//!
//! Layout: 32B mach_header_64 + 72B LC_SEGMENT_64(__TEXT) + 24B LC_MAIN,
//! then the code at file offset 0x80 (entryoff = 0x80). __TEXT.vmaddr =
//! 0x1000_0000 (user window base). vmsize = one 4 KiB page.
//!
//! Licence: MIT OR Apache-2.0.

use std::env;
use std::fs;
use std::path::PathBuf;

fn le32(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}
fn le64(v: u64) -> [u8; 8] {
    v.to_le_bytes()
}

/// Write a 16-byte NUL-padded segment/section name.
fn name16(s: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    let b = s.as_bytes();
    let n = b.len().min(16);
    out[..n].copy_from_slice(&b[..n]);
    out
}

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let path = out_dir.join("test_prog.bin");

    // ---- instruction words (verified with llvm-mc) ----
    let code: [u32; 9] = [
        0x1000_0121, // adr   x1, msg        (PC + 0x24)
        0xd280_0020, // mov   x0, #1
        0xd280_0302, // mov   x2, #24
        0xd280_0090, // mov   x16, #4         (BSD write)
        0xd400_1001, // svc   #0x80
        0xd280_0540, // mov   x0, #42
        0xd280_0030, // mov   x16, #1         (BSD exit)
        0xd400_1001, // svc   #0x80
        0x1400_0000, // b     .              (safety loop)
    ];
    let msg = b"Hello from Kitsune EL0!\n"; // 24 bytes

    // ---- load commands ----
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
    const VM_PROT_ALL: i32 = 0x7;

    const USER_BASE: u64 = 0x1000_0000;
    let cmds_size: u32 = 72 + 24; // segment + LC_MAIN
    let code_off: u32 = 32 + cmds_size; // 0x80
    let filesize: u64 = (code_off as u64) + (code.len() * 4) as u64 + msg.len() as u64;
    let vmsize: u64 = 0x1000;

    let mut buf: Vec<u8> = Vec::new();

    // mach_header_64
    buf.extend_from_slice(&le32(MH_MAGIC_64));
    buf.extend_from_slice(&le32(CPU_TYPE_ARM64));
    buf.extend_from_slice(&le32(CPU_SUBTYPE_ARM64_ALL));
    buf.extend_from_slice(&le32(MH_EXECUTE));
    buf.extend_from_slice(&le32(2)); // ncmds
    buf.extend_from_slice(&le32(cmds_size)); // sizeofcmds
    buf.extend_from_slice(&le32(MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL | MH_PIE));
    buf.extend_from_slice(&le32(0)); // reserved

    // LC_SEGMENT_64 (__TEXT)
    buf.extend_from_slice(&le32(LC_SEGMENT_64));
    buf.extend_from_slice(&le32(72)); // cmdsize
    buf.extend_from_slice(&name16("__TEXT"));
    buf.extend_from_slice(&le64(USER_BASE)); // vmaddr
    buf.extend_from_slice(&le64(vmsize)); // vmsize
    buf.extend_from_slice(&le64(0)); // fileoff
    buf.extend_from_slice(&le64(filesize)); // filesize
    buf.extend_from_slice(&VM_PROT_ALL.to_le_bytes()); // maxprot
    // initprot = r-x (0x5): text must be readable+executable, not writable.
    buf.extend_from_slice(&0x5i32.to_le_bytes()); // initprot (r-x)
    buf.extend_from_slice(&le32(0)); // nsects
    buf.extend_from_slice(&le32(0)); // flags

    // LC_MAIN
    buf.extend_from_slice(&le32(LC_MAIN));
    buf.extend_from_slice(&le32(24)); // cmdsize
    buf.extend_from_slice(&le64(code_off as u64)); // entryoff (entry = vmaddr+0x80)
    buf.extend_from_slice(&le64(0)); // stacksize (0 => default)

    assert_eq!(buf.len() as u32, code_off);

    // code
    for w in code {
        buf.extend_from_slice(&le32(w));
    }
    // msg
    buf.extend_from_slice(msg);

    assert_eq!(buf.len() as u64, filesize);

    fs::write(&path, &buf).expect("write test_prog.bin");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:test_prog={}", path.display());
    println!(
        "cargo:warning=generated test_prog.bin ({} bytes, entryoff={:#x})",
        buf.len(),
        code_off
    );
}
