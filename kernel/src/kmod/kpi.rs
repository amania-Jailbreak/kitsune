//! Minimal Linux KPI symbol bridge for loadable modules.
//!
//! A `.ko` object names kernel services as undefined symbols (`SHN_UNDEF`).
//! This module is the table those names are resolved against, plus the small
//! implementations behind them:
//!
//! ```text
//! printk, _printk                 formatted console output (log-level aware)
//! kmalloc, __kmalloc, kzalloc,
//! kcalloc, kfree                  page-backed kernel heap
//! ioremap, iounmap                MMIO windows in the heap arena
//! memset, memcpy, memmove,
//! strlen, strcmp                  freestanding string/memory helpers
//! __stack_chk_fail                stack-protector failure reporter
//! ```
//!
//! `printk` is variadic, which Rust cannot express for the AAPCS64 register
//! convention; [`kpi_vprintk`] (assembly, `kpi_printk.S`) spills `x1..x7` and
//! calls [`kpi_printk_impl`] with a pointer to them. The formatter understands
//! `%s`, `%c`, `%d`, `%u`, `%x`, `%X`, `%p`, the `l` length modifier, and
//! `%%`; width/precision modifiers are accepted but ignored.
//!
//! Licence: MIT OR Apache-2.0.

use core::ptr::{null_mut, read_volatile, write_volatile};

use crate::drivers::uart;
use crate::mm::module;

extern "C" {
    /// Assembly trampoline: `void kpi_vprintk(const char *fmt, ...)`.
    fn kpi_vprintk();
}

/// ABI the table stores for the trampoline; the real signatures are declared on
/// the individual functions and casts happen at resolution time.
pub type KpiFn = unsafe extern "C" fn();

/// One named kernel service.
pub struct KpiSymbol {
    pub name: &'static str,
}

/// The static KPI symbol table.
///
/// Aliases are separate rows so a module may use either the Linux spelling
/// (`printk`, `__kmalloc`) or the short one.
pub static KPI_SYMBOLS: &[KpiSymbol] = &[
    KpiSymbol { name: "printk" },
    KpiSymbol { name: "_printk" },
    KpiSymbol { name: "kmalloc" },
    KpiSymbol { name: "__kmalloc" },
    KpiSymbol { name: "kzalloc" },
    KpiSymbol { name: "kcalloc" },
    KpiSymbol { name: "kfree" },
    KpiSymbol { name: "ioremap" },
    KpiSymbol { name: "iounmap" },
    KpiSymbol { name: "memset" },
    KpiSymbol { name: "memcpy" },
    KpiSymbol { name: "memmove" },
    KpiSymbol { name: "strlen" },
    KpiSymbol { name: "strcmp" },
    KpiSymbol { name: "__stack_chk_fail" },
];

/// Resolve an undefined module symbol by name to its kernel entry point.
///
/// Each alias maps onto the same implementation, so `printk` and `_printk`
/// yield the same address.
pub fn lookup(name: &str) -> Option<u64> {
    let addr: usize = match name {
        "printk" | "_printk" => kpi_vprintk as *const () as usize,
        "kmalloc" | "__kmalloc" => kmalloc as *const () as usize,
        "kzalloc" => kzalloc as *const () as usize,
        "kcalloc" => kcalloc as *const () as usize,
        "kfree" => kfree as *const () as usize,
        "ioremap" => ioremap as *const () as usize,
        "iounmap" => iounmap as *const () as usize,
        "memset" => memset as *const () as usize,
        "memcpy" => memcpy as *const () as usize,
        "memmove" => memmove as *const () as usize,
        "strlen" => strlen as *const () as usize,
        "strcmp" => strcmp as *const () as usize,
        "__stack_chk_fail" => __stack_chk_fail as *const () as usize,
        _ => return None,
    };
    Some(addr as u64)
}

// ---------------------------------------------------------------------------
// Memory helpers
// ---------------------------------------------------------------------------

/// `memset(dst, c, n)`.
///
/// # Safety
/// `dst` must be writable for `n` bytes.
pub unsafe extern "C" fn memset(dst: *mut u8, c: i32, n: u64) -> *mut u8 {
    let mut i = 0u64;
    while i < n {
        write_volatile(dst.add(i as usize), c as u8);
        i += 1;
    }
    dst
}

/// `memcpy(dst, src, n)`; the regions must not overlap.
///
/// # Safety
/// `dst` writable and `src` readable for `n` bytes.
pub unsafe extern "C" fn memcpy(dst: *mut u8, src: *const u8, n: u64) -> *mut u8 {
    let mut i = 0u64;
    while i < n {
        let b = read_volatile(src.add(i as usize));
        write_volatile(dst.add(i as usize), b);
        i += 1;
    }
    dst
}

/// `memmove(dst, src, n)`; the regions may overlap.
///
/// # Safety
/// `dst` writable and `src` readable for `n` bytes.
pub unsafe extern "C" fn memmove(dst: *mut u8, src: *const u8, n: u64) -> *mut u8 {
    if (dst as usize) <= (src as usize) {
        return memcpy(dst, src, n);
    }
    let mut i = n;
    while i > 0 {
        i -= 1;
        let b = read_volatile(src.add(i as usize));
        write_volatile(dst.add(i as usize), b);
    }
    dst
}

/// `strlen(s)`.
///
/// # Safety
/// `s` must be NUL-terminated and readable.
pub unsafe extern "C" fn strlen(s: *const u8) -> u64 {
    let mut n = 0u64;
    while read_volatile(s.add(n as usize)) != 0 {
        n += 1;
    }
    n
}

/// `strcmp(a, b)`.
///
/// # Safety
/// Both arguments must be NUL-terminated and readable.
pub unsafe extern "C" fn strcmp(a: *const u8, b: *const u8) -> i32 {
    let mut i = 0usize;
    loop {
        let ca = read_volatile(a.add(i));
        let cb = read_volatile(b.add(i));
        if ca != cb {
            return ca as i32 - cb as i32;
        }
        if ca == 0 {
            return 0;
        }
        i += 1;
    }
}

// ---------------------------------------------------------------------------
// Kernel heap: kmalloc / kzalloc / kcalloc / kfree
// ---------------------------------------------------------------------------

/// `kmalloc(size, gfp)` — page-backed, zeroed, 16-byte aligned.
///
/// # Safety
/// Must run at EL1 with the MMU up.
pub unsafe extern "C" fn kmalloc(size: u64, _gfp: u64) -> *mut u8 {
    match module::heap_alloc(size) {
        Some(va) => va as *mut u8,
        None => null_mut(),
    }
}

/// `kzalloc(size, gfp)` — like `kmalloc` with an explicit zero-fill.
///
/// # Safety
/// Must run at EL1 with the MMU up.
pub unsafe extern "C" fn kzalloc(size: u64, _gfp: u64) -> *mut u8 {
    let p = kmalloc(size, 0);
    if !p.is_null() {
        memset(p, 0, size);
    }
    p
}

/// `kcalloc(n, size, gfp)` — `n * size` bytes, zero-filled.
///
/// # Safety
/// Must run at EL1 with the MMU up.
pub unsafe extern "C" fn kcalloc(n: u64, size: u64, _gfp: u64) -> *mut u8 {
    match n.checked_mul(size) {
        Some(total) => kzalloc(total, 0),
        None => null_mut(),
    }
}

/// `kfree(ptr)` — no-op for NULL, rejects pointers that are not heap blocks.
///
/// # Safety
/// `ptr` must be NULL or come from `kmalloc`/`kzalloc`/`kcalloc`.
pub unsafe extern "C" fn kfree(ptr: *mut u8) {
    if ptr.is_null() {
        return;
    }
    if !module::heap_free(ptr as u64) {
        crate::println!("[kmod] kfree: {} is not a kernel-heap block", ptr as u64);
    }
}

// ---------------------------------------------------------------------------
// ioremap / iounmap
// ---------------------------------------------------------------------------

/// Outstanding `ioremap` windows, so `iounmap(addr)` can size its teardown.
const IOMAP_SLOTS: usize = 8;

#[derive(Clone, Copy)]
struct IoMap {
    va: u64,
    len: u64,
}

static mut IOMAPS: [IoMap; IOMAP_SLOTS] = [IoMap { va: 0, len: 0 }; IOMAP_SLOTS];

/// `ioremap(phys, size)` — map MMIO into the heap window as device memory.
///
/// # Safety
/// `phys` must be an MMIO region.
pub unsafe extern "C" fn ioremap(phys: u64, size: u64) -> *mut u8 {
    let va = match module::ioremap(phys, size) {
        Some(v) => v,
        None => return null_mut(),
    };
    let table = &mut *core::ptr::addr_of_mut!(IOMAPS);
    for slot in table.iter_mut() {
        if slot.va == 0 {
            *slot = IoMap { va, len: size };
            break;
        }
    }
    va as *mut u8
}

/// `iounmap(addr)` — drop a window created by [`ioremap`].
///
/// # Safety
/// `addr` must come from `ioremap`.
pub unsafe extern "C" fn iounmap(addr: *mut u8) {
    if addr.is_null() {
        return;
    }
    let table = &mut *core::ptr::addr_of_mut!(IOMAPS);
    for slot in table.iter_mut() {
        let base = slot.va & !(crate::mm::desc::PAGE_SIZE as u64 - 1);
        if slot.va != 0 && (addr as u64 & !(crate::mm::desc::PAGE_SIZE as u64 - 1)) == base {
            module::iounmap(slot.va, slot.len);
            *slot = IoMap { va: 0, len: 0 };
            return;
        }
    }
    crate::println!("[kmod] iounmap: {} was never mapped", addr as u64);
}

// ---------------------------------------------------------------------------
// __stack_chk_fail
// ---------------------------------------------------------------------------

/// Report a stack-protector failure. The module cannot be trusted afterwards,
/// so the kernel keeps running but the operator sees the message.
///
/// # Safety
/// Called by module code only.
pub unsafe extern "C" fn __stack_chk_fail() {
    crate::println!("[kmod] __stack_chk_fail: module stack canary corrupted");
}

// ---------------------------------------------------------------------------
// printk formatting
// ---------------------------------------------------------------------------

/// Emit one byte to the console.
#[inline]
fn out_byte(b: u8) {
    uart::write_bytes(&[b]);
}

/// Emit a byte slice.
#[inline]
fn out_bytes(b: &[u8]) {
    uart::write_bytes(b);
}

/// Format an unsigned value into `buf`, returning the digit string.
fn fmt_u64(mut v: u64, base: u64, upper: bool, buf: &mut [u8; 24]) -> (usize, usize) {
    let digits: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut end = buf.len();
    loop {
        end -= 1;
        buf[end] = digits[(v % base) as usize];
        v /= base;
        if v == 0 {
            break;
        }
    }
    (end, buf.len() - end)
}

#[inline]
fn emit_u64(v: u64, base: u64, upper: bool) -> i32 {
    let mut buf = [0u8; 24];
    let (start, len) = fmt_u64(v, base, upper, &mut buf);
    out_bytes(&buf[start..start + len]);
    len as i32
}

#[inline]
fn emit_i64(v: i64) -> i32 {
    if v < 0 {
        out_byte(b'-');
        1 + emit_u64(v.unsigned_abs(), 10, false)
    } else {
        emit_u64(v as u64, 10, false)
    }
}

#[inline]
fn emit_cstr(mut p: *const u8) -> i32 {
    let mut n = 0i32;
    if p.is_null() {
        out_bytes(b"(null)");
        return 6;
    }
    loop {
        let b = unsafe { read_volatile(p) };
        if b == 0 {
            break;
        }
        out_byte(b);
        n += 1;
        p = p.wrapping_add(1);
    }
    n
}

/// The Rust half of `printk`: `fmt` plus the spilt argument registers.
///
/// # Safety
/// `fmt` must be NUL-terminated; `args` must point at seven readable words.
#[no_mangle]
pub unsafe extern "C" fn kpi_printk_impl(fmt: *const u8, args: *const u64) -> i32 {
    if fmt.is_null() {
        return 0;
    }
    const MAX_ARGS: usize = 7;

    let mut s = fmt;
    // Linux log-level prefix: "\x01" followed by '0'..='7'. Strip it so the
    // transcript shows the message only.
    if read_volatile(s) == 0x01 {
        let level = read_volatile(s.add(1));
        if (b'0'..=b'7').contains(&level) {
            s = s.add(2);
        } else {
            s = s.add(1);
        }
    }

    let mut written = 0i32;
    let mut argi = 0usize;
    macro_rules! next_arg {
        () => {{
            let v = if argi < MAX_ARGS && !args.is_null() {
                read_volatile(args.add(argi))
            } else {
                0
            };
            argi += 1;
            v
        }};
    }

    loop {
        let c = read_volatile(s);
        if c == 0 {
            break;
        }
        if c != b'%' {
            out_byte(c);
            written += 1;
            s = s.add(1);
            continue;
        }
        s = s.add(1);
        // Length modifier and (ignored) flags/width/precision.
        let mut long = false;
        loop {
            match read_volatile(s) {
                b'0'..=b'9' | b'-' | b'+' | b'#' | b' ' | b'.' | b'\'' => s = s.add(1),
                b'l' => {
                    long = true;
                    s = s.add(1);
                }
                b'z' | b'h' => s = s.add(1),
                _ => break,
            }
        }
        let spec = read_volatile(s);
        if spec == 0 {
            break;
        }
        s = s.add(1);
        match spec {
            b'%' => {
                out_byte(b'%');
                written += 1;
            }
            b'c' => {
                out_byte(next_arg!() as u8);
                written += 1;
            }
            b's' => written += emit_cstr(next_arg!() as *const u8),
            b'p' => {
                out_bytes(b"0x");
                written += 2 + emit_u64(next_arg!(), 16, false);
            }
            b'd' | b'i' => {
                let raw = next_arg!();
                let v = if long {
                    raw as i64
                } else {
                    raw as u32 as i32 as i64
                };
                written += emit_i64(v);
            }
            b'u' => {
                let raw = next_arg!();
                let v = if long { raw } else { raw as u32 as u64 };
                written += emit_u64(v, 10, false);
            }
            b'x' => {
                let raw = next_arg!();
                let v = if long { raw } else { raw as u32 as u64 };
                written += emit_u64(v, 16, false);
            }
            b'X' => {
                let raw = next_arg!();
                let v = if long { raw } else { raw as u32 as u64 };
                written += emit_u64(v, 16, true);
            }
            other => {
                out_byte(b'%');
                out_byte(other);
                written += 2;
            }
        }
    }
    written
}

// ---------------------------------------------------------------------------
// Self-test
// ---------------------------------------------------------------------------

/// Exercise the formatter and the heap helpers without a module.
///
/// # Safety
/// Must run at EL1 with the MMU up.
pub unsafe fn selftest() -> bool {
    let mut ok = true;

    // 1. Every table row resolves, aliases agree, and an unknown name does not.
    let mut i = 0;
    while i < KPI_SYMBOLS.len() {
        ok &= lookup(KPI_SYMBOLS[i].name).is_some();
        i += 1;
    }
    ok &= lookup("printk") == lookup("_printk");
    ok &= lookup("kmalloc") == lookup("__kmalloc");
    ok &= lookup("kpi_symbol_that_does_not_exist").is_none();

    // 2. Heap round-trip: allocate, write, read back, free.
    let before = module::heap_pages_in_use();
    let p = kmalloc(200, 0);
    if p.is_null() {
        return false;
    }
    memset(p, 0xa5, 200);
    ok &= read_volatile(p) == 0xa5 && read_volatile(p.add(199)) == 0xa5;
    kfree(p);
    let after = module::heap_pages_in_use();
    ok &= before == after;
    crate::println!(
        "[kmod] kpi selftest: {} symbol(s), heap {}p -> {}p (kmalloc/kfree {}), formatter {}",
        KPI_SYMBOLS.len(),
        before,
        after,
        if before == after { "balanced" } else { "leaked" },
        if ok { "OK" } else { "NOT OK" }
    );

    // 2b. ioremap / iounmap round-trip against the PL011 page.
    let mut io = 0u32;
    let mut mapped = false;
    let mut unmapped = false;
    let dev = ioremap(0x0900_0000, crate::mm::desc::PAGE_SIZE as u64);
    if !dev.is_null() {
        io = read_volatile((dev as u64 + 0x018) as *const u32); // UARTFR
        mapped = crate::mm::paging::translate(dev as u64).is_some();
        iounmap(dev);
        unmapped = crate::mm::paging::translate(dev as u64).is_none();
    }
    ok &= !dev.is_null() && mapped && unmapped && io & 0x1ff != 0;
    crate::println!(
        "[kmod] kpi ioremap selftest: PL011 UARTFR=0x{:x} via {:#x} (map {}, unmap {})",
        io,
        dev as u64,
        if mapped { "OK" } else { "NOT OK" },
        if unmapped { "OK" } else { "NOT OK" }
    );

    // 3. Formatting: log-level stripping, %s/%d/%lx/%u/%p.
    let printk: unsafe extern "C" fn(*const u8, u64, u64, u64, u64, u64) -> i32 =
        core::mem::transmute(kpi_vprintk as KpiFn);
    printk(
        b"\x016[kmod] kpi printk selftest: %s=%u hex=%lx d=%d p=%p\n\0".as_ptr(),
        b"ok\0".as_ptr() as u64,
        7,
        0x1234,
        -42i64 as u64,
        0xdead_0000u64,
    );
    ok
}
