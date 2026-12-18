//! Registry of the images mapped into the current user address space.
//!
//! The syscall tracer reports "who called me" as `image + offset`, which is what
//! makes a transcript readable when the caller is a 1.4 MB dynamic linker rather
//! than a 4 KB test program. Every loader records its image here through
//! [`register`]; the exception layer and the tracer resolve program counters with
//! [`describe`].
//!
//! Licence: MIT OR Apache-2.0.

use crate::abi::constants::{MH_DYLIB, MH_DYLINKER, MH_EXECUTE};
use crate::macho::MachOImage;

/// Maximum number of images tracked per address space (main, dyld, …).
pub const MAX_IMAGES: usize = 4;

#[derive(Debug, Clone, Copy)]
struct Range {
    name: &'static str,
    base: u64,
    end: u64,
}

const EMPTY: Range = Range {
    name: "",
    base: 0,
    end: 0,
};

static mut RANGES: [[Range; MAX_IMAGES]; super::space::COUNT] =
    [[EMPTY; MAX_IMAGES]; super::space::COUNT];

/// Byte offset of the selected Mach-O slice inside the file the loader was given
/// (0 for a thin image). `csops CS_OPS_PIDOFFSET` reports this value.
static mut SLICE_OFFSETS: [u64; super::space::COUNT] = [0; super::space::COUNT];

pub(super) unsafe fn copy_slot(from: usize, into: usize) {
    let ranges = &mut *core::ptr::addr_of_mut!(RANGES);
    ranges[into] = ranges[from];
    let offsets = &mut *core::ptr::addr_of_mut!(SLICE_OFFSETS);
    offsets[into] = offsets[from];
}

/// Record the offset of the slice the loader selected.
pub fn set_slice_offset(offset: u64) {
    unsafe {
        (*core::ptr::addr_of_mut!(SLICE_OFFSETS))[super::space::current()] = offset;
    }
}

/// Offset of the selected slice inside its container.
pub fn slice_offset() -> u64 {
    unsafe { (*core::ptr::addr_of!(SLICE_OFFSETS))[super::space::current()] }
}

/// Default display name for an image of the given `filetype`.
pub fn image_name_for(filetype: u32) -> &'static str {
    match filetype {
        MH_EXECUTE => "main",
        MH_DYLINKER => "dyld",
        MH_DYLIB => "dylib",
        _ => "image",
    }
}

/// Forget every registered image (new address space).
pub fn reset() {
    unsafe {
        let r = &mut (*core::ptr::addr_of_mut!(RANGES))[super::space::current()];
        for slot in r.iter_mut() {
            *slot = EMPTY;
        }
    }
    set_slice_offset(0);
}

/// Record an image range under its default name.
pub fn register(macho: &MachOImage, base: u64, span: u64) {
    register_named(image_name_for(macho.header.filetype), base, span);
}

/// Record an image range under an explicit name.
pub fn register_named(name: &'static str, base: u64, span: u64) {
    unsafe {
        let r = &mut (*core::ptr::addr_of_mut!(RANGES))[super::space::current()];
        for slot in r.iter_mut() {
            if slot.name.is_empty() || slot.name == name {
                *slot = Range {
                    name,
                    base,
                    end: base.saturating_add(span),
                };
                return;
            }
        }
        // No free slot: overwrite the last one so the most recent image (the
        // dynamic linker) is always resolvable.
        r[MAX_IMAGES - 1] = Range {
            name,
            base,
            end: base.saturating_add(span),
        };
    }
}

/// Resolve `pc` to `(image name, offset from its base)`.
pub fn describe(pc: u64) -> Option<(&'static str, u64)> {
    unsafe {
        let r = &(*core::ptr::addr_of!(RANGES))[super::space::current()];
        for slot in r.iter() {
            if !slot.name.is_empty() && pc >= slot.base && pc < slot.end {
                return Some((slot.name, pc - slot.base));
            }
        }
    }
    None
}

/// Print the registered ranges (diagnostics).
pub fn describe_all() {
    unsafe {
        let r = &(*core::ptr::addr_of!(RANGES))[super::space::current()];
        for slot in r.iter() {
            if slot.name.is_empty() {
                continue;
            }
            crate::println!(
                "> images: {:<6} [0x{:012x}..0x{:012x})",
                slot.name,
                slot.base,
                slot.end
            );
        }
    }
}
