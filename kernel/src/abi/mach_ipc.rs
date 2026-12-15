//! Mach IPC helpers built on the exact structs and constants.
//!
//! Licence: MIT OR Apache-2.0.

use super::constants::{kern_return, msgh_bits};
use super::structs::{MachMsgBody, MachMsgHeader, MachMsgOolDescriptor, MachMsgPortDescriptor};

/// Mach IPC message header result codes are 32-bit (`kern_return_t` /
/// `mach_msg_return_t` share the same 0 = success convention).
pub type KernReturn = u32;
pub type MachMsgReturn = u32;

#[inline]
pub const fn kr_success() -> KernReturn {
    kern_return::SUCCESS
}

#[inline]
pub const fn kr_invalid_arg() -> KernReturn {
    kern_return::INVALID_ARGUMENT
}

/// Validate a message header's user bits are within the allowed mask and that
/// size covers at least the header.
pub fn header_is_sane(h: &MachMsgHeader) -> bool {
    (h.msgh_bits & !msgh_bits::USER) == 0 && h.msgh_size as usize >= core::mem::size_of::<MachMsgHeader>()
}

/// Append a port descriptor to the body of a message. Returns the new body
/// descriptor count.
///
/// # Safety
/// `dst` must have room for one `MachMsgPortDescriptor` at the descriptor area.
pub unsafe fn put_port_descriptor(
    dst: *mut MachMsgPortDescriptor,
    name: u32,
    disposition: u8,
    ty: u8,
) {
    let bits = ((ty as u32) << 24) | ((disposition as u32) << 16);
    dst.write(MachMsgPortDescriptor {
        name,
        bits,
        pad_end: 0,
    });
}

/// Append an OOL descriptor to a message body.
///
/// # Safety
/// `dst` must have room for one `MachMsgOolDescriptor`.
pub unsafe fn put_ool_descriptor(
    dst: *mut MachMsgOolDescriptor,
    address: u64,
    size: u32,
    deallocate: bool,
    copy: u8,
    ty: u8,
) {
    let mut bits: u32 = 0;
    if deallocate {
        bits |= 1;
    }
    bits |= ((copy as u32) & 0x3) << 8;
    bits |= (ty as u32) << 24;
    dst.write(MachMsgOolDescriptor { address, bits, size });
}

/// Body descriptor count helper.
#[inline]
pub fn body_desc_count(body: &MachMsgBody) -> u32 {
    body.msgh_descriptor_count
}

/// Compute remote/local/voucher rights from a `msgh_bits` word.
pub mod bits {
    use super::msgh_bits as b;

    #[inline]
    pub const fn remote(bits: u32) -> u32 {
        (bits >> b::REMOTE_SHIFT) & b::REMOTE_MASK
    }
    #[inline]
    pub const fn local(bits: u32) -> u32 {
        (bits >> b::LOCAL_SHIFT) & (b::LOCAL_MASK >> b::LOCAL_SHIFT)
    }
    #[inline]
    pub const fn voucher(bits: u32) -> u32 {
        (bits >> b::VOUCHER_SHIFT) & (b::VOUCHER_MASK >> b::VOUCHER_SHIFT)
    }
    #[inline]
    pub const fn is_complex(bits: u32) -> bool {
        bits & b::COMPLEX != 0
    }
}
