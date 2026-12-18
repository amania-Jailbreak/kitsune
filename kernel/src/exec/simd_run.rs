//! Compare guest SIMD/FP snapshots against independent expected patterns.
//! Licence: MIT OR Apache-2.0.

use crate::arch::saved_state::simd_spec::{STATE_SIZE, VECTOR_BYTES, VECTOR_COUNT};
use crate::mm::vm;

pub(super) const SNAPSHOT_SIZE: u64 = STATE_SIZE as u64;

/// Tag 0 denotes a clean initial context; tags 1 and 2 select distinct values.
pub(super) unsafe fn snapshot_matches(addr: u64, tag: u64) -> bool {
    for r in 0..VECTOR_COUNT as u64 {
        let lower = if tag == 0 { 0 } else { 0x0123_4567_8900_0000 + tag * 256 + r };
        let upper = if tag == 0 { 0 } else { 0xfedc_ba98_7600_0000 + r * 256 + tag };
        // SAFETY: the caller owns the mapped observation page.
        if vm::read_user_u64(addr + r * 16) != Some(lower)
            || vm::read_user_u64(addr + r * 16 + 8) != Some(upper)
        {
            return false;
        }
    }
    vm::read_user_u64(addr + VECTOR_BYTES as u64) == Some(tag << 22)
        && vm::read_user_u64(addr + VECTOR_BYTES as u64 + 8) == Some(tag)
}
