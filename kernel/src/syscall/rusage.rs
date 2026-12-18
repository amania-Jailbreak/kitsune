//! Darwin LP64 CPU-time accounting for the bounded supervisor profile.
//! Licence: MIT OR Apache-2.0.

use crate::{
    abi::errno, arch::cpu,
    mm::{uaccess::{self, Access}, vm},
};
use super::SyscallResult;

// Two 16-byte timevals and fourteen 8-byte counters, including LP64 padding.
pub(super) const SIZE: usize = 144;
const SELF: i32 = 0;
const CHILDREN: i32 = -1;

#[derive(Clone, Copy)]
pub(super) struct Usage {
    pub user: u64,
    pub system: u64,
}
impl Usage {
    pub const ZERO: Self = Self { user: 0, system: 0 };

    pub fn merge(&mut self, other: Self) {
        self.user = self.user.saturating_add(other.user);
        self.system = self.system.saturating_add(other.system);
    }

    pub fn encode(self) -> Option<[u8; SIZE]> {
        let hz = u128::from(cpu::read_cntfrq_el0());
        if hz == 0 { return None; }
        let mut b = [0u8; SIZE];
        for (at, ticks) in [(0, self.user), (16, self.system)] {
            let ticks = u128::from(ticks);
            let sec = (ticks / hz).min(i64::MAX as u128) as i64;
            let usec = ((ticks % hz) * 1_000_000 / hz) as i32;
            b[at..at+8].copy_from_slice(&sec.to_le_bytes());
            b[at+8..at+12].copy_from_slice(&usec.to_le_bytes());
        }
        // This profile does not expose any non-time accounting counters.
        Some(b)
    }
}

pub(super) fn getrusage(args: &[u64; 8]) -> SyscallResult {
    let measured = match args[0] as i32 {
        SELF => super::child::running_usage(),
        CHILDREN => super::child::collected_usage().or_else(|| {
            // Neither a bounded-supervisor child nor an ordinary launch
            // without a supervisor can fork or spawn descendants.
            (super::child::ordinary_signal_slot().is_some()
                || (!super::child::supervising() && super::signals::active()))
                .then_some(Usage::ZERO)
        }),
        _ => return SyscallResult::err(errno::EINVAL),
    };
    let Some(usage) = measured.and_then(Usage::encode) else {
        return SyscallResult::err(errno::ENOTSUP);
    };
    let addr = args[1];
    if uaccess::range_has(addr, SIZE as u64, Access::ReadWrite)
        && unsafe { vm::write_user(addr, &usage) } == Some(SIZE)
    {
        SyscallResult::ok(0)
    } else {
        SyscallResult::err(errno::EFAULT)
    }
}
