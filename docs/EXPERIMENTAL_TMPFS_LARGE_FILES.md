# Opt-in large regular files in the RAM mount

Build with `--features experimental-tmpfs-large` to enable up to 128 KiB
logical length per regular file, 256 KiB actual file data shared by all
16 inode slots, allocated on demand in 4 KiB blocks. This implies the
existing experimental-tmpfs flag. The original flag by itself retains
the existing 4 KiB file length limit and a 64 KiB data pool. All data
is guest RAM only, lost on reboot; no sharing with the host or HFS+.

Unwritten blocks and bytes beyond any preceding EOF read as zero.
Length-only extension allocates no blocks; shrinking reclaims whole
blocks and clears any truncated partial tail. Reused blocks are
zeroed before publication. A deleted inode remains valid while its
last open file description exists and returns its blocks afterward.
Stat reports physical regular-file allocation in 512-byte units.

Writes first check end offset, caller pages, clock and free block count.
The mount has a fixed arena with all-or-nothing EFBIG/ENOSPC/EFAULT
failure before any bytes, position, or size changes. The current guest
kernel dispatch is single CPU and non-yielding during this transaction.
Inode, directory and symlink limit/behavior does not change. This is a
cache/payload staging prerequisite, not a package installation result.

Run `kernel/tests/make_tmpfs_large_probe.py NEW_DIR` with the project's
Darwin AArch64 Clang/linker, then boot a kernel built with this feature,
`KITSUNE_ORDINARY_SUPERVISOR=1`, `KITSUNE_PAYLOAD_DIR=NEW_DIR/rootfs`,
`KITSUNE_PAYLOAD_MAIN=/bin/tmpfs-large-probe` and a QEMU virt RTC. Check
the exact 55,004-byte write/reopen/compare and sparse/allocation PASS
markers plus guest exit status 30 and no unhandled calls or EL0 faults,
independently on max/IMPDEF and Cortex-A72.
