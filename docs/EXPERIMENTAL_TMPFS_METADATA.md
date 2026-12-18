# Volatile /tmp metadata operations

This additive patch uses the opt-in tmpfs implementation. Chmod and
fchmod enforce effective ownership (or effective UID 0), preserve the
requested ordinary and sticky mode bits, and explicitly reject set-ID
bits. The top-level /tmp mount remains root-owned 01777 and cannot be
changed by these calls. Already-open file descriptions retain their
access and allow owner-authorized fchmod/futimes after unlink.

Utimes and futimes implement the Darwin LP64 pair of timeval records:
two signed 64-bit seconds, each with signed 32-bit microseconds and
ignored padding. Invalid microseconds or an inaccessible buffer fail
before modifying either timestamp. Explicit values require ownership
or effective UID 0; NULL also admits a caller with effective write
access. NULL samples the actual PL031 RTC, returning ENODEV if available
wall time cannot be obtained. Files also require an actual clock sample
on creation and on changes that update ctime; no synthetic epoch
timestamp is invented for live tmpfs files. The RTC is second-precision;
validated explicit microseconds translate exactly to stat nanoseconds.
Reads update atime when returning bytes; writes and truncations update
mtime and ctime; chmod, rename and surviving unlinks update ctime.
The mount root reports its captured boot time and remains policy-fixed;
this patch does not add root namespace timestamp updates or directory
creation. Legacy read-only backends retain their existing stat fields.

Build the original probe with `kernel/tests/make_tmpfs_metadata_probe.py
NEW_DIRECTORY` and the ARM64 Mach-O tools. Launch with the ordinary
staged supervisor and `--features experimental-tmpfs`, pointing
KITSUNE_PAYLOAD_DIR to NEW_DIRECTORY/rootfs and KITSUNE_PAYLOAD_MAIN
to /bin/tmpfs-metadata-probe. Use QEMU virt with a working RTC
(`-rtc base=2026-12-18T12:00:00` to reproduce). Both max/IMPDEF and
Cortex-A72 must emit the metadata PASS line, status 27, and zero
unhandled calls or EL0 faults. The probe compares actual stat times to
independent gettimeofday samples, not hardcoded success values.
