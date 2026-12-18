# Bounded nested fork for an ordinary managed shell

The existing supervisor has two descendant slots and one independent
exec staging slot. Both descendant slots may still represent siblings;
alternatively one may represent a grandchild. Fork within this ordinary
domain clones the current private TTBR0 root with exactly the existing
copy/unsupported-map rules. It does not clone the supervisor's root in
place of the caller. The child inherits the caller's cwd, open-file
descriptions, credentials, process group, disposition and blocked mask,
but not queued pending signals or caught-frame continuation. PID and
PPID reflect the actual edges; children are isolated snapshots.

Wait selectors match only direct children of the caller. A nested
wait parks its own full trap/SIMD/TLS state; the same bounded scheduler
switches roots and only copies completion status into that parent's
address space. A pending child completion is charged to that parent
and sends SIGCHLD only to that parent, not to the root. Reaped child CPU
usage is included in the waiting process's children usage. On exit,
the session supervisor adopts descendants (including uncollected
zombies); no process is exposed without an owning session. Explicit
user-issued signals remain limited by the supported selectors and
signal dispositions, and now check effective root or a match between
caller real/effective UID and target real/saved UID. No user signal path
bypasses target UID checks because it has a parent relationship. Kernel
foreground terminal notifications retain their existing distinct policy.

This remains bounded, cooperative, single-CPU scheduling in the
ordinary supervisor. No general POSIX process tree, additional slots,
copy-on-write, general signal delivery, unrestricted process groups, or
threaded fork is added. Nested sigsuspend remains outside the profile.
PID1's nested fork is still unsupported. Slot exhaustion returns EAGAIN.

Run `kernel/tests/make_nested_fork_probe.py NEW_DIRECTORY` using the
Darwin arm64 toolchain, build with `KITSUNE_PAYLOAD_MAIN=/bin/nested-fork`,
a staged `KITSUNE_PAYLOAD_DIR`, and `KITSUNE_ORDINARY_SUPERVISOR=1`. The
original probe permanently drops to UID501/GID20, verifies both real and
effective IDs; a non-root parent receives EPERM signaling its still-root
child and can query after the child also drops to UID501. A blocked nested
wait first uses an invalid status pointer, gets EFAULT without consuming
the zombie, then reaps it successfully. Private memory and TLS stay local;
inherited pipe
descriptors exchange real bytes, the root cannot reap the live grandchild,
and the middle process gets its own wait result and caught SIGCHLD.
A timer keeps the grandchild alive long enough to exercise a blocking wait.
A second fork tests supervisor adoption of a live orphan. Expect all three
PASS markers, child exits 37/41/42/39 and owner exit 23. Verify QEMU
max/IMPDEF and Cortex-A72, with no unhandled syscalls or payload faults.
