# Opt-in volatile /tmp

The `experimental-tmpfs` Cargo feature overlays exactly the staged root's
`/tmp` entry with a RAM-backed directory (including root enumeration).
Without the feature its existing symlink or directory is unchanged.
With the feature, `/tmp` has a distinct device identifier and a root-owned
01777 directory. The independent staged `/private/tmp` path is not changed.
This is not the future writable HFS+ backend.

The first profile admits up to 16 ordinary files of 4096 bytes each,
including files still open after unlink. Names are case-sensitive and
no child directories, links, or mmap support are added. Inode IDs do
not change on rename or reuse while an old descriptor still exists.
Writes consult the real OFD offset including append; duplication and
fork share OFDs through the existing VFS lifetime. Metadata uses actual
effective creator IDs, a per-slot umask (022 initially, inherited on
fork and preserved on exec), Unix owner/group/other access, and sticky
unlink/rename enforcement. Truncate extends with zeros or shrinks while
retaining the OFD position. A failed create never publishes a residual
entry, and preflight failure does not change offsets or content.
Same-directory rename does not replace a distinct live destination.

No chmod, mkdir/rmdir, replacement rename, link, timestamp changes,
persistent storage, or supplementary groups are implemented. Mount
introspection still reports only the existing contract mounts; this
backend is visible in ordinary lookup, stat and enumeration. The
scope is cooperative single boot CPU as with the existing VFS. Use
a real storage filesystem when these limits matter. Files disappear
on guest reboot.

## Reproduce

From the checkout run `kernel/tests/make_tmpfs_probe.py OUTPUT` with the
usual freestanding ARM64 Darwin CLANG and LD64. With KITSUNE_PAYLOAD_DIR
pointing to OUTPUT/rootfs and KITSUNE_ORDINARY_SUPERVISOR=1, build
KITSUNE_PAYLOAD_MAIN=/bin/tmpfs-probe and `--features experimental-tmpfs`.
Boot QEMU virt on max/IMPDEF and Cortex-A72; expect the PASS line and
owner exit 23. The test verifies raw guest I/O, effective UID501/GID20
and sticky refusal, append, shared offsets, inode and nlink stability,
state after same-dir rename and unlink, fill holes, truncate, protection
against paths escaping the temp namespace, ENOSPC, EMFILE, EFAULT
and EFBIG with no destructive side effects. Baseline VFS should pass.

For the feature-off control use KITSUNE_PAYLOAD_MAIN=/bin/tmpfs-off-probe
and omit the feature. Expect output proving the staged /tmp symlink
still reads the staged bytes and has no create functionality, with
exit 26 and baseline VFS PASS.
