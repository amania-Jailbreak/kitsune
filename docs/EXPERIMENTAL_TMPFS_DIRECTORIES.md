# Nested directories in the experimental RAM mount

This opt-in extension builds on the native tmpfs symlink profile. It
stores actual per-inode parent IDs. Files, directories and symlinks
share the mount's 16 inode slots; directory depth cannot exceed that
limit, and both creation and rename enforce the guest canonical path
bound. It does not enable persistence or change the staged root mount.

- mkdir and mkdirat create empty guest directories with effective
  ownership and the inherited umask. lookup uses directory search
  permission on every temporary ancestor; access uses real credentials
  unless effectively requested. Mutations require parent write and
  search, with sticky ownership rules for removal and rename.
- rmdir and unlinkat with AT_REMOVEDIR remove empty directories. An
  active working directory is busy. An open descriptor retains the
  removed directory's inode, which reports zero links and cannot be
  used as a new cwd or as a creation/lookup base.
- rename moves an entry, including a directory, to an unused name in
  any writable directory of the mount. Existing names are not
  replaced. It checks the destination ancestry and the canonical path
  bounds of all affected descendants before committing. Open
  descriptors and working directories preserve inode identity, and
  relative symbolic link bytes remain unchanged.
- No hardlinks, directory replacement, cross-mount moves, independent
  parent timestamps on entry changes, ACLs, or Unix extended flags.
  mkdirat accepts the guest Darwin AT_FDCWD convention. The directory
  enumeration entry point in this checkout is syscall 196.

Reproduce using the original SDK-free EL0 fixture
`kernel/tests/make_tmpfs_directory_probe.py NEW_DIRECTORY`,
`KITSUNE_ORDINARY_SUPERVISOR=1`,
`KITSUNE_PAYLOAD_DIR=NEW_DIRECTORY/rootfs`,
`KITSUNE_PAYLOAD_MAIN=/bin/tmpfs-directory-probe` and
`--features experimental-tmpfs`. Boot QEMU virt with PL031 RTC on
max/IMPDEF and cortex-a72. Require the exact tmp-dir PASS marker,
guest status 30, no unhandled guest calls/faults, and the VFS baseline.
Run the existing native symlink fixture independently against the
same source; it must retain its status 30 and marker.
