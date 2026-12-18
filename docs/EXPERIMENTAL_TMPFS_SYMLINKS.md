# Real opt-in tmpfs symbolic links

This additive patch is based on the durable flat /tmp+metadata branch
(3903df6aab881734f6cfa5500ef39f400ecdf1c4). No directory-extension or Brew
installation claims depend on it. It adds ordinary byte-backed symbolic
links, counted against the existing 16-inode volatile mount limit, to
/tmp. Targets are immutable guest pathname bytes under PATH_MAX, not
references to anything on the host. Empty targets are rejected.

The existing guest VFS expands relative targets at the containing
directory, starts absolute targets at the guest root, and stops both
chained and repeated expansion at the 32-link lookup budget. Missing
targets do not suppress lstat/readlink; access/open normally follow
them. readlink and readlinkat return the literal byte prefix without a
terminator. symlinkat, readlinkat and unlinkat use a valid dirfd for
relative names, AT_FDCWD for cwd, and ignore dirfd for absolute names.
unlinkat currently accepts no flags. Sticky ownership applies to link
removal and rename; unlinking does not follow the link. Renaming a link
does not change inode identity or rewrite its target.

O_NOFOLLOW returns ELOOP for an existing final tmpfs link;
O_CREAT|O_EXCL returns EEXIST even for a dangling final tmpfs link.
Otherwise a creatable missing leaf reached through a symlink is
created only if the guest VFS resolves its parent to the RAM mount.
The underlying staged paths remain read-only. O_SYMLINK, hardlinks,
and cross-mount rename are not implemented. This checkout has only
the flat tmpfs profile; when joining the separate directory work,
pass its resolved parent and directory checks to link creation rather
than limit the link pathname to TmpRoot. Link contents must remain
relative bytes after any future directory rename.

Reproduce using `kernel/tests/make_tmpfs_symlink_probe.py NEW_DIRECTORY`
with the project's arm64 Darwin Clang/linker, `KITSUNE_ORDINARY_SUPERVISOR=1`,
`KITSUNE_PAYLOAD_DIR=NEW_DIRECTORY/rootfs`,
`KITSUNE_PAYLOAD_MAIN=/bin/tmpfs-symlink-probe`,
`--features experimental-tmpfs`, and a working QEMU virt RTC. Require
the original symlink PASS marker and guest status 30 both on max/IMPDEF
and Cortex-A72; zero unhandled guest calls or faults and VFS PASS.
