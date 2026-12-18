# Experimental volatile guest prefix

`--features experimental-brew-prefix` mounts an empty RAM filesystem
over an **explicit directory** at `/opt/homebrew` in the staged guest
payload. Prepare a disposable payload with
`python kernel/tests/prepare_brew_prefix_rootfs.py STAGING_ROOT`.
A missing, symlink or non-directory mount point does not activate the
mount. The builder does not follow symlinks in the new guest path and
must not be given a host home directory or system root.

Mount root is guest UID 501, GID 20, mode 0755, device 5. Nested storage
uses ordinary VFS lookup and discretionary permissions. The 16 inode
slots, 256 KiB backing data and 128 KiB logical per-file bound belong to
this mount only. `/tmp` remains device 4 with its own existing slots
and data quota; building only the prefix flag does not raise its
4 KiB file bound. Renames across mount devices return EXDEV. Relative
links may name read-only guest paths but cannot make them writable
or reach the host; the kernel opens no host paths. The existing
staged subtree beneath the mount is hidden, as for a normal mount.
Mount root ownership and permissions themselves are fixed: a request to
rename/remove it is refused, as are changes to its mode and timestamps.

The mount is empty on boot and nothing persists. This is not a
Homebrew installation or persistent-root implementation. No prebuilt
Brew files are shipped by this feature.

Reproduce with the source-only `kernel/tests/make_brew_prefix_probe.py`
using Darwin AArch64 Clang/linker, `KITSUNE_ORDINARY_SUPERVISOR=1`,
`KITSUNE_PAYLOAD_DIR=NEW_DIRECTORY/rootfs`,
`KITSUNE_PAYLOAD_MAIN=/bin/brew-prefix-probe` and a working QEMU virt
RTC. Verify status 30 and the exact prefix PASS marker on max/IMPDEF
and Cortex-A72, with no unhandled calls or guest faults.
