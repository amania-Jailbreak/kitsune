# Native directory-only install

Build the standalone guest Mach-O with
`sh ports/kitsune-runtime/build-kitsune-install.sh STAGING/usr/bin/install`
using the same arm64 Clang and ld64 wrappers as the other native
commands. Build the kernel with `experimental-brew-prefix` (or use the
existing writable experimental tmpfs). This does not change an
immutable guest root into a writable one.

Supported syntax is `install -d [-o owner] [-g group] [-m octal] [--] path ...`.
Options take separate arguments. Named identities come from guest
`/etc/passwd` and `/etc/group`; numeric IDs are also accepted, excluding
the sentinel -1. Missing ancestors are real directories created with
mode 0755. Explicit mode applies only to the destination, after
ownership; mode supports 0000 through 1777 (no set-ID bits). Symlink
components are rejected; mutations use validated directory descriptors.
Already-matching owner/group or mode does not cause a needless write.
Per-path steps can leave previously created directories after other
errors; this operation is not a filesystem transaction.

Guest chown and fchown enforce actual inode ownership. Root can assign
IDs on mutable inodes. A nonroot credential must own the inode; it
cannot change the UID, and may change the GID only to its effective
GID. A group appearing in the public database does not grant DAC
authority. This does not add persistent accounts, supplementary-group
DAC, symbolic modes, or source-file copying.

`kernel/tests/make_brew_install_dirs_probe.py NEW_DIR` stages the
original guest probe and the exact standalone command with disposable
account files and mount point. Use `KITSUNE_ORDINARY_SUPERVISOR=1`,
`KITSUNE_PAYLOAD_DIR=NEW_DIR/rootfs`,
`KITSUNE_PAYLOAD_MAIN=/bin/brew-install-dirs-probe`, and QEMU virt with
a PL031 RTC. Require the exact utility/DAC PASS marker, status 30, and
no missing handlers or faults on max/IMPDEF and Cortex-A72. This is an
installer prerequisite only and is not a Homebrew install report.
