# Offline Homebrew bottle deposit substrate

This is **not a Homebrew install**. The build flag
`experimental-bottle-deposit` adds a root-owned experimental volatile
`/Cellar` subtree. A private native guest harness consumes the unmodified
USTAR stream from an actual Homebrew bottle, creates the directory hierarchy
and regular files via Kitsune's Darwin syscalls, then reopens each file,
checks its guest-reported mode, and compares every payload byte. No host
files are copied to the destination subtree; the only staged data input is
the uncompressed TAR. The archive is not part of this source patch.

- Proven artifact: Homebrew core GNU hello 2.12.3 Sonoma arm64 bottle,
  GPL-3.0-or-later, 11 regular files, 7 archive directories, 189,953 payload
  bytes. One additional directory is the implicit package parent. Source
  and per-platform official checksums:
  https://formulae.brew.sh/api/formula/hello.json
- Compressed digest: `90e62f2bc18a74b2ce845e6d5b6b53b96a11e3ce304b83e6278fd3ca0fbed922`.
  Decompressed TAR digest:
  `fd17fb5d50af1a973491d643c4283a3566e5de35170eba3b5e2ed8f2898d27df`.
  Gzip is deliberately decoded on the host. The guest harness rejects
  unsupported archive entry types, header checksum mismatches, malformed
  numbers, prefix fields, absolute names and dot/dot-dot path components.
  It is not a general `tar` or a transactionally safe untrusted installer.
- Limits: 31 created nodes, 80 KiB each regular file, 2.5 MiB reserved BSS
  for fixed slots, no deletion/reclamation, no persistence, no symlinks,
  no hard links, no rename, no package receipt/link transaction, no
  executable loading or mapping from the RAM subtree, no set-id bits
  imported. Permissions are checked within the intentionally root-only
  experimental backend. Creation modes have no general umask machinery;
  numeric owner/group, timestamps, xattrs and extensions are not imported.
- Positive/negative checks: mkdir nested, exclusive create, full write,
  fchmod, fstat, close/reopen, exact readback and EOF; wrong fd directions,
  EEXIST, ENOTDIR, overflow EFBIG, invalid buffer EFAULT without moving
  offset, sparse gap zeroing, and node ENOSPC. Default staging remains
  read-only; no in-tree files or live volumes are modified.
- Independent proof invocation with Kitsune's working Rust toolchain:
  `scripts/verify-bottle-deposit.sh /path/to/llvm/bin /path/to/qemu-system-aarch64`.
  The script fetches a public digest-pinned registry blob on the host and
  uses two offline QEMU guests with networking disabled and no attached
  disks. All fetched/generated artifacts go under `kernel/target/bottle`.
  A separate default-feature `cargo check --release` verifies no requirement
  to enable this flag outside the experiment.

Remaining realistic gates for genuine `brew install`:

1. General writable volume with durable transactions rather than this
   RAM profile or the exact-image-enrolled HFS writers; real atomic rename
   and replace, unlink/rmdir, links, metadata, locks, capacity accounting,
   scratch/cache separation, and failure recovery.
2. Guest HTTPS, verification and gzip/TAR support coupled to actual Brew
   orchestration, formula dependency selection, receipt generation and link
   handling. The harness intentionally bypasses that orchestration, not
   because it is already working.
3. Safe executable image provenance and owned snapshots from writable
   storage, with real upstream ABI coverage. The exact bottle's executable
   is arm64 Mach-O with `/usr/lib/dyld`, `/usr/lib/libiconv.2.dylib` and
   `/usr/lib/libSystem.B.dylib` load commands. No execution of that
   executable is claimed here.

The executable's Mach-O contains LC_DYLD_CHAINED_FIXUPS and
LC_DYLD_EXPORTS_TRIE, plus 53 unique undefined symbols in its symbol table.
Import examples include the three iconv entry points, Darwin rune-locale
and multibyte/wide-character functions, formatted stdio, and thread-safe
stdio locking. That is a file-level inspection, not a claim that all 53
imports are absent or already satisfied.

Verified on both QEMU CPU profiles: 261 probe syscalls, zero unimplemented,
zero probe EL0 faults, exit 0, full baseline VFS PASS, and idle. The boot
self-tests intentionally exercise architectural traps independently of the
archive probe.
