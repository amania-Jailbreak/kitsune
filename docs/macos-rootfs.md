# macOS-compatible root namespace

Kitsune targets the guest-visible namespace of a **specific macOS build**.
Using the same paths does not require copying macOS files. File placement,
node type, link text, and how a name resolves are separate from the filesystem
on disk and from the implementation installed at a path.

Apple documents the purpose of [/bin and the main filesystem domains](https://developer.apple.com/library/archive/documentation/FileManagement/Conceptual/FileSystemProgrammingGuide/FileSystemOverview/FileSystemOverview.html),
the [/private aliases for /etc and /tmp](https://developer.apple.com/library/archive/documentation/Porting/Conceptual/PortingUnix/io_porting/io_porting.html),
and the [APFS System and Data volume roles](https://support.apple.com/guide/security/role-of-apple-file-system-seca6147599e/web).
These documents do not provide an exact build-scoped manifest. The 26C62 cache
record in the repository anchors one candidate reference build, not a verified
root manifest. Do not describe firmlinks as POSIX symbolic links, infer their
targets from directory names, or treat a test tree as the entire macOS root.

## Staging and first shell acceptance

Set `KITSUNE_PAYLOAD_DIR` to a **curated test tree**, not a mounted macOS
system. Staging includes regular files, explicit directories and symlink
text. Absolute links resolve from the guest root and relative ones from the
guest link's parent. No host symlink target is opened by the staging walk.
This backend remains read-only and includes Kitsune test objects; its case
policy and mount semantics are not claims about the macOS System/Data pair.
APFS, firmlinks, physical device nodes, and writable data mounts are not
implemented by this change.

The initial shell checkpoint is a noninteractive builtin, not a login shell.
When a separately supplied zsh and compatible libraries are available in that
test tree:

```sh
cd kernel
KITSUNE_PAYLOAD_DIR="$PWD/target/test-root" \
  KITSUNE_PAYLOAD_MAIN=/bin/zsh \
  KITSUNE_PAYLOAD_ARGV='["-f","-c","print -r -- kitsune-ok"]' \
  cargo build --release --locked
```

The explicit program must name a staged regular file that is a runnable
Mach-O. It does not fall back to another executable if invalid. Arguments are
a JSON array of strings appended to the executable path; there is no shell
expansion. A real pass is the literal `kitsune-ok` plus guest status 0 from
the selected zsh. Trace any global `/etc/zshenv` lookup separately.

On the reference Mac, run `python3 scripts/collect-macos-zsh-metadata.py`. It
reports selected system paths, link targets from a whitelist, the OS/build,
the chosen slice, UUID/load commands and its imports. It reads metadata
locally and does not write or package the binary, an SDK, cached dylibs,
user directories or file contents in the report. Review the JSON before
sharing. This is a first-pass inventory, not a recursive manifest and not a
measurement of firmlinks or indirect dependencies. Record those separately
before claiming exact equivalence.

## Synthetic test (no macOS files)

Run `python3 kernel/tests/make_rootfs_probe.py kernel/target/rootfs-probe`
with Clang/LLD available, or set `CLANG` and `LD64`. Use the generated
`positive` or `negative` subdirectory as `KITSUNE_PAYLOAD_DIR` and the
same explicit main/argv shown above. In these trees **/bin/zsh is a test
fixture, not a shell**. On QEMU the positive image must pass the eight
`RFS-*` checks and exit 0. The negative image changes only the /etc target
and must fail that check and exit 91. The host-sentinel file is intentionally
outside both trees: its bytes must not appear in either kernel image.

## Reference zsh pointer formats (metadata only)

On the same reference Mac, run
`python3 scripts/macho_fixup_shape.py /bin/zsh` and share the JSON after review.
The script reads Mach-O structural metadata locally, reports all AArch64
slices with their CPU subtype and UUID (when present), and summarizes chain
formats and counts by approved segment name, bind/rebase and authentication
key/address-diversity class. It does not report pointer values, live
addresses, symbol names, raw chain words, instructions or file bytes.
An unknown format is explicitly unobserved. Pair this result with the OS
build and SHA from the earlier collector so different zsh builds are not
combined. The expanded `collect-macos-zsh-metadata.py` includes the same
summary when both scripts are present.
