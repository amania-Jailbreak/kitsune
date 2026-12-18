# HFS+ as the Kitsune system volume

Status: read-only parser, boot probe and opt-in experimental read-only root mount.
The planned default for a valid installed system is a **read/write HFS Plus root**
at `/`. A RAM tree is only a deliberate recovery/bring-up configuration.

## Scope and provenance

The format source is Apple's public [TN1150](https://developer.apple.com/library/archive/technotes/tn/tn1150.html).
The geometry, allocation and record decoder are original Rust. Host tests create
a deterministic, original raw image, not a vendor filesystem or binaries. The
parser is no_std and uses caller-owned scratch. The boot probe only reads sectors
and cannot mutate the device. The normal boot probe does not mount it; the opt-in build enables the VFS mount below.

Current reader: plain H+ version 4; clean non-journaled and sector-aligned volume
span; extent bounds, overlap within a fork, special-file conflicts, and checked
allocation bits; catalog leaf chain with node/offset/count validation; immediate
children by CNID and ordinary data fork reads through eight inline extents.
Explicit exclusions: dirty/incorrectly unmounted, journaled, wrapped, HFSX,
extent overflow, resource fork access, POSIX name lookup, complete B-tree
validation, file ownership semantics, alias/hard link/symlink/device semantics,
compression and xattrs. It should not be used as a general-purpose fsck or to
infer that arbitrary Apple media is safe to mount. The probe doesn't log file
contents. A successful normal QEMU boot is distinct from a successful HFS probe.

## Milestones for the default root volume

1. **Mount and read**. Block API must expose geometry, read, write, flush and
   errors; choose an explicit partition span from boot metadata. Detect candidate
   disks without writes and reject ambiguity. Validate primary and alternate
   headers, startup flags, supported feature policy, volume allocations,
   reachability/ownership of catalog and overflow nodes and all reserved blocks.
   Resolve names by HFS Plus's specified Unicode normalization, comparison and
   ignorables; keep original UTF-16 values on disk. Separate VFS path encoding and
   Unicode lookup. Preserve CNID identity across lookup and open; make getdents
   resume with a safe cursor. Map BSD UID/GID/mode and enforce credentials. Test
   requested Darwin layout using the project-owned image builder. Add a kernel
   readonly `/` acceptance boot with `/sbin/launchd` loaded from disk, not a RAM
   overlay or a payload baked into the kernel.
2. **Metadata editors on disposable images**. Write bounded allocation bitmap
   and B-tree editors, including header/map nodes, leaf/index split/merge, catalog
   folder/file + thread pairs, parent valence and CNID/header counters. Overflow
   indexes must map (CNID, fork type, logical start block), including append and
   removal of overflow extents. Verify reads via independent toolchain and run
   platform fsck in check mode on generated copies. Cross-check set bits against
   allocated extents and ensure the allocator never uses reserved blocks.
3. **Explicit experimental nonjournal mode**. Gate behind a boot option on
   blank/project-generated copies only. Mark dirty and flush before editing;
   data before publication of newly allocated blocks, flush before metadata makes
   data visible, unlink metadata before returning old blocks to the allocator.
   Do not clear the dirty bit unless both headers and all updates have been
   flushed and shutdown is orderly. A crash or failed flush leaves a dirty
   volume rejected on next boot, not silently treated as a usable root.
   Refuse unsupported journal/replay semantics, compression, hard links and
   inconsistent volume geometry rather than force-mount or fake success.
4. **Journal and durable operations**. Implement and validate the documented
   recovery protocol before general/default use. With stable reads, snapshot
   mutations into bounded metadata transactions and validate destination ranges.
   Record and flush the committed transactions before overwriting home metadata.
   Replay only verified committed transactions, then checkpoint with correct
   barriers; test replay idempotence and reject malformed/unsupported journals.
   Data ordering is separately enforced; metadata replay alone is not data
   atomicity. Honor the device flush contract, fail read-only after a permanent
   write error, and never claim durability from successful in-memory return.
5. **VFS integration acceptance**. Exercise mkdir and create, write past EOF with
   zero-filled gaps, overwrite/truncate, same/cross-directory rename and replace,
   unlink open files, rmdir, and chmod/chown-via-permissions. Scope initially to
   supported regular files/directories. Graceful reboot the same image and
   demonstrate names, exact file data, UID/GID/mode, free space and invariants all
   persist. Use Unicode collision, space exhaustion, 8→9 extents, node split,
   read-short, and damaged-record cases. Interrupt each journal commit boundary
   on disposable image copies; verify recovery yields a coherent before/after
   state or an explicit refusal. No success claim until QEMU + independent
   on-disk validation pass.

## Reproducing the proof

From the kernel directory, use the installed Rust compiler and local QEMU:

```sh
rustc --edition=2021 --test tests/hfsplus_host.rs -o /tmp/kitsune-hfsplus-tests
KITSUNE_HFS_FIXTURE=/tmp/kitsune-hfsplus.img /tmp/kitsune-hfsplus-tests
cargo build --release --offline
qemu-system-aarch64 -machine virt -cpu max,pauth-impdef=on -nographic -net none \
  -global virtio-mmio.force-legacy=false \
  -drive if=none,id=rootdisk,format=raw,readonly=on,file=/tmp/kitsune-hfsplus.img \
  -device virtio-blk-device,drive=rootdisk \
  -kernel target/aarch64-unknown-none/release/kitsune-kernel
```

Look for `[hfsplus] HFS-1: PASS root catalog entries=1` and
`[hfsplus] HFS-2: PASS deterministic fragmented read`. These are parser and
device-read milestones, not evidence that the volume was mounted or writable.

## Opt-in experimental root mount

Build with `cargo build --release --offline --features experimental-hfsplus-root`.
Export the ASCII fixture by running `KITSUNE_HFS_ROOT_FIXTURE=/tmp/kitsune-hfs-root.img /tmp/kitsune-hfsplus-tests` and use that as the QEMU read-only drive in the above command. Test criteria are `VFS-DIR: PASS`, `VFS-READ: PASS` and `VFS-REFUSE: PASS`. The demo opens the HFS-only sentinel through the ordinary VFS open backend and closes the descriptor after verifying bytes; the syscall transport from an EL0 payload is not part of this test. Wrong, unclean/journaled, unsupported Unicode/metadata, or write-enabled devices are not mounted and retain the staged recovery tree. Without the feature, default boot behavior is unchanged.

The mount's initial policy caps checked catalog entries at 64, accepts only ASCII names with ASCII case-insensitive lookup, uses CNID-backed object identity and reports separately coded BSD permission bits. UID/GID and permission enforcement, symlinks, Unicode normalization, hard links, typed devices, backed executable loading and mmap are not provided by this experimental mount. VFS reads from the same device; data isn't copied into the staged RAM root. It is not a substitute for the planned durable HFS+ system volume.

The first safe writer milestone is a separate `WriteDevice` API that admits only
explicitly opted-in disposable project fixture media, negotiates virtio block
FLUSH, checks write and flush completion, and never touches the root candidate
presently selected by ordinary boot. Prove ordering and error handling in a
fault-injection host adapter and verify the dirty-bit-first protocol and refusal
on interruption on a copied image in QEMU before invoking catalog or bitmap
mutation. Do not even build this writer into the normal boot until the read-only
and writable paths are separately gated.

## Disposable one-sector writer proof

The separate `experimental-hfsplus-writer-test` feature does not turn the VFS root
into a writer or permit ordinary media. Build a writer kernel in a separate
target directory and copy (do not move or overwrite) the fixture exported by
`KITSUNE_HFS_WRITER_FIXTURE` to a disposable path. The boot test compares every
byte of the candidate with the reference before authorizing a write. It refuses
read-only devices, non-enrolled bytes and devices without negotiated FLUSH.
Boot only that disposable copy with a raw virtio drive (`cache=writeback` for
the QEMU test); do not give the writer kernel any real disk.

One same-size asset update lasts across QEMU processes. The writer negotiates
the virtio FLUSH feature, waits for each completed request and uses this order:
primary dirty header → flush → data sector → flush → clean primary header
with new write count → flush. It does not change the alternate header since the
special forks did not move or resize. The host fault harness fails each individual
write/flush before operation side effects and checks stable state and fail-stop
sequencing; it does not model torn hardware sectors or replay. Use a second
kernel built with `experimental-hfsplus-root`, without the writer feature,
to boot the updated image read-only. Confirm `WRITER-REBOOT: PASS` after an
ordinary path open plus descriptor read and verify changed bytes independently:
primary last-mounter ID and write counter, and the three bytes of the second
data extent. No catalog key, allocation or extent geometry changes here.

The next general write scope is a disposable-image allocator + catalog transaction
for new files, with an explicit volume lock/device identity, allocation/free
invariants, and independent check-only fsck. Recovery-capable native journal
transactions are still required before using writable HFS+ as the standard root;
this nonjournal fixture proof neither implements nor substitutes for them.

## Catalog-derived bounded overwrite

A subsequent fixture-only test takes a regular CNID, offset, bytes and an optional
POSIX mode. It no longer embeds the target file's sector or expected original
payload. The parser locates the data extent and on-disk catalog mode field,
rejecting growth, section crossings, locked/special files, insufficient ownership,
overflow extents, overlaps with system or other file forks, and any write that
would cross a 512-byte sector. Data and catalog sectors are separately flushed
under the dirty flag before clean metadata is published. The smoke test verifies
the data and mode after read-only reboot. Invalid offsets and faults abort
without publishing success; production media still cannot enroll. It supports
neither arbitrary/multisector pwrite nor truncate, directory mutations, or
crash-recovery by journal. Those require separate transactional VFS work.

## Preallocated EOF resize (no block transfer)

The `experimental-hfsplus-truncate-test` writer feature extends the disposable
proof with a bounded change of regular-file logical EOF. It retains all existing
allocated blocks and both fork extent maps. Its authorizer checks data/resource
and special-file ownership and the physical allocation map, then rejects an EOF
past allocated bytes, unsupported fragmentation, overflow metadata, partial
catalog EOF fields and more than eight touched sectors. The smoke test first
refuses 1,025 bytes on a 1,024-byte preallocated fork, proving refusal before
it authorizes a separate 515→510 shrink on the same enrolled bytes.

The transaction pre-reads all target sectors, flushes the dirty marker, zeroes
the complete removed/added interval (including a noncontiguous extent boundary),
flushes zeroes, writes and flushes logical EOF, then writes and flushes a clean
primary header. In a crash-interrupted write, an old EOF may coexist with partly
zeroed data; the on-disk dirty marker deliberately prevents remount, and this
is not journal-based rollback. Live write/flush failures stop further changes.
The alternate volume header, allocated block count, free count, fork extent map,
and allocation bitmap stay untouched. A target requiring release or allocate
is refused; unused but still owned blocks remain charged to the file.

The host harness also verifies extension to allocated capacity reads as all-zero
new bytes, and failure before each write or flush either leaves original stable
bytes (before the dirty marker is stable) or leaves a stable dirty volume that
the normal reader refuses. On a disposable QEMU copy, check `RESIZE-BOUND: PASS`
and after reboot without the writer feature check `RESIZE-REBOOT: PASS`.

Remain separate: (1) create/rename/delete catalog record and thread/index updates,
including Unicode rules and directory counts; (2) bitmap allocator plus overflow
extent insertion/deletion with free-space and ownership validation; (3) geometry-
aware journal durability/replay and fault testing, then standard RW root. Bounded
resize adds none of these paths and isn't bound to the VFS truncate syscall.

## In-place same-parent rename test

`experimental-hfsplus-rename-test` adds a fixture-only catalog mutation without
allocating, moving, or rebuilding records. Target: a regular, unlocked file
with a verified thread record and valid parent; single catalog leaf that is
also the B-tree root; bounded ASCII subset; identical UTF-16 byte length and
unchanged position in the leaf order. The planner validates original and
proposed ASCII-case-folded (parent CNID, name) order. This rejects duplicate
case-insensitive names or a new key that would have to move. A new key with
a different length, multi-node tree, unsupported encoding, stale thread,
invalid parent, or edit crossing a sector is not processed. The new file key
and the thread's stored name change together under a dirty-first,
flush-before-clean transaction; the HFS+ file ID, parent ID, fork records,
data, bitmap, and alternate header are unchanged. No crash atomicity is
claimed: if interrupted before finishing, the dirty volume is refused.

Build separate writer/read-only kernels as above. Run the rename writer on an
exact enrolled copy; it first rejects an oversized replacement name, then
renames `/sentinel.txt` to `/renamed0.txt`. On independent read-only reboot
the new name must reach the same CNID and data, the old name must return ENOENT,
and root enumeration must show the replacement. The host compares the
updated raw catalog record and thread independently, and covers malformed
thread metadata, case collisions, unchanged-position enforcement, and each
single-sector transaction interruption point. This is not a VFS rename
syscall implementation. Remain: record repacking, Unicode collation,
relocation/split/merge and parent moves/replacement, create/delete, bitmap
updates, and a journal/recovery design for production writable mounts.

## Empty file create/unlink leaf proof

Two experimental kernels (`experimental-hfsplus-create-test` /
`experimental-hfsplus-unlink-test`) are distinct. The creation kernel accepts
only the enrolled original image and adds the empty `/empty.txt` with CNID 17.
The unlink kernel accepts only the independently generated byte-exact result
of that transaction. It removes both catalog records and leaves nextCatalogID
at 18 instead of making CNID 17 available for reuse. Both update the parent
folder valence, B-tree leaf-record count and primary volume file count. The
original entry, payload, bitmap, free count and alternate header are unchanged.
Nothing allocates or releases data blocks.

The small ASCII single-root-leaf editor checks key uniqueness, order,
file/folder counts, thread back-references, ID ownership, parent valence,
node offsets and space needed to repack records and the offset table. It
refuses nonempty removal and a change that would need a leaf split. No
cross-directory changes, nonempty deletion, date updates, Unicode normalization,
block allocation, B-tree rebalance or journal support. Dirty-first/FLUSH applies
to the edited leaf, B-tree header sector and clean primary publication. A failed
operation is not recovered or replayed: a stable dirty header prevents mount.

Test only on a disposable raw image copy. Generate expected raw images with
`tests/make_hfsplus_empty_reference.py <original> <created> <unlinked>`;
compare the actual images after separate writer boots and reboot each read-only
with `experimental-hfsplus-root`. Logs must show `EMPTY-CREATE-REBOOT: PASS`
and `EMPTY-UNLINK-REBOOT: PASS`. This exercises real catalog record
insertion/removal but is not wired to the VFS create/unlink syscall paths.

## Ordinary EL0 VFS write, one enrolled disposable transaction

Build `experimental-hfsplus-vfs-write-test` as a separate guest. It will not
widen any other build's mount policy. During its original self-test only,
exact byte enrollment plus a writable backend advertising negotiated virtio
FLUSH enables a one-shot mutation of a single existing regular CNID 16
(`/sentinel.txt`). This is a short supervised window: one root state owns the
transport, only the accepted file can have a writable open, the first
committed write consumes the authorization, and uncertain I/O permanently
poisons data access in that mount. After the probe, no writable authorization
can remain. Non-enrolled writable transports are not mounted; valid
non-enrolled read-only media are mounted read-only and writable open returns
`EROFS`. An access mode incompatible with the descriptor returns `EBADF`.

The proof enters EL0 with an original mapped PIC test and issues real Darwin
arm64 `svc` calls: read-only/write-only open modes, close, lseek, a range error
that does not advance the cursor, same-length write to the checked sector,
observer lseek position, close, a second writable open that fails with EROFS,
and reopening and reading the updated bytes. The writer uses dirty-first
flushes and updates clean header bookkeeping only after data flush. Boot a
disposable copy a second time with only `experimental-hfsplus-root`; verify
`EL0-WRITE-REBOOT: PASS` and independently compare all disk bytes against the
original (only the three target bytes, writer version and write count change).

This is a real descriptor-path VFS write, not a general writable root or a
normal-user setup. There is no unprivileged UID/GID access policy, buffering,
multi-sector mutation, fd fsync lifecycle, allocation, native journal or
on-disk executable loading in this profile. The temporarily writable root is
never enabled by default or exposed to a later init. Other experimental
catalog and resize transactions remain fixture probes, not syscall handlers.

## Allocate one genuine data block for the empty fixture file

The separate `experimental-hfsplus-alloc-test` kernel accepts only the
independently enrolled empty-file creation result from the previous phase.
Its allocator reconstructs ownership from reserved blocks, special forks and
each inline catalog data/resource fork and rejects disagreement with the real
on-disk allocation bitmap. It also checks reserved bits, overlapping ownership,
allocation geometry, out-of-profile special/overflow forks, and exact
agreement between the free counter and clear bits. This first proof requires
512-byte blocks, a volume bitmap that fits in one sector, an ordinary empty
file (CNID 17), and a catalog fork record that can be edited within one sector.

The transaction chooses one actually free block (21 in this fixture); before
writing it prepares the zero-padded sector, claim bit and catalog EOF/extent
changes. With a stable dirty primary header it writes and flushes data first,
then marks/flushes the bitmap, publishes/flushes the extent metadata, and
finally publishes and flushes a clean primary header with free blocks minus
one, updated allocation hint and write count. The alternate header and all
other catalog records are unchanged. The failure harness inserts an error
before every write and flush; on reboot it expects either original clean
state or rejection of dirty partial updates, not replay. An oversized payload
is refused before the boot test writes its bounded message.

Use only a disposable raw copy, and compare resulting bytes with
`tests/make_hfsplus_alloc_reference.py <enrolled-created-image> <expected>`.
Reboot the copy with the read-only kernel (no allocator) to verify
`ALLOC-REBOOT: PASS` through VFS. This allocator is a one-block boot fixture
test, not a multi-block allocator, ordinary write growth, truncate release,
free-space recovery, generalized writable mount or native journal. Remaining:
reclamation, overflow and multi-extent/bitmap updates, kernel VFS integration
of allocation, and durable recovery semantics.

## Read-only legacy journal audit gate

The `experimental-hfsplus-journal-audit` feature only proposes replay steps;
its device type has no write operation. A recognized journaled H+ volume is
inspected then **always refused as a mount** (including a structurally empty,
clean journal). It never clears dirty flags, advances pointers, repairs a
volume or supplies approval to the experimental writers.

The bounded profile independently implements the public Apple TN1150 disk
format: recognized HFSJ last-mounter, internal initialized Journal Info Block,
512-byte device sectors, nonoverlapping reserved/allocated journal geometry,
both journal byte orders, declared ring size, 44-byte legacy header checksum,
and 32-byte block-list checksums with continuation. Bounds are checked on
the active circular stream and every source/destination; home ranges cannot
overlap the journal, JIB, volume headers or ordinary data, and must lie within
declared inline system metadata. Repeated targets within one transaction and
truncated continuations are rejected. Unknown extensions, alternative devices,
unrecognized flags or format and broader destination geometry are rejected.
Header checksums do not authenticate payload or all block descriptors; no
claim of general macOS journal compatibility, filesystem consistency or
native replay is made. Not validated on vendor-generated disk images.

Generate independent original recordings with
`tests/make_hfsplus_journal_fixtures.py <ASCII-root-fixture> <image-directory>`;
they contain on-disk HFS+ journal file/thread records, allocation bits,
a JIB and journal bytes, not a synthetic substitute for the format. Run
`KITSUNE_HFS_JOURNAL_DIR=<image-directory> ./hfsplus-host-tests`. The
pending fixtures represent old home metadata with a new catalog sector in
the ring; the separate clean reference has that sector at home. Compare
only the bounded proposal with that independent after-image, including
wraparound of the list header and payload. QEMU uses raw, read-only copies
and reports `VALID-PLAN` or `REFUSED`; verify hashes remain unchanged.
Negative fixtures cover checksums, allocation claims, incomplete lists,
duplicate/self/non-metadata destinations, and unsupported JIB flags.

Next gates before a journaled writable root: authoritative feature/version
compatibility, sufficient destination and payload validation, a separately
opted-in writer for verified mutations and recovery, and crash/reorder/torn
write tests with replay idempotence, writeback failure handling and independent
disk-checker validation. This milestone starts that path without applying a
plan or enabling mounting of dirty media.

## Enrolled one-transaction replay after full post-image validation

The separate `experimental-hfsplus-journal-replay-test` feature demonstrates
durable replay only on exact byte references for one original BE fixture:
pending (old home), home already flushed (same active journal), and finished
(no pending journal entries, primary still dirty). Other images, including
valid wrapped legacy fixtures, are ineligible. The ordering audit feature
without this replay feature still has no write path.

A replay source must first match a full independent enrollment and the audit
must return exactly one metadata sector in one complete block list. An
in-memory read-only overlay replaces the home sector and proposed journal
header, then compares all 64 KiB against the independent expected final image.
The overlay must itself audit with no pending transactions and still-dirty
volume state **before any write is submitted**. Thereafter write the home
sector, wait for acknowledged virtio FLUSH, write the journal checkpoint
(start advanced to end and header checksum updated), then FLUSH again. Do not
clear the volume dirty bit or install a mount. A subsequent run on the
independently enrolled finished state returns already-checkpointed without
writing. Torn or out-of-order hybrid images are rejected with no writes.

Use `tests/make_hfsplus_replay_reference.py <journal-fixture-dir>` to produce
independent raw home-only/finished references, based on the already separate
clean-after metadata fixture. Write tests only on disposable copies. Check
a first run and a simulated stable-home restart against the full independent
finished image, then run the replay kernel again and verify hashes stay
unchanged. A separately built read-only audit guest must report zero pending
transactions but still refuse mounting. Host failure injection covers failure
before every write and FLUSH: the visible persistent snapshot is the original
or exact home-only state, so restart can reapply safely. This is not a
physical power-cut simulation or native crash repair: broader formats,
arbitrary transactions, device failure models and production mount policy
remain unsupported. Replay does not validate and clear the filesystem's
global dirty state.
