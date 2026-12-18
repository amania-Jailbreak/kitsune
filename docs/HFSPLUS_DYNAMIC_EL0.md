# Experimental dynamic Mach-O from HFS+

The optional `experimental-hfsplus-root` feature and
`KITSUNE_HFSPLUS_MAIN=/z-probe KITSUNE_HFSPLUS_DYNAMIC=1` jointly enable native
dynamic launch from the immutable HFS+ root. Without the second setting, the
[static profile](HFSPLUS_STATIC_EL0.md) still rejects dynamic executables.

The first profile is deliberately narrow: thin ARM64, one classic
`/usr/lib/libSystem.B.dylib` dependency and `/usr/lib/dyld` as its linker.
Executable and linker must each be executable regular HFS+ files; Mach-O type,
linker identity, and native entry are checked before mapping. The native
Kitsune dyld validates the disk library and binds the executable's imports.
No staged payload or alternate linker/library is consulted. Inputs are
bounded at 512 KiB per file. Temporary kernel-owned frame buffers are dropped
before starting dyld, and an HFS mapped-file snapshot is never writable or
executable, even through later `mprotect`. In this mode dyld copies library
segments to separate anonymous mappings and applies each segment's
protection to the copy. No write-back, shared maps, fixed replacement, general
application loading, Apple dyld, or arbitrary filesystem support is implied.

To stage the original proof, first generate the synthetic
`target/hfs-el0/ascii-seed.hfsplus` as described in the static proof. Then
from `kernel/`:

```sh
sh ../ports/kitsune-runtime/build.sh io target/hfs-dynamic/runtime
python3 tests/make_hfs_dynamic_probe.py target/hfs-dynamic/disks \
  target/hfs-el0/ascii-seed.hfsplus target/hfs-dynamic/runtime/rootfs
env -u KITSUNE_PAYLOAD_DIR -u KITSUNE_PAYLOAD_MAIN -u KITSUNE_BOOT_INIT \
  -u KITSUNE_ORDINARY_SUPERVISOR KITSUNE_HFSPLUS_MAIN=/z-probe \
  KITSUNE_HFSPLUS_DYNAMIC=1 CARGO_TARGET_DIR=target/hfs-dynamic/build \
  cargo build --locked --release --features experimental-hfsplus-root
qemu-system-aarch64 -machine virt -cpu max,pauth-impdef=on -nic none -nographic \
  -global virtio-mmio.force-legacy=false \
  -drive if=none,id=rootdisk,format=raw,readonly=on,file=target/hfs-dynamic/disks/runnable.hfsplus \
  -device virtio-blk-device,drive=rootdisk \
  -kernel target/hfs-dynamic/build/aarch64-unknown-none/release/kitsune-kernel
```

The fixture uses real imported functions to open and read from HFS+, checks
the documented partial-file zero fill, aligned offset and size limits, and
rejects mapping or protection escalation. It closes the FD, checks that the
private map still holds its bytes, unmaps the range, prints the disk-only
marker, and exits 43. Use `cortex-a72` for the baseline CPU. The
`missing-dyld`, `bad-dyld`, `nonexec-dyld` and `missing-libsystem` images
must be refused before entering EL0. All disks are disposable synthetic
fixtures; their content must stay unchanged across the QEMU launches.
