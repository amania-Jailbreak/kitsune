# Isolated HFS+ executable boot proof

This opt-in ordinary EL0 path runs a thin, static AArch64 Mach-O from the
mounted read-only HFS+ root. It isn't PID 1, an installed system boot, dynamic
linking from disk, or general-purpose execution of Apple media. The reader
retains all limits and refusal rules in [HFSPLUS_ROOTFS.md](HFSPLUS_ROOTFS.md).

Explicit `KITSUNE_HFSPLUS_MAIN=/absolute/ascii/path` also requires the Cargo
feature `experimental-hfsplus-root`; staged payload and init modes are
incompatible. On a successful mount, the loader resolves only an HFS+
regular file with an execute bit, reads at most 512 KiB into owned pages, and
rejects unsupported load commands, dynamic dependencies/relocations, a
non-executable entry, or a writable executable segment. The owned storage
is released before entering EL0. No staged fallback is attempted.
Credentials are the existing fixed ordinary process identity.

From `kernel/`, where the project ARM64 linker and compiler are available:

```sh
mkdir -p target/hfs-el0
rustc --edition=2021 --test tests/hfsplus_host.rs -o target/hfs-el0/seed
KITSUNE_HFS_ROOT_FIXTURE="$PWD/target/hfs-el0/ascii-seed.hfsplus" \
  target/hfs-el0/seed export_fixture_if_requested
python3 tests/make_hfs_el0_probe.py target/hfs-el0/disks target/hfs-el0/ascii-seed.hfsplus
env -u KITSUNE_PAYLOAD_DIR -u KITSUNE_PAYLOAD_MAIN -u KITSUNE_BOOT_INIT \
  -u KITSUNE_ORDINARY_SUPERVISOR KITSUNE_HFSPLUS_MAIN=/z-probe \
  CARGO_TARGET_DIR=target/hfs-el0/build \
  cargo build --locked --release --features experimental-hfsplus-root
qemu-system-aarch64 -machine virt -cpu max,pauth-impdef=on -nic none -nographic \
  -global virtio-mmio.force-legacy=false \
  -drive if=none,id=rootdisk,format=raw,readonly=on,file=target/hfs-el0/disks/runnable.hfsplus \
  -device virtio-blk-device,drive=rootdisk \
  -kernel target/hfs-el0/build/aarch64-unknown-none/release/kitsune-kernel
```

Use `-cpu cortex-a72` for the baseline ARMv8 profile. Expected results include
`stage=absent`, the disk-only `[hfs-el0]` marker, and exit status 37 from 9
traced calls without an unimplemented call or user fault. To test refusals,
replace the image with `missing`, `no-execute`, `wrong-format`, `dynamic` or
`bad-entry` (each with suffix `.hfsplus`), and verify there is no `[hfs-el0]`
marker. QEMU must open the fixture read-only; the builder only writes fresh
synthetic copies of the original read-only test seed.
