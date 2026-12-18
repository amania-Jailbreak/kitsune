# Experimental HFS+ PID 1 and boot-service proof

`KITSUNE_HFSPLUS_INIT=1` with the Cargo feature
`experimental-hfsplus-root` loads **only** `/sbin/launchd` from the mounted
read-only HFS+ root. This is exclusive with both staged launch modes and the
ordinary HFS static/dynamic modes. An unavailable volume, missing file or
rejected executable never falls back to another image. The program uses the
existing resident **system-initialization** role (PID 1, PPID 0), not the
ordinary diagnostic launcher. Disk-only child spawn resolves, validates and
loads a static regular HFS+ executable under the same root. Its owned
temporary frame buffer drops before the new child executes; no pointer into
a transient disk buffer or the parent's user mappings crosses the root
switch. The existing init scheduler owns PID publication, context switching,
exit and wait.

The proof uses the original project-owned `ports/kitsune-launchd` bootstrap
and boot service. It does **not** copy or claim compatibility with Apple's
launchd. Dynamic init or HFS dynamic child exec, arbitrary launch plists,
general symlink/ownership behavior, write-back, and disk journaling are
outside this milestone. The fixture's existing configuration bytes are
placed at a real `/etc/kitsune/launchd.conf` rather than emulating the staged
symlink.

After exporting the synthetic ASCII seed in [the static
proof](HFSPLUS_STATIC_EL0.md), from the repository root:

```sh
python3 ports/kitsune-launchd/build.py kernel/target/hfs-init/userspace
python3 kernel/tests/make_hfs_init_image.py kernel/target/hfs-init/disks \
  kernel/target/hfs-el0/ascii-seed.hfsplus kernel/target/hfs-init/userspace/rootfs
cd kernel
env -u KITSUNE_PAYLOAD_DIR -u KITSUNE_PAYLOAD_MAIN -u KITSUNE_BOOT_INIT \
  -u KITSUNE_ORDINARY_SUPERVISOR -u KITSUNE_HFSPLUS_MAIN -u KITSUNE_HFSPLUS_DYNAMIC \
  KITSUNE_HFSPLUS_INIT=1 CARGO_TARGET_DIR=target/hfs-init/build \
  cargo build --locked --release --features experimental-hfsplus-root
qemu-system-aarch64 -machine virt -cpu cortex-a72 -nic none -nographic \
  -global virtio-mmio.force-legacy=false \
  -drive if=none,id=rootdisk,format=raw,readonly=on,file=target/hfs-init/disks/runnable.hfsplus \
  -device virtio-blk-device,drive=rootdisk \
  -kernel target/hfs-init/build/aarch64-unknown-none/release/kitsune-kernel
```

Expect PID 1 identity, real disk configuration I/O, service PID 2 and exit 0,
`[launchd] READY`, and survival of the second hardware deadline without
falling into the idle fallback. The positive launch remains resident. Also
run with `-cpu max,pauth-impdef=on`. Substituting `missing-init`,
`nonexec-init` or `bad-init` rejects it before EL0. Substituting
`missing-service` or `nonexec-service` lets PID 1 read its configuration, but
real spawn fails and init exits 93 with no readiness marker. All images are
disposable read-only fixtures.
