# Kitsune launchd bootstrap

This is a standalone, project-owned bootstrap, not the macOS launchd binary
or a port of its implementation. It uses the original Kitsune staging tree and
the documented BSD/Mach interface. Code is MIT OR Apache-2.0. The initial
[boot contract](spec/bootstrap.json) describes the current local behavior.

## Boot

From the repository root, with Clang, LLD, Rust and QEMU installed:

```sh
mkdir -p kernel/target
python3 ports/kitsune-launchd/build.py kernel/target/launchd-test
cd kernel
KITSUNE_BOOT_INIT=1 KITSUNE_PAYLOAD_DIR="$PWD/target/launchd-test/rootfs" \
  cargo build --release --locked
qemu-system-aarch64 -machine virt,gic-version=2,secure=off,virtualization=off \
  -smp 1 -cpu cortex-a72 -nographic -monitor none -nic none \
  -kernel target/aarch64-unknown-none/release/kitsune-kernel
```

The output directory must be new. If the programs have different names, set
`CLANG` and `LD64` when building the userspace tree. The kernel boot mode
forces the exact staged `/sbin/launchd` path and is not an alias for
`KITSUNE_PAYLOAD_MAIN`. Kernel diagnostics run before this first system
process; the diagnostics themselves can run other EL0 probes. Successful
system boot does not fall through to the old kernel idle marker.

In QEMU, check identity, actual configuration I/O and both reported hardware
deadlines. Normal init stays resident. There are three negative fixtures:

| `build.py` option | Expected result |
| --- | --- |
| `--fault config` | PID 1 starts, rejects malformed configuration and exits 91; no readiness marker |
| `--fault missing-init` | Kernel build rejects the missing exact path, even when another executable exists |
| `--fault bad-init` | Kernel admission rejects the selected non-Mach-O data without falling back |

The fixture uses the observed **relative** targets `private/etc`,
`private/tmp`, and `private/var`. The project-only configuration is neither
a LaunchDaemon plist nor a claim of full macOS RootFS parity.

## Scope

This checkpoint gives the kernel a real init role and confirms that it stays
resident after doing startup work. There is no process creation syscall
implementation here, no service launch/restart, no child reaping, no Mach
bootstrap namespace ownership and no XPC/launchctl compatibility. In
particular, `wait4` returning ECHILD is an explicit negative contract, not
evidence of implemented supervision. A later checkpoint must start a
separate child and collect its real exit status.

The next gate is defined in the [spawn/wait behavior-only specification](../../specs/56_darwin_child_lifecycle.jsonl).
It was derived on the specification side using a pinned public XNU release.
Only the ABI and testable behavior are recorded; that release was not treated
as a measurement of the reference Mac. The implementation side uses the
specification, not the reference source.
