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

In QEMU, check identity, actual configuration I/O, the separate boot-service process and
its exit status, and both reported hardware deadlines. Normal init remains
resident. There are four negative fixtures:

| `build.py` option | Expected result |
| --- | --- |
| `--fault config` | PID 1 starts, rejects malformed configuration and exits 91; no readiness marker |
| `--fault missing-init` | Kernel build rejects the missing exact path, even when another executable exists |
| `--fault bad-init` | Kernel admission rejects the selected non-Mach-O data without falling back |
| `--fault missing-job` | Spawn reports ENOENT; PID 1 exits 93 without reaching readiness |

The fixture uses the observed **relative** targets `private/etc`,
`private/tmp`, and `private/var`. The project-only configuration is neither
a LaunchDaemon plist nor a claim of full macOS RootFS parity.

## Scope

PID 1 starts one configured static Mach-O and uses blocking `wait4` to
recover its status. It stays resident if the job exited successfully. The
kernel schedules one live or uncollected child of PID 1 at a time. Parent and
child have distinct PIDs, roots, mutable memory, file descriptor tables and
image state. The child receives the requested argv/environment and inherits
the working directory and console. The scheduler is cooperative: spawn
makes the child runnable; a blocking wait runs it, while WNOHANG does not.
A failed status copyout leaves the exit record available for retry.

Supported calls: raw Darwin-shaped `posix_spawn` #244 with a null descriptor,
and `wait4`/its nocancel form with a positive PID or -1, zero or WNOHANG, and
no resource usage output. Only staged, static images are admitted. There is
no general `fork` or `execve`, non-console descriptor inheritance, process
groups, signal/job control, arbitrary concurrency, automatic restart, real
plist handling, service launch via XPC, or Mach namespace inheritance. These
restrictions are Kitsune choices, not statements about Darwin.

## Independent lifecycle check

Generate an independent synthetic parent/child with
`python3 -B kernel/tests/make_child_lifecycle_probe.py kernel/target/child-check`.
Boot its `rootfs` with `KITSUNE_BOOT_INIT=1` as above. Unlike normal launchd,
this test parent exits with status zero after all six rows pass. It proves
distinct identity, accurate argv/environment, two independent values at the
same guest virtual address, WNOHANG vs ECHILD, and the ordering across
an invalid status destination, successful retry, and repeat wait. A second
child exits 42 during a blocking wait through syscall #400. Both exits are
reported as exactly `0x2a00` without writing adjacent sentinel words.

The [spawn/wait behavior-only specification](../../specs/56_darwin_child_lifecycle.jsonl)
was derived separately from a pinned public XNU release. The implementation
uses the specification, not reference source. The source revision is not a
measurement of the reference Mac.
