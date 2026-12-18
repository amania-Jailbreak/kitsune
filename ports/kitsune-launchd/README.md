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
kernel allows two live or unreaped children of PID 1. Parent and children have
distinct PIDs, page-table roots, mutable memory, FD tables and image state.
A child receives argv/environment and inherits the cwd and console. This is a
cooperative, single-CPU scheduler: spawn makes children runnable; a parent
blocking wait or a parent clock wait can run them; a future child Mach
deadline parks only that child. The machine waits on the actual timer when
nothing is runnable. WNOHANG does not run a child. A compute-bound child that
never exits or waits can still monopolize the CPU.
A failed status copyout leaves the exit record available for retry.

Supported calls: raw Darwin-shaped `posix_spawn` #244 with a null descriptor,
`wait4`/its nocancel form with a positive PID or -1 and zero or WNOHANG,
ARM64 `fork` #2 for the single-threaded PID 1 profile, `execve` #59 for its
running child, and positive-PID `kill` #37 for signal 0 and default
SIGTERM/SIGKILL. A fork copies supported private pages; successful child exec
keeps PID/PPID and replaces the image, and failed loading leaves the old image
untouched. Static images and the controlled classic-binding bootstrap
runtime are supported. There is no support here for process groups, signal
handlers or masks, non-console descriptor inheritance for fork/spawn,
arbitrary concurrency, real plist handling, XPC or Mach namespace inheritance.
These are Kitsune scope limits, not Darwin interface claims.

A configured `retries=0..3` (default 0) allows a failed **completed** job to be
restarted after a hardware deadline. Each attempt receives a distinct PID and
`KITSUNE_ATTEMPT`. A successful job never restarts, and failing spawn or wait is not retried.
Use `--background` to start an additional resident timer-driven job. The boot
service may fail and restart while that background process stays alive,
including during the retry delay; the background has its own PID and is
polled after readiness. This is not general daemon KeepAlive behavior.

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
and [fork/exec/signal contract](../../specs/57_darwin_process_control.jsonl) were derived separately from a pinned public XNU release. The implementation
uses the specification, not reference source. The source revision is not a
measurement of the reference Mac.

## Process-control and dynamic checks

Generate the independent fork/exec/signal fixture and build its root as the
boot-init payload:

```sh
python3 -B kernel/tests/make_fork_exec_probe.py kernel/target/fork-exec-check
```

The optional `--rollback-control` adds an image with an invalid entry after
segment mapping. The old child must continue on ENOEXEC before a later valid
exec replaces it. The test parent exits zero instead of remaining resident.

For a controlled dynamic boot service, build the original runtime I/O probe
and overlay its curated tree before building the kernel:

```sh
python3 ports/kitsune-launchd/build.py --program /usr/bin/io-probe kernel/target/dynamic-init
sh ports/kitsune-runtime/build.sh io kernel/target/dynamic-runtime
cp -R kernel/target/dynamic-runtime/rootfs/. kernel/target/dynamic-init/rootfs/
```

Set `KITSUNE_PAYLOAD_DIR` to the resulting dynamic init root. The original
loader calls a service that checks the forwarded arguments/environment and
independently exercises the mapped dylib. For a negative control, remove
only the generated `rootfs/usr/lib/libSystem.B.dylib` from a separate root.
No unmodified macOS binary or chained-fixup support is demonstrated.

For retry controls, build with `--job-test fail-first --retries 1` (a different
child succeeds), `--job-test always-fail --retries 2` (exactly three attempts),
or `--job-test always-fail` (one failed attempt, no restart).

To exercise actual background/foreground overlap with a retry:

```sh
python3 ports/kitsune-launchd/build.py --background --job-test fail-first   --retries 1 kernel/target/multi-service
python3 -B kernel/tests/make_multi_child_probe.py --capacity-control   kernel/target/multi-probe
```

Boot either root using `KITSUNE_BOOT_INIT=1` above. The production fixture
requires the background to remain alive while the startup service is
replaced and reaped. The independent fixture compares private state at
the same guest address, selective and any-child waits, parent/child Mach
deadlines, and rejection of a third pending child before consuming a PID.
