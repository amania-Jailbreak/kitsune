# Independently built upstream zsh on Kitsune

This experimental profile is for the unchanged upstream 5.9.2 sources,
cross-built separately for Darwin arm64. It is not Apple's /bin/zsh and
does not use a copy of an Apple SDK, userland library or shared cache.
The test runtime and kernel changes are original compatibility code.

From the repository, with Clang, ld64.lld, Rust for aarch64-unknown-none,
Python and QEMU already available:

```sh
# First follow ports/upstream-zsh/README.md to create the external package.
sh ports/kitsune-runtime/build-upstream-zsh-runtime.sh \
  kernel/target/real-zsh-root /path/to/external/package /path/to/terminfo
sh ports/kitsune-runtime/build-zsh-test-images.sh \
  kernel/target/real-zsh-images kernel/target/real-zsh-root/rootfs
python3 ports/kitsune-runtime/check_upstream_zsh_qemu.py \
  --zero kernel/target/real-zsh-images/zero \
  --nonzero kernel/target/real-zsh-images/nonzero \
  --interactive kernel/target/real-zsh-images/interactive --ctrl-c
```

The third argument to the first script optionally selects the separately
built terminal database used by the test profile, which stages only its
`d/dumb` entry. The real test includes an input/output control: the complete
interactive success string is never in the characters typed, so mere TTY
echo does not count. A successful loader message, incidental serial text,
or an external host zsh run never counts as a successful guest command.

The profile uses original libc for the exercised APIs, a shared mapping
allocator and an actual QEMU serial TTY. It remains single-context.
Unhandled APIs, unsupported flags and unsupported fork/process models
fail rather than receiving substitute data. A positive builtin test
would not establish general CLI, external pipes, child-job interruption,
the stock macOS shell, or permission to share any Apple runtime binaries.

## Verified at this checkpoint

All three guests have the same externally built upstream binary. The
command controls print exact separate markers and terminate with statuses
0 and 23, with zero unhandled calls or EL0 faults. On both QEMU max/IMPDEF and
Cortex-A72, the interactive guest additionally echoed terminal input,
evaluated the encoded marker, and exited 0. A separate serial control
typed but did not execute a partial command, then sent Ctrl+C. The
terminal read returned EINTR, the incomplete command did not run, and
the shell evaluated a different command and exited 0.

This verifies interrupt recovery at the shell prompt, not Ctrl+C for an
external child or asynchronous interruption of an arbitrary computation.
