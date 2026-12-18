# Darwin CLI gates

## What counts as a shell result

The smallest real shell checkpoint uses a genuine Darwin-target zsh with a
recorded source/build, architecture and SHA. This may be a separately built
upstream binary, **not** the same target as the Apple-supplied one. Use a
curated, separate staging tree; do not put Apple binaries, SDK files, caches,
or separately licensed upstream code in this repository.

Run `/bin/zsh -f -c 'print -r -- kitsune-zsh'`. The loader must actually run
that binary and the parent must observe both its exact output and exit zero.
An alternate command and an explicit nonzero exit are controls against a
hardcoded success. Specify whether global `/etc/zshenv` is present; `-f` is not
a promise to suppress that file. See the
[upstream zsh startup-file contract](https://zsh.sourceforge.io/Doc/Release/Files.html).
No such real-shell result is claimed by the original CLI startup fixture.

To become a usable interactive CLI, add tests for a typed command, a named
external command created by the shell itself, `ls | wc -l`, and Ctrl+C
interrupting the foreground job without terminating the shell. TTY input
alone cannot satisfy that gate.

## Current launch prerequisites

- The project can load original stripped staged leaf libraries using Darwin
  export tries, including data symbols and zero-filled BSS. It cannot load
  arbitrary dependency graphs, cache-backed libraries, re-exports or TLV.
- The original startup profile supplies a bounded initial environment,
  direct standard-stream pointer exports, unbuffered stdio, core memory
  and allocation operations, and serial-terminal wrappers. It does not
  provide the Apple `FILE` binary layout, formatted I/O, locale, or all
  libSystem imports.
- The kernel provides standalone serial TTY ioctl and input tests. A general
  process/FD model for command spawning inside an ordinary shell, pipelines,
  signals, foreground groups, job control and PTYs are future gates.
- The recorded Apple zsh selects four dependency names. The current profile
  does not stage libpcre, libiconv or libncurses. Do not substitute empty
  libraries or export nonexistent behavior solely to make binding succeed.

For a private reference JSON from `collect-macos-zsh-metadata.py`:

    python3 scripts/check-zsh-import-coverage.py reference.json kernel/target/cli/rootfs

This compares recorded direct imports with the external definitions in a
curated root's AArch64 Mach-O symbol tables. A stripped symbol table is
reported as unobserved, not as an empty ABI. It does not execute a library
or claim interface semantics, correct slice selection, transitively loaded
libraries, re-exports or successful linking. Keep the reference file out of
Git unless independently approved.

## Reproduce the original integrated startup checkpoint

From the repository root with the documented native tools:

    mkdir -p kernel/target
    sh ports/kitsune-runtime/build-startup.sh kernel/target/cli
    cd kernel
    KITSUNE_PAYLOAD_MAIN=/usr/bin/libc-startup-probe \
      KITSUNE_PAYLOAD_DIR="$PWD/target/cli/rootfs" cargo build --release --locked

Boot it under QEMU. Its own success marker is
`kitsune libc: guest startup environ, stdio and tty PASS`. It observes the
inherited environment before mutation, directly binds the writable standard
streams, checks file vs TTY behavior, and leaves the zsh gate open. The
`no-env-startup` build predicate intentionally hides the project-private
initializer while retaining the same executable and exported data symbols;
the probe must refuse to report startup readiness.
