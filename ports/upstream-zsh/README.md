# Separately built upstream zsh for the Kitsune bring-up

This directory contains a build recipe, not zsh itself. The source and the
built package live outside this Git checkout. Build the
[official zsh 5.9.2 release](https://www.zsh.org/mla/announce/msg00136.html)
rather than copying a stock macOS `/bin/zsh`. The recipe verifies the exact
archive SHA-256 and retains the upstream `LICENCE` alongside the executable.
It does not run `make install` or copy the upstream function directory.
Review [upstream licensing](https://github.com/zsh-users/zsh/blob/master/LICENCE)
before distributing anything. This repository does not redistribute a zsh
binary, an SDK, or Apple runtime libraries.

## Build the Darwin ARM64 application

On an Apple Silicon Mac with the native command-line build tools and a
Python providing `tarfile.data_filter`, download the unmodified
[`zsh-5.9.2.tar.xz`](https://www.zsh.org/pub/zsh-5.9.2.tar.xz). From the
Kitsune checkout:

```sh
python3 ports/upstream-zsh/build.py ~/Downloads/zsh-5.9.2.tar.xz ~/kitsune-zsh-build
```

The output directory must not exist, and must be outside the checkout.
`package/bin/zsh`, `package/LICENCE`, `package/build-info.json` and
`package/imports.json` are created only after building real upstream
source and running two native smoke tests. The compiler uses the SDK
installed on that Mac as a build input, without copying it into the package.
This produces an upstream **Darwin** application, not the Apple-supplied
binary and not proof of compatibility with Kitsune. The version and binary
hash tie later results to the correct candidate.

The deliberately small [configure profile](https://raw.githubusercontent.com/zsh-users/zsh/zsh-5.9.2/INSTALL)
disables dynamic zsh modules, multibyte handling, optional PCRE/cap/gdbm
support, and global startup files. Dynamic zsh modules are distinct from
Mach-O linkage: `--disable-dynamic` does not remove libSystem or the
terminal library. Even this noninteractive build needs the real terminal
library with `tgetent` per the
[release configure interface](https://raw.githubusercontent.com/zsh-users/zsh/zsh-5.9.2/configure.ac).
For a host control on Linux, select `--mode host-control` and if necessary
`--term-lib tinfo` with the development linker configuration for that host.
Its ELF output is never a Kitsune guest candidate.

## Cross-build from Linux

On a Linux x86-64 host, the same recipe can cross-build with Zig 0.15.2 and
a separately built Darwin ARM64 ncurses terminal library. The terminal
prefix needs `lib/libtinfo.a`, the headers under `include`, and the upstream
license at `share/doc/ncurses/COPYING` (or pass `--terminal-license`).

```sh
python3 ports/upstream-zsh/build.py --mode cross-darwin \
  --zig "$ZIG" --terminal-prefix "$DARWIN_TINFO_PREFIX" \
  ~/Downloads/zsh-5.9.2.tar.xz ~/kitsune-zsh-cross
```

The resulting package also preserves the terminal library notice. It has
no native smoke results because the build host cannot execute Darwin
Mach-O binaries. It does not package a terminal capability database;
prepare one separately for any later interactive console test.

## Gate before a Kitsune boot

Use a separate curated test root, not a mounted Mac system. Audit the
new binary's **own** dependencies against it, rather than the dependencies
collected from the Apple-supplied zsh:

```sh
python3 scripts/check-zsh-import-coverage.py ~/kitsune-zsh-build/package/imports.json "$KIT_TEST_ROOT"
```

The comparison is a preflight, not proof of a compatible ABI. Once the
required libraries are staged with the exact install names, put the
separately built ARM64 zsh in the test root's `bin/zsh` without tracking
the binary. Configure an explicit payload, not the kernel's default
test program:

```sh
cd kernel
KITSUNE_PAYLOAD_DIR="$KIT_TEST_ROOT" \
  KITSUNE_PAYLOAD_MAIN=/bin/zsh \
  KITSUNE_PAYLOAD_ARGV='["-f","-c","print -r -- kitsune-zsh"]' \
  cargo build --release --locked
```

A guest pass requires the genuine shell to emit the standalone
`kitsune-zsh` line and exit 0, plus a separate alternate-output/exit-23
control. Native smoke results are recorded separately. A Darwin tarball
build, Linux host pass, downloaded archive or fixture result alone never
marks the guest shell as working.
