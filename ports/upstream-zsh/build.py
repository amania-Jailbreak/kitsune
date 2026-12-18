#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Build upstream zsh separately, from a pinned local archive.

This recipe is part of Kitsune; upstream source and output package are not.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import runpy
import shutil
import shlex
import struct
import subprocess
import sys
import tarfile

VERSION = "5.9.2"
ARCHIVE = f"zsh-{VERSION}.tar.xz"
SOURCE = f"https://www.zsh.org/pub/{ARCHIVE}"
SHA256 = "36fa734374b44783582cec09bcd67822e2f992c779ec1624ab5596df078d2f81"
ROOT = Path(__file__).resolve().parents[2]
FLAGS = (
    "--disable-dynamic", "--disable-multibyte", "--disable-pcre",
    "--disable-cap", "--disable-gdbm", "--disable-etcdir",
)


def digest(file):
    state = hashlib.sha256()
    with file.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            state.update(chunk)
    return state.hexdigest()


def command(args, cwd, env, log):
    with log.open("ab") as f:
        subprocess.run(args, cwd=cwd, env=env, stdout=f, stderr=subprocess.STDOUT, check=True)


def extract(archive, out):
    if not hasattr(tarfile, "data_filter"):
        raise SystemExit("a Python version with tarfile.data_filter is required")
    with tarfile.open(archive, "r:xz") as tar:
        tar.extractall(out, filter="data")


def smoke(binary, out, log):
    home = out / "empty-home"
    home.mkdir()
    env = {"PATH": os.defpath, "LC_ALL": "C", "TERM": "dumb",
           "HOME": str(home), "ZDOTDIR": str(home)}
    cases = (
        ("print -r -- kitsune-zsh", b"kitsune-zsh\n", 0),
        ("print -r -- independent-marker; exit 23", b"independent-marker\n", 23),
    )
    results = []
    for script, stdout, status in cases:
        result = subprocess.run([str(binary), "-f", "-c", script], cwd=home, env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=20, check=False)
        with log.open("ab") as f:
            f.write(f"smoke: {script!r} -> {result.returncode}\n".encode("ascii"))
            f.write(result.stdout + result.stderr)
        if (result.stdout, result.stderr, result.returncode) != (stdout, b"", status):
            raise SystemExit(f"native shell smoke failed; see {log}")
        results.append({"command": script, "stdout": stdout.decode(), "exit": status})
    return results


def darwin_imports(binary):
    # Use the just-built upstream artifact, not the host's /bin/zsh.
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(ROOT / "scripts"))
    helpers = runpy.run_path(str(ROOT / "scripts" / "collect-macos-zsh-metadata.py"))
    load = subprocess.check_output(
        ["xcrun", "otool", "-arch", "arm64", "-l", str(binary)], text=True)
    undefined = subprocess.check_output(
        ["xcrun", "nm", "-arch", "arm64", "-u", "-m", str(binary)], text=True)
    return {
        "build": "upstream-zsh-" + VERSION,
        "zsh": {
            "selected_slice": "arm64",
            "sha256": digest(binary),
            "load_commands": helpers["load_command_metadata"](load),
            "undefined": [line.strip() for line in undefined.splitlines() if "(undefined)" in line],
        },
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive", type=Path, help=f"local unmodified {ARCHIVE}")
    p.add_argument("new_external_output", type=Path)
    p.add_argument("--mode", choices=("darwin", "cross-darwin", "host-control"), default="darwin")
    p.add_argument("--zig", type=Path, help="official Zig 0.15.2 executable for cross-darwin")
    p.add_argument("--terminal-prefix", type=Path, help="separately built ARM64 Darwin tinfo prefix")
    p.add_argument("--terminal-license", type=Path, help="license file accompanying the staged terminal library")
    p.add_argument("--term-lib", help="real linkable terminal library (Darwin default: ncurses)")
    p.add_argument("--jobs", type=int, default=min(os.cpu_count() or 1, 4))
    args = p.parse_args()
    archive = args.archive.resolve()
    out = args.new_external_output.resolve()
    if out.is_relative_to(ROOT):
        p.error("keep upstream source and package outside the Kitsune checkout")
    if args.jobs < 1 or args.jobs > 32:
        p.error("--jobs must be between 1 and 32")
    if not archive.is_file() or digest(archive) != SHA256:
        p.error(f"archive does not match pinned SHA-256 for {ARCHIVE}")
    if args.mode == "darwin" and (platform.system(), platform.machine()) != ("Darwin", "arm64"):
        p.error("Darwin ARM64 package requires an Apple Silicon Mac with command-line build tools; host-control is not a guest build")
    if args.term_lib and not re.fullmatch(r"[a-zA-Z0-9_+-]+", args.term_lib):
        p.error("invalid terminal library name")
    terminal_license = None
    terminal = None
    zig = None
    if args.mode == "cross-darwin":
        if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
            p.error("cross-darwin currently supports a Linux x86-64 build host")
        if not args.zig or not args.terminal_prefix:
            p.error("cross-darwin needs --zig and --terminal-prefix")
        zig = args.zig.resolve()
        terminal = args.terminal_prefix.resolve()
        if not zig.is_file() or subprocess.check_output([zig, "version"], text=True).strip() != "0.15.2":
            p.error("cross-darwin needs official Zig 0.15.2")
        term = args.term_lib or "tinfo"
        terminal_license = (args.terminal_license.resolve() if args.terminal_license
                            else terminal / "share/doc/ncurses/COPYING")
        if not ((terminal / "lib" / f"lib{term}.a").is_file() and terminal_license.is_file()):
            p.error("cross-darwin needs an actual ARM64 Darwin terminal archive and its license")
    elif args.zig or args.terminal_prefix or args.terminal_license:
        p.error("cross compiler and terminal prefix options are for cross-darwin only")

    out.mkdir()
    log = out / "build.log"
    extract(archive, out)
    src = out / f"zsh-{VERSION}"
    env = os.environ.copy()
    for key in ("ZDOTDIR", "ENV", "BASH_ENV", "CONFIG_SITE"):
        env.pop(key, None)
    if args.mode == "darwin":
        sdk = subprocess.check_output(
            ["xcrun", "--sdk", "macosx", "--show-sdk-path"], text=True).strip()
        env["CC"] = subprocess.check_output(["xcrun", "--find", "clang"], text=True).strip()
        env["SDKROOT"] = sdk
        env["CFLAGS"] = "-O2 -arch arm64 -mmacosx-version-min=11.0"
        env["LDFLAGS"] = "-arch arm64 -mmacosx-version-min=11.0"

    package = out / "package"
    flags = [*FLAGS, f"--prefix={package}"]
    defaults = {"darwin":"ncurses", "cross-darwin":"tinfo"}
    term_lib = args.term_lib or defaults.get(args.mode)
    if args.mode == "cross-darwin":
        wrapper = out / "cc-darwin"
        wrapper.write_text(f'#!/bin/sh\nexec {shlex.quote(str(zig))} cc -target aarch64-macos.11.0 "$@"\n', encoding="ascii")
        wrapper.chmod(0o755)
        env["CC"] = str(wrapper)
        env["ZIG_GLOBAL_CACHE_DIR"] = str(out / "zig-global-cache")
        env["ZIG_LOCAL_CACHE_DIR"] = str(out / "zig-local-cache")
        env["CPPFLAGS"] = f"-I{shlex.quote(str(terminal / 'include'))} -I{shlex.quote(str(terminal / 'include/ncurses'))}"
        env["LDFLAGS"] = f"-L{shlex.quote(str(terminal / 'lib'))}"
        flags.extend(("--build=x86_64-pc-linux-gnu","--host=aarch64-apple-darwin"))
    if term_lib:
        flags.append(f"--with-term-lib={term_lib}")
    try:
        command(["./configure", *flags], src, env, log)
        command(["make", f"-j{args.jobs}", "-C", "Src", "zsh"], src, env, log)
    except (OSError, subprocess.CalledProcessError) as exc:
        raise SystemExit(f"upstream build did not complete: {exc}; see {log}") from exc

    built = src / "Src" / "zsh"
    with built.open("rb") as f:
        header = f.read(16)
    if args.mode in ("darwin","cross-darwin"):
        if len(header) < 16 or struct.unpack_from("<II", header) != (0xFEEDFACF, 0x0100000C):
            raise SystemExit("expected a thin ARM64 Mach-O; nothing packaged")
    results = smoke(built, out, log) if args.mode!="cross-darwin" else []
    (package / "bin").mkdir(parents=True)
    binary = package / "bin" / "zsh"
    shutil.copy2(built, binary)
    shutil.copy2(src / "LICENCE", package / "LICENCE")
    manifest = {
        "source": SOURCE, "source_sha256": SHA256, "version": VERSION,
        "mode": args.mode, "build_platform": platform.system(), "build_arch": platform.machine(),
        "native_test_platform": platform.system() if results else None,
        "native_test_arch": platform.machine() if results else None, "binary_sha256": digest(binary),
        "native_smoke": results, "configure": list(FLAGS) + ([f"--with-term-lib={term_lib}"] if term_lib else []),
        "kitsune_guest_tested": False,
    }
    if args.mode == "darwin":
        (package / "imports.json").write_text(
            json.dumps(darwin_imports(binary), indent=2) + "\n", encoding="utf-8")
    elif args.mode == "cross-darwin":
        shutil.copy2(terminal_license,package / "LICENCE.terminal")
        subprocess.run([sys.executable,"-B",str(ROOT / "scripts" / "summarize-macho-imports.py"),
                        str(binary),"--build-label",f"upstream-zsh-{VERSION}"],
                       stdout=(package / "imports.json").open("wb"),check=True)
        manifest["compiler"]="Zig 0.15.2; aarch64-macos.11.0"
        manifest["terminal_archive_sha256"]=digest(terminal / "lib" / f"lib{term_lib}.a")
    (package / "build-info.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    result = "native smoke PASS" if results else "ARM64 Mach-O linked; not locally executed"
    print(f"Upstream zsh {VERSION}: {args.mode} {result}; not tested in Kitsune")


if __name__ == "__main__":
    main()
