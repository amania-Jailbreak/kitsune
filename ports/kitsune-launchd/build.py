#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Build a static, project-owned launchd bootstrap and its staging tree."""

import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "kernel" / "tests"))
from make_rootfs_probe import remove_dylinker


def compile_static(out, source, entry, flags=()):
    obj = out / f"{source}.o"
    image = out / source
    src = Path(__file__).with_name(f"{source}.c")
    subprocess.run([os.getenv("CLANG", "clang"), "--target=arm64-apple-macos11",
                    "-mcpu=generic", "-march=armv8-a", "-O2", "-ffreestanding",
                    "-fno-builtin", "-fno-stack-protector", "-Wall", "-Wextra", "-Werror",
                    *flags, "-c", src, "-o", obj], check=True)
    subprocess.run([os.getenv("LD64", "ld64.lld"), "-arch", "arm64", "-platform_version",
                    "macos", "11.0", "11.0", "-no_uuid", "-no_adhoc_codesign",
                    "-no_fixup_chains", "-e", entry, "-o", image, obj], check=True)
    remove_dylinker(image)
    return image


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("new_output", type=Path)
    parser.add_argument("--fault", choices=("config", "missing-init", "bad-init", "missing-job"))
    parser.add_argument("--program", default="/usr/libexec/kitsune-boot-service",
                        help="absolute path in the guest; overlay non-default binaries separately")
    parser.add_argument("--retries", type=int, choices=range(4), default=0)
    parser.add_argument("--background", action="store_true", help="include a cooperating resident background job")
    parser.add_argument("--job-test", choices=("fail-first", "always-fail"))
    args = parser.parse_args()
    if re.fullmatch(r"/[A-Za-z0-9._/\-]{1,62}", args.program) is None:
        parser.error("--program must be an absolute ASCII guest path of at most 63 bytes")
    out = args.new_output.absolute()
    out.mkdir()
    root = out / "rootfs"
    (root / "sbin").mkdir(parents=True)
    (root / "Applications").mkdir()
    (root / "Applications").chmod(0o755)
    (root / "usr/bin").mkdir(parents=True)
    (root / "usr/libexec").mkdir()
    (root / "private/etc/kitsune").mkdir(parents=True)
    (root / "private/tmp").mkdir()
    (root / "private/var").mkdir()
    (root / "etc").symlink_to("private/etc")
    (root / "tmp").symlink_to("private/tmp")
    (root / "var").symlink_to("private/var")
    config = root / "private/etc/kitsune/launchd.conf"
    config.write_bytes(b"KITSUNE-LAUNCHD/1\nperiod_ms=" +
                       (b"0" if args.fault == "config" else b"50") +
                       f"\nprogram={args.program}\nretries={args.retries}\n".encode("ascii") +
                       (b"background=/usr/libexec/kitsune-background\n" if args.background else b""))
    image = compile_static(out, "launchd", "_launchd")
    if args.fault != "missing-job" and args.program == "/usr/libexec/kitsune-boot-service":
        flags = {"fail-first": ("-DFAIL_FIRST",), "always-fail": ("-DALWAYS_FAIL",)}.get(args.job_test, ())
        job = compile_static(out, "boot_service", "_boot_service", flags)
        shutil.copyfile(job, root / "usr/libexec/kitsune-boot-service")

    if args.background:
        background = compile_static(out, "background_service", "_background_service")
        shutil.copyfile(background, root / "usr/libexec/kitsune-background")

    if args.fault in ("missing-init", "bad-init"):
        # Distinct path so a wrong fallback would be observable in the trace.
        shutil.copyfile(image, root / "usr/bin/true")
    if args.fault == "bad-init":
        (root / "sbin/launchd").write_bytes(b"invalid executable")
    elif args.fault != "missing-init":
        shutil.copyfile(image, root / "sbin/launchd")


if __name__ == "__main__":
    main()
