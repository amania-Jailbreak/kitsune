#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Stage a standalone ordinary owner and an executable child."""

import argparse
import os
import subprocess
from pathlib import Path

from make_rootfs_probe import remove_dylinker


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--exec-vector", action="store_true",
                        help="exercise exec vector boundary and hard rejection")
    args = parser.parse_args()
    out = args.output.resolve()
    fixture = "exec_vector_probe.c" if args.exec_vector else "ordinary_supervisor_probe.c"
    cc = [os.getenv("CLANG", "clang"), "--target=arm64-apple-macos11",
          "-O2", "-ffreestanding", "-fno-stack-protector"]
    ld = [os.getenv("LD64", "ld64.lld"), "-arch", "arm64", "-platform_version",
          "macos", "11.0", "11.0", "-no_uuid", "-no_adhoc_codesign",
          "-no_fixup_chains", "-e", "_probe"]
    for name, flags in (("ordinary-parent", []), ("probe", ["-DREPLACEMENT"])):
        image = out / "rootfs/usr/bin" / name
        image.parent.mkdir(parents=True, exist_ok=True)
        obj = out / (name + ".o")
        subprocess.run([*cc, *flags, "-c", Path(__file__).with_name(fixture),
                        "-o", obj], check=True)
        subprocess.run([*ld, "-o", image, obj], check=True)
        remove_dylinker(image)
    print(f"KITSUNE_ORDINARY_SUPERVISOR=1 KITSUNE_PAYLOAD_MAIN=/usr/bin/ordinary-parent "
          f"KITSUNE_PAYLOAD_DIR={out / 'rootfs'}")


if __name__ == "__main__":
    main()
