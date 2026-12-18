#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Stage genuine two-child FIFO producer/consumer for the ordinary supervisor."""

import argparse
import os
import subprocess
from pathlib import Path

from make_rootfs_probe import remove_dylinker


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    out = parser.parse_args().output.resolve()
    image = out / "rootfs/usr/bin/pipe-stages"
    image.parent.mkdir(parents=True, exist_ok=True)
    obj = out / "probe.o"
    subprocess.run([os.getenv("CLANG", "clang"), "--target=arm64-apple-macos11",
                    "-mcpu=generic", "-march=armv8-a", "-O2", "-ffreestanding", "-fno-stack-protector", "-c",
                    Path(__file__).with_name("pipe_backpressure_probe.c"), "-o", obj], check=True)
    subprocess.run([os.getenv("LD64", "ld64.lld"), "-arch", "arm64",
                    "-platform_version", "macos", "11.0", "11.0", "-no_uuid",
                    "-no_adhoc_codesign", "-no_fixup_chains", "-e", "_probe",
                    "-o", image, obj], check=True)
    remove_dylinker(image)
    print(f"KITSUNE_ORDINARY_SUPERVISOR=1 KITSUNE_PAYLOAD_MAIN=/usr/bin/pipe-stages "
          f"KITSUNE_PAYLOAD_DIR={out / 'rootfs'}")


if __name__ == "__main__":
    main()
