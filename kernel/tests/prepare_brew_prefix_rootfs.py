#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Create the mount point inside a separately staged Kitsune guest root."""
import argparse
import os
from pathlib import Path


def prepare(rootfs: Path) -> None:
    # Never accept / as a guest root, including aliases and relative spellings.
    if rootfs.samefile("/"):
        raise ValueError("a disposable guest root, not the host root, is required")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(rootfs, flags)
    try:
        for name in ("opt", "homebrew"):
            try:
                os.mkdir(name, mode=0o755, dir_fd=fd)
            except FileExistsError:
                pass
            child = os.open(name, flags, dir_fd=fd)
            os.close(fd)
            fd = child
    finally:
        os.close(fd)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rootfs", type=Path, help="existing disposable guest payload root")
    prepare(parser.parse_args().rootfs)
