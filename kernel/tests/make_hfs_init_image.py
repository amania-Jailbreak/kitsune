#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Put the unmodified project launchd, config and service onto a synthetic HFS root."""

import argparse
from pathlib import Path

from make_hfs_dynamic_probe import make_volume


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("ascii_seed", type=Path)
    parser.add_argument("built_launchd_root", type=Path)
    args = parser.parse_args()
    root = args.built_launchd_root
    args.output.mkdir(parents=True)
    seed = args.ascii_seed.read_bytes()

    # The experimental HFS mount does not implement symlinks. Put the exact
    # original config bytes in a real /etc directory at the path launchd uses.
    dirs = ((17, 2, "sbin"), (18, 2, "usr"), (19, 18, "libexec"),
            (20, 2, "etc"), (21, 20, "kitsune"))
    init = (22, 17, "launchd", False, (root / "sbin/launchd").read_bytes())
    service = (23, 19, "kitsune-boot-service", False, (root / "usr/libexec/kitsune-boot-service").read_bytes())
    cfg = (24, 21, "launchd.conf", False, (root / "private/etc/kitsune/launchd.conf").read_bytes())
    entries = {
        "runnable": ([init, service, cfg], (24,)),
        "missing-init": ([service, cfg], (24,)),
        "nonexec-init": ([init, service, cfg], (22, 24)),
        "bad-init": ([(*init[:4], bytes(4) + init[4][4:]), service, cfg], (24,)),
        "missing-service": ([init, cfg], (24,)),
        "nonexec-service": ([init, service, cfg], (23, 24)),
    }
    for label, (files, nonexec) in entries.items():
        (args.output / (label + ".hfsplus")).write_bytes(
            make_volume(seed, files, no_execute=nonexec, directories=dirs)
        )


if __name__ == "__main__":
    main()
