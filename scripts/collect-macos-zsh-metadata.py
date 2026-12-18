#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Print selected namespace and /bin/zsh interface metadata from a reference Mac."""

import json
import os
import platform
import stat
import subprocess
from pathlib import Path

try:
    from macho_fixup_shape import analyze_path, InvalidFormat
except ModuleNotFoundError:
    analyze_path = None

ZSH = "/bin/zsh"
SYSTEM_PATHS = (
    "/", "/Applications", "/Library", "/System", "/System/Library",
    "/System/Volumes", "/System/Volumes/Data", "/Users", "/Volumes",
    "/bin", ZSH, "/cores", "/dev", "/etc", "/etc/zshenv", "/home", "/opt",
    "/private", "/private/etc", "/private/etc/zshenv", "/private/tmp",
    "/private/var", "/sbin", "/tmp", "/usr", "/usr/bin", "/usr/lib",
    "/usr/lib/dyld", "/usr/lib/libSystem.B.dylib", "/usr/libexec", "/var",
)


def run(tool, *args):
    return subprocess.check_output([f"/usr/bin/{tool}", *args], text=True).strip()


def node(path):
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return {"path": path, "kind": "missing"}
    mode = info.st_mode
    if stat.S_ISLNK(mode):
        result = {"path": path, "kind": "symlink"}
        # Do not emit non-system targets, which can be locally configured.
        target = os.readlink(path)
        resolved = os.path.normpath(os.path.join(os.path.dirname(path), target))
        if resolved in SYSTEM_PATHS:
            result["target"] = target
        else:
            result["target"] = "withheld"
        return result
    kinds = ((stat.S_ISDIR, "directory"), (stat.S_ISREG, "regular"),
             (stat.S_ISCHR, "character"), (stat.S_ISBLK, "block"))
    return {"path": path, "kind": next((name for check, name in kinds if check(mode)), "other")}


def load_command_metadata(report):
    fields = {
        "LC_UUID": {"uuid"},
        "LC_BUILD_VERSION": {"platform", "minos", "sdk"},
        "LC_RPATH": {"path"},
        "LC_LOAD_DYLINKER": {"name"},
        "LC_LOAD_DYLIB": {"name"},
        "LC_LOAD_WEAK_DYLIB": {"name"},
        "LC_REEXPORT_DYLIB": {"name"},
        "LC_LOAD_UPWARD_DYLIB": {"name"},
        "LC_DYLD_INFO": set(),
        "LC_DYLD_INFO_ONLY": set(),
        "LC_DYLD_CHAINED_FIXUPS": set(),
    }
    out = []
    current = None
    for line in report.splitlines():
        words = line.strip().split(maxsplit=1)
        if len(words) != 2:
            continue
        key, value = words
        if key == "cmd":
            current = {"command": value} if value in fields else None
            if current is not None:
                out.append(current)
        elif current is not None and key in fields[current["command"]]:
            current[key] = value.rsplit(" (offset ", 1)[0]
    return out


def main():
    if platform.system() != "Darwin" or not Path(ZSH).is_file():
        raise SystemExit("run on the reference macOS installation with /bin/zsh")
    slices = run("lipo", "-archs", ZSH).split()
    arch = next((name for name in ("arm64e", "arm64") if name in slices), None)
    if arch is None:
        raise SystemExit("no arm64e or arm64 slice in /bin/zsh")
    commands = load_command_metadata(run("otool", "-arch", arch, "-l", ZSH))
    imports = run("nm", "-arch", arch, "-u", "-m", ZSH)
    shapes = {"unobserved": "run macho_fixup_shape.py separately or from the same checkout"}
    if analyze_path is not None:
        try:
            shapes = analyze_path(Path(ZSH))
        except (OSError, ValueError) as exc:
            shapes = {"unobserved": str(exc) if isinstance(exc, InvalidFormat) else type(exc).__name__}
    report = {
        "os_version": run("sw_vers", "-productVersion"),
        "build": run("sw_vers", "-buildVersion"),
        "view": "booted-root-selected-paths",
        "paths": [node(path) for path in SYSTEM_PATHS],
        "zsh": {
            "path": ZSH, "architectures": slices, "selected_slice": arch,
            "sha256": run("shasum", "-a", "256", ZSH).split()[0],
            "load_commands": commands,
            "fixup_shapes": shapes,
            "undefined": [line.strip() for line in imports.splitlines() if "(undefined)" in line],
        },
    }
    print(json.dumps(report, ensure_ascii=True, indent=2))


if __name__ == "__main__":
    main()
