#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Report direct nlist imports for a separately built arm64 Mach-O.

Only import names and install-name metadata are printed, never file data,
runtime addresses or code. A missing/stripped table is explicit, not an empty ABI.
"""

import argparse
import hashlib
import json
from pathlib import Path
import uuid

from macho_fixup_shape import ARM64, InvalidFormat, slices, unpack

LOAD = {
    0xC: "LC_LOAD_DYLIB",
    0x80000018: "LC_LOAD_WEAK_DYLIB",
    0x8000001F: "LC_REEXPORT_DYLIB",
    0x80000023: "LC_LOAD_UPWARD_DYLIB",
}


def string(data, start, end):
    if start >= end:
        raise InvalidFormat("missing string")
    zero = data.find(b"\0", start, end)
    if zero < 0:
        raise InvalidFormat("unterminated string")
    return data[start:zero].decode("utf-8", "strict")


def inspect(data, wanted=None):
    selected = []
    for begin, end in slices(data):
        magic, cpu, subtype, file_type, ncmds, command_size = unpack("<6I", data, begin, end)
        if (magic, cpu, file_type) != (0xFEEDFACF, ARM64, 2):
            continue
        if wanted is None or subtype == wanted:
            selected.append((begin, end, subtype, ncmds, command_size))
    if len(selected) != 1:
        raise InvalidFormat("select exactly one arm64 executable slice")
    begin, end, subtype, ncmds, command_size = selected[0]
    pos = begin + 32
    stop = pos + command_size
    if stop > end or ncmds > command_size // 8:
        raise InvalidFormat("bad load-command range")
    libraries = []
    info = []
    symbols = None
    for _ in range(ncmds):
        kind, size = unpack("<II", data, pos, stop)
        if size < 8 or size % 8 or pos + size > stop:
            raise InvalidFormat("invalid load command size")
        if kind in LOAD or kind == 0xE:
            offset, = unpack("<I", data, pos+8, pos+size)
            minimum = 24 if kind in LOAD else 12
            if not minimum <= offset < size:
                raise InvalidFormat("invalid install-name position")
            name = string(data, pos+offset, pos+size)
            info.append({"command": LOAD.get(kind, "LC_LOAD_DYLINKER"), "name": name})
            if kind in LOAD:
                libraries.append(name)
        elif kind == 0x1B:
            raw_uuid, = unpack("<16s", data, pos+8, pos+size)
            info.append({"command": "LC_UUID", "uuid": str(uuid.UUID(bytes=raw_uuid)).upper()})
        elif kind == 2:
            if symbols is not None:
                raise InvalidFormat("duplicate symbol table")
            symbols = unpack("<4I", data, pos+8, pos+size)
        pos += size
    if pos != stop:
        raise InvalidFormat("unconsumed load-command bytes")

    result = {"selected_slice": "arm64e" if subtype & 0xFFFFFF == 2 else "arm64",
              "cpu_subtype": subtype, "sha256": hashlib.sha256(data).hexdigest(),
              "load_commands": info, "undefined": [], "direct_import_records": []}
    if symbols is None or symbols[1] == 0:
        result["import_status"] = "symbol table absent"
        return result
    sym, count, strings, length = symbols
    if sym + count*16 > end-begin or strings + length > end-begin:
        raise InvalidFormat("invalid symbol table bounds")
    result["import_status"] = "symbol table present"
    for i in range(count):
        strindex, kind, sec, desc, value = unpack("<IBBHQ",data,begin+sym+16*i,end)
        if kind != 1 or sec or value:
            continue
        name = string(data,begin+strings+strindex,begin+strings+length)
        ordinal = desc >> 8
        dep = libraries[ordinal-1] if 1 <= ordinal <= len(libraries) else None
        source = Path(dep).name.split(".")[0] if dep else f"special ordinal {ordinal}"
        result["undefined"].append(f"(undefined) external {name} (from {source})")
        result["direct_import_records"].append(
            {"name":name,"ordinal":ordinal,"install_name":dep,"weak":bool(desc & 0x40)})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable",type=Path)
    parser.add_argument("--cpu-subtype",type=lambda s:int(s,0))
    parser.add_argument("--build-label",default="separately built Mach-O")
    args=parser.parse_args()
    try:
        data=inspect(args.executable.read_bytes(),args.cpu_subtype)
    except (OSError, ValueError, struct.error) as exc:
        parser.exit(2,f"Mach-O metadata unavailable: {type(exc).__name__}\n")
    print(json.dumps({"build":args.build_label,"zsh":data},indent=2))


if __name__=="__main__":
    main()
