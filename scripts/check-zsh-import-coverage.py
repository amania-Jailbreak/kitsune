#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Compare the reference zsh's recorded imports to a curated guest root.

Reports symbol presence in staged Mach-O symbol tables, not ABI correctness,
dynamic re-exports, cache contents, or a successful launch.
"""

import argparse
import json
from pathlib import Path
import re
import struct

from macho_fixup_shape import ARM64, InvalidFormat, slices, unpack

UNDEFINED = re.compile(r"^\(undefined\)\s+external\s+(\S+)\s+\(from ([^)]+)\)$")
LOAD = {"LC_LOAD_DYLIB", "LC_LOAD_WEAK_DYLIB", "LC_REEXPORT_DYLIB", "LC_LOAD_UPWARD_DYLIB"}


def library_key(name):
    leaf = name.rsplit("/", 1)[-1].removesuffix(".dylib")
    return leaf.split(".", 1)[0]


def external_definitions(path):
    data = path.read_bytes()
    definitions = set()
    found_table = False
    for start, end in slices(data):
        magic, cpu, _, file_type, count, size = unpack("<6I", data, start, end)
        if (magic, cpu, file_type) != (0xFEEDFACF, ARM64, 6):
            continue
        pos, stop = start + 32, start + 32 + size
        if stop > end or count > size // 8:
            raise InvalidFormat("invalid load-command bounds")
        for _ in range(count):
            command, step = unpack("<II", data, pos, stop)
            if step < 8 or pos + step > stop:
                raise InvalidFormat("invalid load command")
            if command == 2:  # LC_SYMTAB
                sym_off, nsyms, str_off, str_size = unpack("<4I", data, pos + 8, pos + step)
                if sym_off + nsyms * 16 > end - start or str_off + str_size > end - start:
                    raise InvalidFormat("invalid symbol-table bounds")
                table = data[start + str_off:start + str_off + str_size]
                if not nsyms:
                    pos += step
                    continue
                found_table = True
                for i in range(nsyms):
                    name, ntype, section, _, _ = unpack("<IBBHQ", data, start + sym_off + 16*i, end)
                    if ntype != 0x0F or not section or name >= len(table):
                        continue
                    finish = table.find(b"\0", name)
                    if finish < 0:
                        raise InvalidFormat("unterminated symbol-table string")
                    definitions.add(table[name:finish].decode("utf-8", "strict"))
            pos += step
        if pos != stop:
            raise InvalidFormat("invalid command table tail")
    return definitions if found_table else None


def coverage(data, root):
    target = data["zsh"]
    imports, unknown = {}, []
    for raw in target.get("undefined", []):
        match = UNDEFINED.fullmatch(raw)
        if match:
            imports.setdefault(match[2], set()).add(match[1])
        else:
            unknown.append(raw)
    entries, seen_keys = [], set()
    for load in target["load_commands"]:
        if load["command"] not in LOAD:
            continue
        name = load["name"]
        key = library_key(name)
        seen_keys.add(key)
        needed = imports.get(key, set())
        row = {"install_name": name, "required_direct_symbols": len(needed)}
        # Do not follow paths outside the provided guest tree on the host.
        guest = Path(name)
        if not guest.is_absolute() or ".." in guest.parts:
            row["status"] = "unsupported_install_name"
        else:
            path = root.joinpath(*guest.parts[1:]).resolve()
            if not path.is_relative_to(root) or not path.is_file():
                row["status"] = "not_staged"
            else:
                try:
                    defined = external_definitions(path)
                except (ValueError, OSError, struct.error):
                    defined = None
                if defined is None:
                    row["status"] = "symbols_unobserved"
                else:
                    row["status"] = "symbol_table_compared"
                    row["present"] = len(needed & defined)
                    row["missing"] = sorted(needed - defined)
        entries.append(row)
    return {
        "scope": "direct symbol-table presence only; not resolved dependencies, ABI behavior or a shell launch",
        "reference_build": data.get("build"),
        "reference_slice": target.get("selected_slice"),
        "libraries": entries,
        "uncategorized_import_count": len(unknown),
        "import_sources_without_load_command": sorted(set(imports) - seen_keys),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference_json", type=Path)
    parser.add_argument("rootfs", type=Path)
    args = parser.parse_args()
    data = json.loads(args.reference_json.read_text(encoding="utf-8"))
    root = args.rootfs.resolve()
    if not root.is_dir():
        parser.error("rootfs must be an existing curated directory")
    print(json.dumps(coverage(data, root), indent=2))


if __name__ == "__main__":
    main()
