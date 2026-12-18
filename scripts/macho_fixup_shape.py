#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Summarize public Mach-O chain metadata, not pointer words or addresses.

Format facts: LLVM BinaryFormat/MachO.h and LLVM PointerAuth documentation.
This program is a metadata reader, not a loader, signer, or fixup writer.
"""

import argparse
from collections import Counter
import json
import mmap
from pathlib import Path
import struct
import uuid

ARM64 = 0x0100000C
LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B
LC_DYLD_CHAINED_FIXUPS = 0x80000034
MAX_SLOTS = 2_000_000

# width of next field, stride, bind bit, real address authentication field
CONTRACT = {
    1: (11, 8, 62, True),    # DYLD_CHAINED_PTR_ARM64E
    2: (12, 4, 63, False),   # DYLD_CHAINED_PTR_64
    6: (12, 4, 63, False),   # DYLD_CHAINED_PTR_64_OFFSET
    9: (11, 8, 62, True),    # DYLD_CHAINED_PTR_ARM64E_USERLAND
    12: (11, 8, 62, True),   # DYLD_CHAINED_PTR_ARM64E_USERLAND24
}


class InvalidFormat(ValueError):
    pass


def unpack(fmt, data, offset, end):
    if offset < 0 or end > len(data) or offset + struct.calcsize(fmt) > end:
        raise InvalidFormat("truncated structural field")
    return struct.unpack_from(fmt, data, offset)


def slices(data):
    end = len(data)
    magic, = unpack(">I", data, 0, end)
    magic_kind = {
        0xCAFEBABE: (">", False), 0xCAFEBABF: (">", True),
        0xBEBAFECA: ("<", False), 0xBFBAFECA: ("<", True),
    }
    if magic not in magic_kind:
        yield 0, end
        return
    endian, wide = magic_kind[magic]
    count, = unpack(endian+"I", data, 4, end)
    if count == 0 or count > 64:
        raise InvalidFormat("unsupported universal slice count")
    fmt = endian+("IIQQII" if wide else "IIIII")
    header_end = 8 + struct.calcsize(fmt)*count
    for i in range(count):
        cpu, _, offset, size, *_ = unpack(fmt, data, 8+i*struct.calcsize(fmt), end)
        if cpu != ARM64:
            continue
        if offset < header_end or size < 32 or offset+size > end:
            raise InvalidFormat("slice falls outside the file")
        yield offset, offset+size


def scan_segment(data, beg, end, record, record_end, fileoff, filesize, segment_name, remaining):
    size, page_size, fmt = unpack("<IHH", data, record, record_end)
    extent = record + size
    if size < 22 or extent > record_end or extent > end or size % 2:
        raise InvalidFormat("bad starts record extent")
    record_end = extent
    _, _, page_count = unpack("<QIH", data, record+8, record_end)
    if page_size < 4096 or page_size & (page_size-1):
        raise InvalidFormat("bad chain page size")
    entries = (size-22)//2
    if page_count > entries:
        raise InvalidFormat("truncated page starts")
    row = {"segment": segment_name, "pointer_format": fmt, "page_size": page_size,
           "page_count": page_count}
    if fmt not in CONTRACT:
        row["slot_counts_unobserved"] = "unsupported pointer format"
        return row, 0
    next_bits, stride, bind_bit, can_auth = CONTRACT[fmt]
    counts = Counter()
    auth_shapes = Counter()
    seen = set()
    for page in range(page_count):
        head, = unpack("<H", data, record+22+page*2, record_end)
        if head == 0xFFFF:
            continue
        starts = []
        if head & 0x8000:
            index = head & 0x7FFF
            if index < page_count:
                raise InvalidFormat("overflow list points into page starts")
            while index < entries:
                raw, = unpack("<H", data, record+22+index*2, record_end)
                starts.append(raw & 0x7FFF)
                index += 1
                if raw & 0x8000:
                    break
            else:
                raise InvalidFormat("unterminated overflow list")
        else:
            starts.append(head)
        for off in starts:
            while True:
                relative = page*page_size + off
                if (off % stride or off+8 > page_size or relative+8 > filesize
                        or relative in seen or remaining == 0):
                    raise InvalidFormat("invalid or excessive slots in chain")
                seen.add(relative)
                remaining -= 1
                word, = unpack("<Q", data, beg+fileoff+relative, end)
                target = "bind" if word >> bind_bit & 1 else "rebase"
                auth = can_auth and bool(word >> 63)
                counts[("auth_" if auth else "")+target] += 1
                if auth:
                    key = ("IA", "IB", "DA", "DB")[word >> 49 & 3]
                    address = "address" if word >> 48 & 1 else "constant"
                    auth_shapes[(key, address, target)] += 1
                advance = (word >> 51) & ((1 << next_bits)-1)
                if advance == 0:
                    break
                off += advance*stride
    row["slot_counts"] = dict(sorted(counts.items()))
    row["authenticated_shapes"] = [
        {"key": key, "diversity": address, "kind": kind, "count": count}
        for (key, address, kind), count in sorted(auth_shapes.items())
    ]
    return row, len(seen)


def scan_slice(data, beg, end):
    magic, cpu, subtype, _, ncmds, command_size = unpack("<6I", data, beg, end)
    if magic != 0xFEEDFACF or cpu != ARM64:
        return None
    current = beg+32
    commands_end = current+command_size
    if commands_end > end or ncmds > command_size//8:
        raise InvalidFormat("invalid load-command table")
    segments = []
    chain = None
    result = {"cpu_subtype": subtype, "cpu_subtype_kind": subtype & 0xFFFFFF}
    for _ in range(ncmds):
        cmd, size = unpack("<II", data, current, commands_end)
        stop = current+size
        if size < 8 or size % 8 or stop > commands_end:
            raise InvalidFormat("bad load-command extent")
        if cmd == LC_SEGMENT_64:
            name, _, _, fileoff, filesize = unpack("<16sQQQQ", data, current+8, stop)
            name = name.split(b"\0", 1)[0].decode("ascii", "backslashreplace")
            # Print standard segment labels only; discard custom strings.
            label = name if name in ("__PAGEZERO", "__TEXT", "__DATA", "__DATA_CONST",
                                     "__AUTH", "__AUTH_CONST", "__LINKEDIT", "__DATA_DIRTY") else "other"
            if fileoff+filesize > end-beg:
                raise InvalidFormat("segment data outside slice")
            segments.append((label, fileoff, filesize))
        elif cmd == LC_UUID:
            (raw_uuid,) = unpack("<16s", data, current+8, stop)
            result["uuid"] = str(uuid.UUID(bytes=raw_uuid)).upper()
        elif cmd == LC_DYLD_CHAINED_FIXUPS:
            if chain is not None:
                raise InvalidFormat("duplicate chained fixup command")
            chain = unpack("<II", data, current+8, stop)
        current = stop
    if current != commands_end:
        raise InvalidFormat("unaccounted command bytes")
    result["segments"] = []
    result["chained_fixups"] = chain is not None
    if chain is None:
        return result
    base, length = chain
    limit = beg+base+length
    if limit > end:
        raise InvalidFormat("fixup header outside image")
    version, starts, imports, symbols, count, itype, stype = unpack("<7I", data, beg+base, limit)
    result["encoding"] = {"version": version, "import_format": itype, "import_count": count, "symbols_format": stype}
    if version != 0:
        result["segments_unobserved"] = "unsupported header version"
        return result
    if starts < 28 or starts >= length or imports > length or symbols > length:
        raise InvalidFormat("bad fixup header offsets")
    base += beg+starts
    seg_count, = unpack("<I", data, base, limit)
    first_record = base+4+4*seg_count
    if seg_count > len(segments) or first_record > limit:
        raise InvalidFormat("invalid starts segment count")
    remaining = MAX_SLOTS
    for i in range(seg_count):
        relative, = unpack("<I", data, base+4+4*i, limit)
        if relative == 0:
            continue
        record = base+relative
        if record < first_record or record+22 > limit:
            raise InvalidFormat("segment starts lie outside fixup data")
        label, fileoff, filesize = segments[i]
        row, slots = scan_segment(data, beg, end, record, limit, fileoff, filesize, label, remaining)
        result["segments"].append(row)
        remaining -= slots
    return result


def analyze_path(path):
    with path.open("rb") as fp:
        with mmap.mmap(fp.fileno(), 0, access=mmap.ACCESS_READ) as data:
            report = [result for start, end in slices(data)
                      if (result := scan_slice(data, start, end)) is not None]
    if not report:
        raise InvalidFormat("no 64-bit Arm Mach-O slice")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", nargs="?", type=Path, default=Path("/bin/zsh"))
    args = parser.parse_args()
    try:
        print(json.dumps({"schema": "kitsune-fixup-shapes/1", "arm64_slices": analyze_path(args.image)}, indent=2))
    except (ValueError, OSError) as e:
        # Do not echo the filesystem path, or any pointer or symbol bytes.
        parser.exit(2, f"fixup summary unavailable: {e if isinstance(e, InvalidFormat) else type(e).__name__}\n")


if __name__ == "__main__":
    main()
