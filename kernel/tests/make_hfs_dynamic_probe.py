#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Build original dynamic guest and read-only HFS images from the ASCII fixture."""

import argparse
import os
import struct
import subprocess
from pathlib import Path

from make_hfs_el0_probe import SECTOR, be16, be32, record, blocks

TOTAL = 512


def make_volume(seed, files, no_execute=(), directories=None):
    if directories is None:
        directories = ((17, 2, "usr"), (18, 17, "lib"))
    b = bytearray(TOTAL * SECTOR)
    b[:len(seed)] = seed
    leaf = memoryview(b)[12 * SECTOR:20 * SECTOR]
    if len(seed) != 128 * SECTOR or b[1024:1028] != b"H+\0\4" or leaf[8:12] != b"\xff\1\0\4":
        raise ValueError("expected the frozen Kitsune ASCII root fixture")
    offsets = [struct.unpack_from(">H", leaf, len(leaf)-2*(i+1))[0] for i in range(5)]
    root, root_thread, sentinel, sentinel_thread = [
        bytearray(leaf[a:z]) for a,z in zip(offsets,offsets[1:])
    ]
    if "sentinel.txt".encode("utf-16be") not in sentinel:
        raise ValueError("wrong fixture")
    # The original sentinel uses blocks 24 and 30; catalog/allocation metadata
    # occupies 0..20. Discard the seed's alternate volume header in this copy.
    b[126*SECTOR:128*SECTOR] = bytes(2*SECTOR)
    nodes = [(cnid, parent, name, True, b"") for cnid, parent, name in directories]
    nodes.extend(files)
    count = sum(not directory for _,_,_,directory,_ in nodes) + 1
    valence = {2: 1}
    for _, parent, _, _, _ in nodes:
        valence[parent] = valence.get(parent,0)+1
    be32(root, 2+struct.unpack_from(">H",root)[0]+4, valence[2])
    rows = [(1,"Kitsune",root), (2,"",root_thread), (2,"sentinel.txt",sentinel), (16,"",sentinel_thread)]
    next_block = 32
    for cnid, parent, name, directory, contents in nodes:
        data = bytearray(88 if directory else 248)
        be16(data,0,1 if directory else 2)
        be32(data,8,cnid)
        if directory:
            be32(data,4,valence.get(cnid,0))
            be16(data,42,0o40755)
        else:
            be16(data,2,2)
            be16(data,42,0o100644 if cnid in no_execute else 0o100755)
            n = blocks(contents)
            if not n or next_block+n>=TOTAL-2:
                raise ValueError("bad synthetic file extent")
            struct.pack_into(">QIIII",data,88,len(contents),0,n,next_block,n)
            b[next_block*SECTOR:next_block*SECTOR+len(contents)] = contents
            next_block += n
        rows.append((parent,name,record(parent,name,data)))
        encoded = name.encode("utf-16be")
        rows.append((cnid,"",record(cnid,"",struct.pack(">HHIH",3 if directory else 4,0,parent,len(name))+encoded)))
    leaf[:] = bytes(len(leaf))
    leaf[8]=255
    leaf[9]=1
    be16(leaf,10,len(rows))
    off=14
    for i,(_,_,row) in enumerate(sorted(rows,key=lambda x:(x[0],x[1].lower()))):
        if off+len(row)+2*(len(rows)+1)>len(leaf):
            raise ValueError("fixture exceeded its one catalog leaf")
        be16(leaf,len(leaf)-2*(i+1),off)
        leaf[off:off+len(row)]=row
        off+=len(row)
    be16(leaf,len(leaf)-2*(len(rows)+1),off)
    be32(b,4*SECTOR+14+6,len(rows))
    used=set(range(21))|{24,30,TOTAL-2,TOTAL-1}|set(range(32,next_block))
    b[3*SECTOR:4*SECTOR]=bytes(SECTOR)
    for block in sorted(used):
        b[3*SECTOR+block//8] |= 0x80>>(block%8)
    h=2*SECTOR
    be32(b,h+32,count)
    be32(b,h+36,len(directories))
    be32(b,h+44,TOTAL)
    be32(b,h+48,TOTAL-len(used))
    be32(b,h+64,max(n[0] for n in nodes)+1)
    struct.pack_into(">Q",b,h+112,TOTAL//8)
    b[(TOTAL-2)*SECTOR:(TOTAL-1)*SECTOR]=b[h:h+SECTOR]
    return b


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output",type=Path)
    parser.add_argument("ascii_seed",type=Path)
    parser.add_argument("built_runtime_root",type=Path)
    args=parser.parse_args()
    out=args.output.resolve()
    out.mkdir(parents=True)
    lib=args.built_runtime_root.resolve()/"usr/lib"
    obj, executable=out/"main.o",out/"main.macho"
    subprocess.run([os.getenv("CLANG","clang"),"--target=arm64-apple-macos11",
                    "-mcpu=generic","-march=armv8-a","-O2","-ffreestanding","-fno-builtin",
                    "-fno-stack-protector","-c",Path(__file__).with_name("hfs_dynamic_probe.c"),"-o",obj],check=True)
    subprocess.run([os.getenv("LD64","ld64.lld"),"-arch","arm64","-platform_version","macos",
                    "11.0","11.0","-no_uuid","-no_adhoc_codesign","-no_fixup_chains","-e","_main","-o",executable,
                    obj,lib/"libSystem.B.dylib"],check=True)
    seed=args.ascii_seed.read_bytes()
    main = (19,2,"z-probe",False,executable.read_bytes())
    dyld = (20,18,"dyld",False,(lib/"dyld").read_bytes())
    system = (21,18,"libSystem.B.dylib",False,(lib/"libSystem.B.dylib").read_bytes())
    corrupt = (*dyld[:4], bytes(4)+dyld[4][4:])
    for name, entries in (
        ("runnable", [main,dyld,system]), ("missing-dyld", [main,system]),
        ("bad-dyld", [main,corrupt,system]), ("missing-libsystem", [main,dyld]),
    ):
        (out/(name+".hfsplus")).write_bytes(make_volume(seed,entries))
    (out/"nonexec-dyld.hfsplus").write_bytes(make_volume(seed,[main,dyld,system],no_execute=(20,)))


if __name__ == "__main__":
    main()
