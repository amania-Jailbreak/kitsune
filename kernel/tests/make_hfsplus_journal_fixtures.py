#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Prepare original TN1150 journal fixtures and an independent clean result."""
import pathlib
import struct
import sys

base = bytearray(pathlib.Path(sys.argv[1]).read_bytes())
out = pathlib.Path(sys.argv[2])
out.mkdir(exist_ok=True)
assert len(base) == 65536 and base[1024:1026] == b"H+"
node = base[12*512:20*512]
bounds = [struct.unpack_from(">H", node, 4094-2*i)[0] for i in range(5)]
rows = [node[a:b] for a,b in zip(bounds,bounds[1:])]

def key(parent, name):
    u = name.encode("utf-16-be")
    return struct.pack(">HIH", 6 + len(u), parent, len(name)) + u

def file(cnid, extent, blocks):
    body = bytearray(248)
    struct.pack_into(">HHII", body, 0, 2, 2, 0, cnid)
    struct.pack_into(">H", body, 42, 0o100600)
    struct.pack_into(">QIIII", body, 88, blocks*512, 0, blocks, extent, blocks)
    return body

def thread(parent, name):
    return struct.pack(">HHIH", 4, 0, parent, len(name)) + name.encode("utf-16-be")

def sum32(buf):
    v = 0
    for x in buf:
        # Direct mathematical definition, as unsigned arithmetic.
        v = (((v * 256) & 0xffffffff) ^ ((v + x) % 2**32))
    return v ^ 0xffffffff

root = bytearray(rows[0])
struct.pack_into(">I", root, len(key(1, "Kitsune"))+4, 3)
records = [
    root, rows[1],
    key(2, ".journal") + file(17, 32, 32),
    key(2, ".journal_info_block") + file(18, 23, 1),
    rows[2], rows[3],
    key(17, "") + thread(2, ".journal"),
    key(18, "") + thread(2, ".journal_info_block"),
]
tree = bytearray(4096)
tree[:14] = node[:14]
struct.pack_into(">H", tree, 10, len(records))
p = 14
for n, rec in enumerate(records):
    struct.pack_into(">H", tree, 4094-2*n, p)
    tree[p:p+len(rec)] = rec
    if rec == rows[2]:
        mode = p + len(key(2, "sentinel.txt")) + 42
    p += len(rec)
struct.pack_into(">H", tree, 4094-2*len(records), p)
base[12*512:20*512] = tree
struct.pack_into(">I", base, 4*512+20, len(records))
for i in [23, *range(32,64)]:
    base[3*512+i//8] |= 128 >> (i%8)
vh = memoryview(base)[1024:1536]
struct.pack_into(">I4sI", vh, 4, 0x2000, b"HFSJ", 23)
struct.pack_into(">I", vh, 32, 3)
struct.pack_into(">I", vh, 48, 70)
struct.pack_into(">I", vh, 64, 19)
base[126*512:127*512] = vh
jib = memoryview(base)[23*512:24*512]
struct.pack_into(">I", jib, 0, 1)
J = 32*512
S = 32*512
struct.pack_into(">QQ", jib, 36, J, S)
edit = bytearray(tree)
struct.pack_into(">H", edit, mode, 0o100600)
dst = 12 + mode//512
payload = edit[(mode//512)*512:(mode//512+1)*512]

def advance(pos,length):
    return 512 + (pos-512+length)%(S-512)

def put_ring(b,pos,data):
    n=min(len(data),S-pos)
    b[J+pos:J+pos+n]=data[:n]
    b[J+512:J+512+len(data)-n]=data[n:]

def make(endian, start, pending):
    b = bytearray(base)
    header = memoryview(b)[J:J+512]
    if pending:
        xs=bytearray(4096)
        struct.pack_into(endian+"HHIII", xs, 0, 255, 2, 4608, 0, 0)
        struct.pack_into(endian+"QII", xs, 32, dst, 512, 0)
        struct.pack_into(endian+"I",xs,8,sum32(xs[:32]))
        put_ring(b,start,xs+payload)
        tail=advance(start,4608)
    else:
        b[dst*512:(dst+1)*512] = payload
        struct.pack_into(">I",b,1024+4,0x2100)
        struct.pack_into(">I",b,126*512+4,0x2100)
        tail=start
    struct.pack_into(endian+"IIQQQIII",header,0,0x4a4e4c78,0x12345678,start,tail,S,4096,0,512)
    struct.pack_into(endian+"I",header,36,sum32(header[:44]))
    return b

for filename,endian,start,pending in [
    ("pending-be.hfsplus",">",512,True),
    ("pending-le-wrap.hfsplus","<",S-512,True),
    ("clean-after.hfsplus",">",512,False),
]:
    (out/filename).write_bytes(make(endian,start,pending))
bad=make(">",512,True)
bad[J+36]^=1
(out/"bad-checksum.hfsplus").write_bytes(bad)

bad = make(">",512,True)
struct.pack_into(">I", bad, 23*512, 3)
(out/"unknown-jib.hfsplus").write_bytes(bad)

def set_header_end(raw, tail):
    struct.pack_into(">Q",raw,J+16,tail)
    struct.pack_into(">I",raw,J+36,0)
    struct.pack_into(">I",raw,J+36,sum32(raw[J:J+44]))

def block_list(target, continued=False):
    b=bytearray(4096)
    struct.pack_into(">HHIII",b,0,255,2,4608,0,0)
    struct.pack_into(">I",b,28,int(continued))
    struct.pack_into(">QII",b,32,target,512,0)
    struct.pack_into(">I",b,8,sum32(b[:32]))
    return b+payload

bad=make(">",512,True)
put_ring(bad,512,block_list(32))
(out/"self-target.hfsplus").write_bytes(bad)
bad=make(">",512,True)
put_ring(bad,512,block_list(dst,True))
(out/"partial-tx.hfsplus").write_bytes(bad)
bad=make(">",512,True)
put_ring(bad,512,block_list(dst,True))
put_ring(bad,512+4608,block_list(dst))
set_header_end(bad,512+2*4608)
(out/"duplicate-target.hfsplus").write_bytes(bad)
bad=make(">",512,True)
put_ring(bad,512,block_list(24))
(out/"non-metadata-target.hfsplus").write_bytes(bad)
bad=make(">",512,True)
bad[J+512+8]^=1
(out/"bad-list-checksum.hfsplus").write_bytes(bad)
bad=make(">",512,True)
bad[3*512+32//8]&=~(128>>(32%8))
(out/"unallocated-journal.hfsplus").write_bytes(bad)

start=S-4096-512
wrapped=make("<",start,True)
second_home=bytes(base[(dst+1)*512:(dst+2)*512])
xs=bytearray(4096)
struct.pack_into("<HHIII",xs,0,255,2,5120,0,0)
struct.pack_into("<QII",xs,32,dst,1024,0)
struct.pack_into("<I",xs,8,sum32(xs[:32]))
put_ring(wrapped,start,xs+payload+second_home)
struct.pack_into("<Q",wrapped,J+16,advance(start,5120))
struct.pack_into("<I",wrapped,J+36,0)
struct.pack_into("<I",wrapped,J+36,sum32(wrapped[J:J+44]))
(out/"pending-le-payload-wrap.hfsplus").write_bytes(wrapped)
