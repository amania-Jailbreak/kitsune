#!/usr/bin/env python3
"""Independent reference for the original fixture's empty-file operations."""
import pathlib
import struct
import sys

base = pathlib.Path(sys.argv[1]).read_bytes()
assert len(base) == 65536 and base.startswith(b'KITSUNE-HFS+-DISPOSABLE-WRITER-v1')
assert tuple(struct.unpack_from('>III', base, 1024 + off)[0] for off in (32, 64, 68)) == (1, 17, 0)

def key(parent, name):
    units = name.encode('utf-16-be')
    return struct.pack('>HIH', 6+len(units), parent, len(name)) + units

node = base[12*512:20*512]
bounds = [struct.unpack_from('>H', node, 4094-2*i)[0] for i in range(5)]
assert bounds[0] == 14 and bounds == sorted(bounds)
old = [node[a:b] for a,b in zip(bounds,bounds[1:])]

def setnum(image, off, n):
    struct.pack_into('>I', image, off, n)

parent = bytearray(old[0])
setnum(parent, len(key(1, 'Kitsune'))+4, 2)
body = bytearray(248)
struct.pack_into('>HHII', body, 0, 2, 2, 0, 17)
struct.pack_into('>H', body, 42, 0o100644)
thread = struct.pack('>HHIH', 4, 0, 2, 9) + 'empty.txt'.encode('utf-16-be')
entries = [parent, old[1], key(2, 'empty.txt')+body, old[2], old[3], key(17,'')+thread]
leaf = bytearray(4096)
leaf[:14] = node[:14]
struct.pack_into('>H', leaf, 10, len(entries))
p = 14
for i,v in enumerate(entries):
    struct.pack_into('>H', leaf, 4094-2*i, p)
    leaf[p:p+len(v)] = v
    p+=len(v)
struct.pack_into('>H', leaf, 4094-2*len(entries), p)
created = bytearray(base)
created[12*512:20*512] = leaf
setnum(created, 4*512+20, 6)
created[1032:1036] = b'KtE4'
setnum(created,1024+32,2)
setnum(created,1024+64,18)
setnum(created,1024+68,1)

unlinked = bytearray(base)
unlinked[1032:1036] = b'KtE5'
setnum(unlinked,1024+64,18)
setnum(unlinked,1024+68,2)

if len(sys.argv)>2:
    pathlib.Path(sys.argv[2]).write_bytes(created)
if len(sys.argv)>3:
    pathlib.Path(sys.argv[3]).write_bytes(unlinked)
if len(sys.argv)>4:
    runs=[]
    i=0
    while i<len(created):
        if not created[i]:
            i+=1
            continue
        j=i+1
        while j<len(created) and created[j]==created[i]:
            j+=1
        runs.append((i,j-i,created[i]))
        i=j
    pathlib.Path(sys.argv[4]).write_text('// Non-zero byte runs of the independent created fixture.\n&[\n'+''.join(f'    ({i}, {n}, {v}),\n' for i,n,v in runs)+']\n')
